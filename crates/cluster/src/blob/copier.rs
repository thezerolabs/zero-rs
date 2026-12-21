//! Sans-IO peer blob replication state machine for a partition's group.
//!
//! [`BlobCopier`] opens no socket, reads no clock and touches no disk. The
//! driver feeds it monotonic timestamps (`Nanos`), incoming [`BlobMessage`]s,
//! local requests ([`BlobCopier::offer`], [`BlobCopier::want`],
//! [`BlobCopier::load`]), membership and role updates
//! ([`BlobCopier::set_epoch_members`], [`BlobCopier::set_proposed`],
//! [`BlobCopier::set_role`], [`BlobCopier::set_retired`],
//! [`BlobCopier::sync_whole_question`]), and the results of store operations
//! ([`BlobCopier::store_done`]), and carries out each [`BlobOutput`] in order.
//!
//! Three safety rules govern every transition:
//!
//! * **Upload durability:** only the partition's primary accepts an
//!   [`offer`](BlobCopier::offer), and it completes with [`BlobOutput::Held`]
//!   only once `quorum(n) = n / 2 + 1` members (by exact `(node, stint)`) in
//!   the current member set and, while a membership change is registered, in
//!   the proposed member set hold the body durably in the offer's epoch and
//!   view with an expiry covering the requested expiry (`0` means kept
//!   permanently and covers every staged expiry). An offer that was open
//!   while a proposed member set was registered needs that set's quorum
//!   until the offer ends, also after the set is dropped.
//! * **Missing bodies:** a [`want`](BlobCopier::want) or
//!   [`load`](BlobCopier::load) concludes [`BlobOutput::Absent`] (or
//!   [`RefusalCode::NotFound`]) only once `w(n) = n - quorum(n) + 1` **whole**
//!   members of the current member set (including this replica only when whole
//!   continuously since issuing the local `stat`) report absence on requests
//!   issued at or after that waiter was registered.
//! * **Wholeness sync and reconfiguration checks:** a replica that starts or
//!   enters the not-whole state (new blob store beside a non-empty log, fresh
//!   learner, lost disk, or skipped pin checkpoint) still accepts uploads when
//!   asked and serves bodies it holds, never sends `BlobBody::None` and never
//!   sends a covering `BlobBody::Names`. It becomes whole ([`BlobOutput::Whole`])
//!   only after merging complete covering name lists from `w(n)` **other**
//!   whole members of the current member set (or `w(n)` whole members for a
//!   learner) whose pin checkpoints have reached all required starting
//!   positions, and holding every listed body (unless `w(n)` whole members of
//!   the current member set confirm absence on post-list checks). During a
//!   membership change, each proposed member verifies wholeness for the
//!   registration's nonce via a separate check round without dropping its own
//!   wholeness flag.
//!
//! Every internal table is strictly bounded by [`BlobConfig`] and
//! [`BlobMembers`]. Failed store operations are never retried: the copier emits
//! [`BlobOutput::Stopped`] once and ignores all later work.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use zr_base::{Rng, crc32c};
use zr_core::{BlobRef, BlobWriteId, Nanos, Refusal, RefusalCode};

use super::config::BlobConfig;
use super::key;
use super::message::{BlobBody, BlobMessage, BlobName};
use crate::config::MAX_REPLICAS;
use crate::members::{GroupArea, GroupRecord, MemberRole, Members, NO_NODE};
use crate::message::{Body, Message};
use crate::replica::Role;

/// Exact member identity: `(node_id, stint)`.
type PeerId = (u16, u64);

/// Canonical ordering wrapper for [`BlobRef`] so every map and set iterates in
/// deterministic `(hash, len)` order.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BlobKey {
    hash: [u8; 32],
    len: u64,
}

impl From<BlobRef> for BlobKey {
    fn from(blob: BlobRef) -> Self {
        Self {
            hash: blob.hash,
            len: blob.len,
        }
    }
}

impl From<BlobKey> for BlobRef {
    fn from(k: BlobKey) -> Self {
        Self {
            hash: k.hash,
            len: k.len,
        }
    }
}

/// Active blob-wholeness question for an open membership registration.
///
/// Produced by [`crate::Replica::blob_whole_question`] on the primary while a
/// membership change waits for clause 3 wholeness confirmation and consumed by
/// [`BlobCopier::sync_whole_question`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobWholeQuestion {
    /// Membership epoch in which the change is registered.
    pub epoch: u32,
    /// Group view in which the primary is asking.
    pub view: u64,
    /// Strictly monotonic non-zero nonce bound to the open registration.
    pub nonce: u64,
    /// Committed log position whose blob references peers must have pinned
    /// before answering whole.
    pub pin_lsn: u64,
    /// Proposed members `(node, stint)` that have not yet answered whole for
    /// `(epoch, view, nonce)`.
    pub missing: Vec<(u16, u64)>,
}

/// Stateless epoch-notice responder for a retired partition directory when a
/// peer blob message arrives from an earlier epoch.
///
/// Mirrors [`crate::retired_notice`] for [`BlobMessage`] frames so a retired
/// node that has already dropped its live [`BlobCopier`] still returns a
/// [`Body::Epoch`] notice carrying the retiring [`GroupRecord`].
pub fn retired_blob_notice(
    cluster_id: u64,
    partition: u32,
    area: &GroupArea,
    message: &BlobMessage,
) -> Option<Message> {
    if area.role != MemberRole::Retired
        || area.node == NO_NODE
        || message.cluster_id != cluster_id
        || message.partition != partition
        || message.from == area.node
        || message.from == NO_NODE
        || message.epoch >= area.record.epoch
    {
        return None;
    }
    Some(Message {
        cluster_id,
        partition,
        from: area.node,
        epoch: area.record.epoch,
        stint: area.stint,
        view: area.record.first_view,
        body: Body::Epoch {
            record: area.record.to_bytes(),
        },
    })
}

/// One replica set, or two overlapping sets during a membership change, keyed
/// by exact `(node, stint)` identity.
///
/// Upload durability (R1) requires a strict majority (`quorum_of(n) = n / 2 + 1`)
/// in `current` and, while `next` is active, in `next` simultaneously. Absence
/// voting (R2) and wholeness name-list sync (R3) use `whole_quorum_of(n) =
/// n - quorum_of(n) + 1` over `current` only, which intersects every upload
/// quorum of `current` (`quorum_of(n) + whole_quorum_of(n) = n + 1`) for both
/// odd and even group sizes (for example, `w(2) = 1` and `w(4) = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobMembers {
    current: Vec<PeerId>,
    next: Option<Vec<PeerId>>,
    all: Vec<PeerId>,
}

impl BlobMembers {
    /// Builds a single active replica set from distinct node numbers with
    /// stint `0`.
    pub fn single(replicas: impl IntoIterator<Item = u16>) -> Result<BlobMembers, &'static str> {
        Self::single_stints(replicas.into_iter().map(|r| (r, 0)))
    }

    /// Builds a single active replica set containing nodes `0..count` with
    /// stint `0`.
    pub fn group(count: u16) -> Result<BlobMembers, &'static str> {
        Self::single(0..count)
    }

    /// Builds a single active replica set from distinct `(node, stint)` pairs.
    pub fn single_stints(
        members: impl IntoIterator<Item = (u16, u64)>,
    ) -> Result<BlobMembers, &'static str> {
        let current = normalize_stint_set(members)?;
        let all = current.clone();
        Ok(BlobMembers {
            current,
            next: None,
            all,
        })
    }

    /// Builds a single active replica set from a consensus [`Members`] list.
    pub fn from_members(members: &Members) -> Result<BlobMembers, &'static str> {
        Self::single_stints(members.as_slice().iter().map(|m| (m.node, m.stint)))
    }

    /// Builds a joint membership configuration with stint `0` requiring R1
    /// quorum in both `current` and `next`.
    pub fn joint(
        current: impl IntoIterator<Item = u16>,
        next: impl IntoIterator<Item = u16>,
    ) -> Result<BlobMembers, &'static str> {
        Self::joint_stints(
            current.into_iter().map(|r| (r, 0)),
            next.into_iter().map(|r| (r, 0)),
        )
    }

    /// Builds a joint membership configuration keyed by `(node, stint)`
    /// requiring R1 quorum in both `current` and `next`.
    pub fn joint_stints(
        current: impl IntoIterator<Item = (u16, u64)>,
        next: impl IntoIterator<Item = (u16, u64)>,
    ) -> Result<BlobMembers, &'static str> {
        let current = normalize_stint_set(current)?;
        let next = normalize_stint_set(next)?;
        let mut all = BTreeSet::new();
        for &r in &current {
            all.insert(r);
        }
        for &r in &next {
            all.insert(r);
        }
        Ok(BlobMembers {
            current,
            next: Some(next),
            all: all.into_iter().collect(),
        })
    }

    /// Builds a joint membership configuration from two consensus [`Members`]
    /// lists.
    pub fn from_joint_members(
        current: &Members,
        next: &Members,
    ) -> Result<BlobMembers, &'static str> {
        Self::joint_stints(
            current.as_slice().iter().map(|m| (m.node, m.stint)),
            next.as_slice().iter().map(|m| (m.node, m.stint)),
        )
    }

    /// Returns a copy of this configuration with any proposed (`next`) set
    /// stripped.
    pub fn without_next(&self) -> BlobMembers {
        BlobMembers {
            current: self.current.clone(),
            next: None,
            all: self.current.clone(),
        }
    }

    /// Returns the sorted current `(node, stint)` member set.
    pub fn current(&self) -> &[(u16, u64)] {
        &self.current
    }

    /// Returns the sorted proposed `(node, stint)` member set, if a membership
    /// change is active at the primary.
    pub fn next(&self) -> Option<&[(u16, u64)]> {
        self.next.as_deref()
    }

    /// Returns whether `(node, stint)` belongs to any active set.
    pub fn contains(&self, node: u16, stint: u64) -> bool {
        self.all.binary_search(&(node, stint)).is_ok()
    }

    /// Returns whether `(node, stint)` belongs to the `current` member set.
    pub fn contains_current(&self, node: u16, stint: u64) -> bool {
        self.current.binary_search(&(node, stint)).is_ok()
    }

    /// Returns whether `(node, stint)` belongs to the proposed (`next`) member
    /// set.
    pub fn contains_next(&self, node: u16, stint: u64) -> bool {
        self.next
            .as_ref()
            .is_some_and(|s| s.binary_search(&(node, stint)).is_ok())
    }

    /// Returns whether `node` appears in any active set under any stint.
    pub fn contains_node(&self, node: u16) -> bool {
        self.all.iter().any(|&(n, _)| n == node)
    }

    /// Returns whether `node` is listed in an active set with a stint other
    /// than `stint`.
    pub fn stint_mismatch(&self, node: u16, stint: u64) -> bool {
        self.contains_node(node) && !self.contains(node, stint)
    }

    /// Returns the stint recorded for `node` in `current`, or in `next` if not
    /// in `current`.
    pub fn stint_of(&self, node: u16) -> Option<u64> {
        self.current
            .iter()
            .find(|&&(n, _)| n == node)
            .or_else(|| {
                self.next
                    .as_ref()
                    .and_then(|s| s.iter().find(|&&(n, _)| n == node))
            })
            .map(|&(_, s)| s)
    }

    /// Returns the strict-majority upload quorum size (`count / 2 + 1`) for a
    /// set of `count` replicas.
    pub const fn quorum_of(count: usize) -> usize {
        count / 2 + 1
    }

    /// Returns the whole-replica intersection threshold
    /// (`count - quorum_of(count) + 1`) for a set of `count` replicas.
    ///
    /// Every subset of size `whole_quorum_of(n)` intersects every R1 quorum of
    /// size `quorum_of(n)` in at least one replica.
    pub const fn whole_quorum_of(count: usize) -> usize {
        if count == 0 {
            0
        } else {
            count - Self::quorum_of(count) + 1
        }
    }

    /// Returns whether `holds` is true for at least an R1 upload quorum
    /// (`quorum_of`) in `current` and, when active, in `next`.
    pub fn has_quorum(&self, holds: impl Fn((u16, u64)) -> bool) -> bool {
        set_threshold(
            &self.current,
            Self::quorum_of(self.current.len()),
            None,
            &holds,
        ) && self
            .next
            .as_ref()
            .is_none_or(|s| set_threshold(s, Self::quorum_of(s.len()), None, &holds))
    }

    /// Returns whether `holds` is true for at least `whole_quorum_of(n)`
    /// members of `current` (R2 absence threshold; never counts `next` or
    /// learners).
    pub fn has_whole_quorum(&self, holds: impl Fn((u16, u64)) -> bool) -> bool {
        set_threshold(
            &self.current,
            Self::whole_quorum_of(self.current.len()),
            None,
            &holds,
        )
    }

    /// Returns whether `holds` is true for at least `whole_quorum_of(n)`
    /// members of `current` **other than** `exclude` (R3 sync threshold; for a
    /// learner not in `current`, `exclude` is absent so all `w(n)` come from
    /// `current`).
    pub fn has_sync_quorum(&self, exclude: (u16, u64), holds: impl Fn((u16, u64)) -> bool) -> bool {
        set_threshold(
            &self.current,
            Self::whole_quorum_of(self.current.len()),
            Some(exclude),
            &holds,
        )
    }

    /// Iterates over all distinct `(node, stint)` peers in `current ∪ next`
    /// other than `self_peer` in ascending order without allocating.
    pub fn peers(&self, self_peer: (u16, u64)) -> impl Iterator<Item = (u16, u64)> + '_ {
        self.all.iter().copied().filter(move |&r| r != self_peer)
    }

    /// Iterates over all `(node, stint)` peers in `current` other than
    /// `self_peer` in ascending order without allocating.
    pub fn current_peers(&self, self_peer: (u16, u64)) -> impl Iterator<Item = (u16, u64)> + '_ {
        self.current
            .iter()
            .copied()
            .filter(move |&r| r != self_peer)
    }
}

fn normalize_stint_set(
    members: impl IntoIterator<Item = PeerId>,
) -> Result<Vec<PeerId>, &'static str> {
    let mut set = Vec::new();
    for m in members {
        if set.len() >= MAX_REPLICAS as usize {
            return Err("too many replicas in member set");
        }
        set.push(m);
    }
    if set.is_empty() {
        return Err("member set is empty");
    }
    set.sort_unstable();
    for pair in set.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err("duplicate replica in member set");
        }
    }
    Ok(set)
}

fn set_threshold(
    set: &[PeerId],
    need: usize,
    exclude: Option<PeerId>,
    holds: &impl Fn(PeerId) -> bool,
) -> bool {
    if need == 0 {
        return true;
    }
    let mut count = 0usize;
    for &r in set {
        if exclude == Some(r) {
            continue;
        }
        if holds(r) {
            count += 1;
            if count >= need {
                return true;
            }
        }
    }
    false
}

/// Initial wholeness state of a replica's blob store at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobStart {
    /// The local blob store is already whole (clean startup with an intact
    /// store, or a brand-new group with an empty log).
    Whole,
    /// The local blob store is not whole (new store beside a non-empty log,
    /// lost disk, or a pin checkpoint brought forward past unread records) and
    /// must merge name lists from `f + 1` other whole replicas whose pins have
    /// reached every `(partition, lsn)` pair in `pins`.
    NotWhole {
        /// Starting pin positions `(partition, lsn)` that each peer's list
        /// must cover. Distinct partition numbers, at most
        /// [`BlobConfig::partitions`].
        pins: Vec<(u32, u64)>,
    },
}

/// Correlation token identifying one store operation emitted by [`BlobCopier`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobOpId(pub u64);

/// Metadata for a blob held durably in the local store.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlobStat {
    /// SHA-256 digest of the blob's content.
    pub sha256: [u8; 32],
    /// Expiry timestamp in nanoseconds since epoch, or `0` if kept permanently.
    pub expires: u64,
}

/// Result of reading raw bytes of a blob for a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRead {
    /// Current durable metadata of the blob.
    pub stat: BlobStat,
    /// Raw bytes read starting at the requested offset (passed through without
    /// copying).
    pub data: Bytes,
}

/// One store operation requested by [`BlobCopier`].
///
/// Each variant maps directly onto the local blob store interface. The driver
/// carries it out and delivers the outcome to [`BlobCopier::store_done`] with
/// the matching [`BlobOpId`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobOp {
    /// Inspect whether `blob` is held durably (`BlobStore::stat`).
    Stat {
        /// The blob to inspect.
        blob: BlobRef,
    },
    /// Read up to `len` raw bytes of `blob` starting at `offset` together with
    /// its metadata (`BlobStore::stat` + `BlobStore::read_raw`).
    ReadRaw {
        /// The blob to read.
        blob: BlobRef,
        /// Byte offset inside the body.
        offset: u64,
        /// Maximum number of bytes to read (`>= 1` and `<= config.chunk`).
        len: usize,
    },
    /// Begin staging an incoming copy of a blob (`BlobStore::begin`).
    Begin,
    /// Append sequential verified bytes to an in-progress copy
    /// (`BlobStore::write`).
    Write {
        /// Write handle from [`BlobDone::Begun`].
        id: BlobWriteId,
        /// Slice of decoded chunk bytes (zero-copy).
        data: Bytes,
    },
    /// Verify total length and SHA-256 of an in-progress copy and make it
    /// durable under `blob` (`BlobStore::finish_copy`).
    ///
    /// An `expires` of `0` keeps the blob permanently; a non-zero timestamp
    /// stages it until at least that time, keeping permanent status or any
    /// later expiry if the blob is already stored. The returned
    /// [`BlobDone::Finished`] expiry must cover `expires`.
    FinishCopy {
        /// Write handle from [`BlobDone::Begun`].
        id: BlobWriteId,
        /// Target blob name and expected byte length.
        blob: BlobRef,
        /// Expected SHA-256 digest of the content.
        sha256: [u8; 32],
        /// Expiry timestamp, or `0` to keep permanently.
        expires: u64,
    },
    /// Verify a locally held copy and extend its staged expiry (or promote it
    /// to permanent when `expires == 0`) in place without re-transferring its
    /// bytes (`BlobStore::restage`).
    Restage {
        /// Target blob name and expected byte length.
        blob: BlobRef,
        /// Expected content SHA-256 when known from an offer.
        expected_sha256: Option<[u8; 32]>,
        /// Requested expiry timestamp, or `0` to keep permanently.
        expires: u64,
    },
    /// Abandon an in-progress incoming copy (`BlobStore::abort`).
    ///
    /// The write-concurrency slot remains reserved until the driver reports
    /// [`BlobDone::Done`] for this operation.
    Abort {
        /// Write handle from [`BlobDone::Begun`].
        id: BlobWriteId,
    },
    /// List up to `max` durable blobs (kept and staged) strictly after `after`
    /// in canonical `(hash, len)` order (`BlobStore::names`).
    Names {
        /// Exclusive lower bound, or `None` to start from the first blob.
        after: Option<BlobRef>,
        /// Maximum number of entries to return (`>= 1`).
        max: usize,
    },
}

/// Completion reported back to [`BlobCopier::store_done`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobDone {
    /// Result of [`BlobOp::Stat`].
    Stat(Option<BlobStat>),
    /// Result of [`BlobOp::ReadRaw`], or `None` if the blob is not held.
    ReadRaw(Option<BlobRead>),
    /// Result of [`BlobOp::Begin`].
    Begun(BlobWriteId),
    /// Result of [`BlobOp::Write`] or [`BlobOp::Abort`].
    Done,
    /// Result of [`BlobOp::FinishCopy`] when the body passed verification and
    /// is now durable.
    Finished {
        /// Effective expiry now stored (`0` = kept permanently); must cover the
        /// requested `expires`.
        expires: u64,
    },
    /// Result of [`BlobOp::FinishCopy`] when the written length or SHA-256
    /// did not match. The write handle was consumed and nothing was stored.
    Mismatch,
    /// Result of [`BlobOp::Begin`] or [`BlobOp::FinishCopy`] when the store
    /// temporarily has no room for another staged blob. Not a fatal failure.
    Full,
    /// Result of [`BlobOp::Names`].
    Names {
        /// Entries in strictly increasing `(hash, len)` order.
        entries: Vec<BlobName>,
        /// Whether no further blobs follow the last entry.
        end: bool,
    },
    /// Result of [`BlobOp::Stat`] or [`BlobOp::ReadRaw`] when the local copy
    /// failed integrity checks and was quarantined locally. `expires` is `0`
    /// when a permanent copy was quarantined, or the quarantined staged copy's
    /// expiry timestamp (`> 0`). Schedules background repair from peers without
    /// stopping the copier.
    Corrupt {
        /// Minimum retention required for the repaired copy (`0` = permanent).
        expires: u64,
    },
    /// A storage write, sync, read, or corruption error. Stops the copier
    /// permanently without retry.
    Failed,
}

/// One effect produced by [`BlobCopier`], for the driver to carry out in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobOutput {
    /// Send a wire message to replica `to`.
    Send {
        /// Destination node number.
        to: u16,
        /// The blob replication message.
        message: BlobMessage,
    },
    /// Carry out a store operation and report completion with `id`.
    Store {
        /// Operation token passed back to [`BlobCopier::store_done`].
        id: BlobOpId,
        /// Store operation to run.
        op: BlobOp,
    },
    /// An upload passed to [`BlobCopier::offer`] is now held durably by a
    /// quorum (`f + 1` in each active member set) with a covering expiry.
    Held {
        /// Caller offer identifier.
        id: u64,
        /// Replicated blob reference.
        blob: BlobRef,
        /// Effective local expiry (`0` = kept permanently).
        expires: u64,
    },
    /// An upload passed to [`BlobCopier::offer`] did not reach quorum (timed
    /// out, failed local confirmation, or was cancelled on step-down or epoch
    /// advance).
    TimedOut {
        /// Caller offer identifier.
        id: u64,
        /// Blob reference that did not complete.
        blob: BlobRef,
        /// Refusal reason (`RefusalCode::Overloaded` or `RefusalCode::NotLeader`).
        refusal: Refusal,
    },
    /// A blob requested via [`BlobCopier::want`] is now durable locally and
    /// verified.
    Fetched {
        /// Fetched blob reference.
        blob: BlobRef,
        /// Effective local expiry (`0` = kept permanently).
        expires: u64,
    },
    /// A blob requested via [`BlobCopier::want`] is absent on `w(n) = n - q(n) + 1`
    /// whole members of the `current` member list.
    Absent {
        /// Missing blob reference.
        blob: BlobRef,
    },
    /// A client read registered with [`BlobCopier::load`] can now read `blob`
    /// from the local store.
    LoadReady {
        /// Caller load identifier.
        id: u64,
        /// Available blob reference.
        blob: BlobRef,
        /// Effective local expiry (`0` = kept permanently).
        expires: u64,
    },
    /// A client read registered with [`BlobCopier::load`] failed because the
    /// blob is absent (`NotFound`) or timed out (`Overloaded`).
    LoadFailed {
        /// Caller load identifier.
        id: u64,
        /// Blob reference.
        blob: BlobRef,
        /// Refusal reason.
        refusal: Refusal,
    },
    /// This replica finished merging covering name lists from `f + 1` other
    /// whole replicas and holds every listed body; it is now whole.
    Whole,
    /// A peer sent `Have` carrying a tenant-secret `scope` check value that
    /// differs from this replica's [`BlobConfig::scope`]. Reported once per
    /// peer until that peer's scope changes.
    ScopeMismatch {
        /// Sender node number.
        peer: u16,
        /// Mismatched check value sent by `peer`.
        scope: u64,
    },
    /// A peer sent a blob message from an earlier membership epoch. The driver
    /// should send the current [`crate::GroupRecord`] in a [`Body::Epoch`]
    /// notice to `to`.
    EpochNotice {
        /// Destination node number.
        to: u16,
    },
    /// A proposed member (or this primary itself) confirmed wholeness for the
    /// active membership registration. The driver should pass this to
    /// [`crate::Replica::note_blob_whole`].
    WholeReported {
        /// Epoch of the open membership change.
        epoch: u32,
        /// View in which wholeness was checked.
        view: u64,
        /// Reporting node number.
        node: u16,
        /// Reporting node stint.
        stint: u64,
        /// Nonce bound to the open membership change.
        nonce: u64,
    },
    /// A store operation failed; the copier has stopped permanently and will
    /// emit no further outputs.
    Stopped,
}

/// Deterministic event counters recorded by [`BlobCopier`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlobCounters {
    /// Offers acknowledged with [`BlobOutput::Held`].
    pub offers_held: u64,
    /// Offers ended with [`BlobOutput::TimedOut`].
    pub offers_timed_out: u64,
    /// Pin-follower wants completed with [`BlobOutput::Fetched`].
    pub wants_fetched: u64,
    /// Pin-follower wants concluded with [`BlobOutput::Absent`].
    pub wants_absent: u64,
    /// Client loads completed with [`BlobOutput::LoadReady`].
    pub loads_ready: u64,
    /// Client loads concluded with `NotFound`.
    pub loads_absent: u64,
    /// Client loads ended with `Overloaded` on timeout.
    pub loads_timed_out: u64,
    /// Incoming chunks rejected for CRC-32C failure, SHA-256 mismatch, or
    /// sub-minimum non-EOF length.
    pub bad_chunks: u64,
    /// Finished copies rejected by the store for length or SHA-256 mismatch.
    pub bad_bodies: u64,
    /// `Have` messages dropped because `scope` differed from local config.
    pub scope_mismatches: u64,
    /// Messages dropped for wrong cluster/partition/sender, wrong epoch or
    /// view, stale `ask`, or malformed bounds.
    pub dropped_messages: u64,
    /// Same-epoch messages dropped because the sender's stint did not match
    /// the stint recorded for that node.
    pub stint_mismatches: u64,
    /// Lower-epoch notices requested via [`BlobOutput::EpochNotice`].
    pub epoch_notices_sent: u64,
    /// Offers refused because this replica was not the active ready primary.
    pub non_primary_offers_refused: u64,
    /// Peer requests dropped because `taking` or `serving` was at its bound.
    pub dropped_overloaded: u64,
    /// Incoming copies backed off after [`BlobDone::Full`].
    pub store_full: u64,
    /// Local store reads or stats that reported [`BlobDone::Corrupt`] (or
    /// [`BlobCopier::note_corrupt`]) and triggered background peer repair.
    pub damaged_local: u64,
    /// Unexpected or mismatched [`BlobCopier::store_done`] completions.
    pub anomalies: u64,
}

/// Returns whether a durable copy with expiry `held` satisfies a requirement of
/// `required`. Expiry `0` means kept permanently and covers every value.
fn expiry_covers(held: u64, required: u64) -> bool {
    held == 0 || (required != 0 && held >= required)
}

/// Joins two expiries, returning the longer retention (`0` = permanent).
fn merge_expiry(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

/// Joins an optional expiry with a concrete expiry.
fn merge_opt_expiry(a: Option<u64>, b: u64) -> Option<u64> {
    Some(match a {
        Some(prev) => merge_expiry(prev, b),
        None => b,
    })
}

/// Converts a nanosecond retry interval into a positive millisecond hint.
fn retry_ms(retry: Nanos) -> u32 {
    let ms = retry.div_ceil(1_000_000).max(1);
    ms.min(u64::from(u32::MAX)) as u32
}

/// Validates and sorts a list of `(partition, lsn)` sync pins.
fn validate_pins(
    pins: Vec<(u32, u64)>,
    max_partitions: usize,
) -> Result<Vec<(u32, u64)>, &'static str> {
    if pins.len() > max_partitions {
        return Err("more partitions than configured");
    }
    let mut sorted = pins;
    sorted.sort_unstable_by_key(|&(p, _)| p);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err("duplicate partition in sync pins");
        }
    }
    Ok(sorted)
}

fn is_strictly_sorted_pins(pins: &[(u32, u64)]) -> bool {
    pins.windows(2).all(|w| w[0].0 < w[1].0)
}

fn is_strictly_sorted_names(entries: &[BlobName]) -> bool {
    entries
        .windows(2)
        .all(|w| key(&w[0].blob) < key(&w[1].blob))
}

struct HaveMsg {
    from: PeerId,
    view: u64,
    ask: u64,
    scope: u64,
    blob: BlobRef,
    sha256: [u8; 32],
    expires: u64,
}

struct ChunkMsg {
    from: PeerId,
    ask: u64,
    blob: BlobRef,
    sha256: [u8; 32],
    expires: u64,
    offset: u64,
    crc: u32,
    chunk: Bytes,
}

struct NamesReply {
    from: PeerId,
    ask: u64,
    covers: bool,
    end: bool,
    entries: Vec<BlobName>,
}

struct TaskStatOp {
    key: BlobKey,
    from_sync_budget: bool,
    stat_seq: u64,
    issued_whole_gen: Option<u64>,
}

struct HaveStatOp {
    from: PeerId,
    key: BlobKey,
    stat_seq: u64,
    issued_whole_gen: Option<u64>,
}

struct ServeChunkOp {
    to: PeerId,
    epoch: u32,
    ask: u64,
    blob: BlobRef,
    offset: u64,
    requested: usize,
    issued_whole_gen: Option<u64>,
}

struct ServeEndOp {
    to: PeerId,
    epoch: u32,
    ask: u64,
    blob: BlobRef,
    issued_whole_gen: Option<u64>,
}

struct ServeNamesOp {
    to: PeerId,
    epoch: u32,
    min_view: u64,
    ask: u64,
    after: Option<BlobRef>,
    max: usize,
    issued_whole_gen: Option<u64>,
}

struct CopyWriteOp {
    key: BlobKey,
    attempt: u64,
    write_id: BlobWriteId,
    len: u64,
}

struct CopyFinishOp {
    key: BlobKey,
    attempt: u64,
    sha256: [u8; 32],
    requested_expires: u64,
}

struct Offer {
    epoch: u32,
    view: u64,
    blob: BlobRef,
    sha256: [u8; 32],
    expires: u64,
    effective_expires: u64,
    stat_op: BlobOpId,
    local_confirmed: bool,
    holders: BTreeSet<PeerId>,
    peer_asks: BTreeMap<PeerId, u64>,
    /// Next byte offset a peer must reach before extending `deadline` again.
    peer_next_offset: BTreeMap<PeerId, u64>,
    peer_last_want: BTreeMap<PeerId, Nanos>,
    /// Proposed member sets that were dropped or replaced while this offer
    /// was open, at most [`OFFER_DROPPED_SETS`]. The offer needs an R1 quorum
    /// of each until it ends: see [`BlobCopier::set_proposed`].
    dropped_next: Vec<Arc<[PeerId]>>,
    next_send: Nanos,
    deadline: Nanos,
}

impl Offer {
    /// Whether the holders are an R1 quorum of every member set this offer
    /// answers for: the sets of `members` and every proposed set dropped
    /// while it was open.
    fn has_quorum(&self, members: &BlobMembers) -> bool {
        let holds = |r: PeerId| self.holders.contains(&r);
        members.has_quorum(holds)
            && self
                .dropped_next
                .iter()
                .all(|set| set_threshold(set, BlobMembers::quorum_of(set.len()), None, &holds))
    }
}

/// Most dropped proposed sets one open offer keeps. An offer that would need
/// one more ends with [`RefusalCode::Overloaded`], and its caller tries again.
const OFFER_DROPPED_SETS: usize = 4;

#[derive(Copy, Clone)]
struct OfferReply {
    epoch: u32,
    view: u64,
    ask: u64,
    sha256: [u8; 32],
    expires: u64,
    deadline: Nanos,
}

struct LoadWaiter {
    key: BlobKey,
    started_seq: u64,
    deadline: Nanos,
}

#[derive(Copy, Clone, Default)]
struct PeerTrack {
    strikes: u32,
    cooldown_until: Nanos,
}

impl PeerTrack {
    fn record_failure(&mut self, now: Nanos, retry: Nanos, pause: Nanos) {
        let shift = self.strikes.min(16);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let wait = retry.saturating_mul(factor).min(pause);
        self.strikes = self.strikes.saturating_add(1);
        self.cooldown_until = self.cooldown_until.max(now.saturating_add(wait));
    }

    fn record_pause(&mut self, now: Nanos, pause: Nanos) {
        self.strikes = self.strikes.saturating_add(1);
        self.cooldown_until = self.cooldown_until.max(now.saturating_add(pause));
    }

    fn record_success(&mut self) {
        self.strikes = 0;
        self.cooldown_until = 0;
    }
}

struct InFlightChunk {
    peer: PeerId,
    ask: u64,
    /// Monotonic sequence number when this `ask` was first sent. Preserved on
    /// same-`ask` retries so a delayed `None` cannot satisfy a newer waiter.
    sent_seq: u64,
    expected_len: u64,
    backoff: Nanos,
    retry_at: Nanos,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum WriteState {
    Idle,
    Beginning,
    Ready { id: BlobWriteId },
    Writing { id: BlobWriteId, len: u64 },
    Finishing,
}

struct Transfer {
    attempt: u64,
    source_peer: Option<PeerId>,
    expected_sha256: Option<[u8; 32]>,
    copy_expires: Option<u64>,
    peer_chunk: Option<u64>,
    written: u64,
    write_state: WriteState,
    in_flight: BTreeMap<u64, InFlightChunk>,
    buffered: BTreeMap<u64, Bytes>,
    contributors: BTreeSet<PeerId>,
    saw_sha_conflict: bool,
    last_progress: Nanos,
}

impl Transfer {
    fn new(attempt: u64, now: Nanos) -> Self {
        Self {
            attempt,
            source_peer: None,
            expected_sha256: None,
            copy_expires: None,
            peer_chunk: None,
            written: 0,
            write_state: WriteState::Idle,
            in_flight: BTreeMap::new(),
            buffered: BTreeMap::new(),
            contributors: BTreeSet::new(),
            saw_sha_conflict: false,
            last_progress: now,
        }
    }

    fn writing_end(&self) -> u64 {
        match self.write_state {
            WriteState::Writing { len, .. } => self.written.saturating_add(len),
            _ => self.written,
        }
    }

    fn window_used(&self) -> usize {
        let in_write = usize::from(matches!(self.write_state, WriteState::Writing { .. }));
        self.in_flight.len() + self.buffered.len() + in_write
    }

    fn has_store_op_in_flight(&self) -> bool {
        matches!(
            self.write_state,
            WriteState::Beginning | WriteState::Writing { .. } | WriteState::Finishing
        )
    }

    fn prune_written_buffered(&mut self) {
        let written = self.written;
        self.buffered
            .retain(|&off, data| off.saturating_add(data.len() as u64) > written);
    }

    fn has_buffered_covering(&self, pos: u64) -> bool {
        self.buffered
            .range(..=pos)
            .any(|(&off, data)| off.saturating_add(data.len() as u64) > pos)
    }

    fn take_buffered_covering(&mut self, pos: u64) -> Option<Bytes> {
        let best_off = self
            .buffered
            .range(..=pos)
            .filter_map(|(&off, data)| {
                let end = off.saturating_add(data.len() as u64);
                (end > pos).then_some((end, off))
            })
            .max()
            .map(|(_, off)| off)?;
        let data = self.buffered.remove(&best_off)?;
        let skip = (pos - best_off) as usize;
        if skip == 0 {
            Some(data)
        } else {
            Some(data.slice(skip..))
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum StatState {
    /// No local `Stat` result has completed yet for this task.
    Unchecked,
    /// Confirmed absent in local store on a `Stat` issued at `stat_seq`.
    /// `whole_gen` is `Some(g)` only if this replica stayed whole throughout
    /// that `Stat` in epoch `g`.
    Absent {
        whole_gen: Option<u64>,
        stat_seq: u64,
    },
    /// Observed present locally with a shorter expiry than an active offer or
    /// sync entry required. Never trusted to short-circuit future `want`/`load`
    /// or `on_names` calls because a staged blob may be swept concurrently.
    PresentNeedsUpgrade,
}

struct FetchTask {
    blob: BlobRef,
    stat_state: StatState,
    /// Exact in-flight `(BlobOpId, issued_stat_seq)` for `TaskStat`, if any.
    pending_stat: Option<(BlobOpId, u64)>,
    /// Exact in-flight `(BlobOpId, issued_stat_seq)` for `Restage`, if any.
    pending_restage: Option<(BlobOpId, u64)>,
    /// Whether this task is waiting for a paced sync or question `Stat`
    /// (counted in `BlobCopier::needed_stat_count`).
    needs_paced_stat: bool,
    /// Whether another immediate `TaskStat` must be emitted once `pending_stat`
    /// completes (because a newer waiter arrived or `whole_gen` changed).
    needs_restat: bool,
    want_started_seq: Option<u64>,
    load_ids: BTreeSet<u64>,
    offer_reply: BTreeMap<PeerId, OfferReply>,
    sync_started_seq: Option<u64>,
    sync_min_expires: Option<u64>,
    question_started_seq: Option<u64>,
    question_min_expires: Option<u64>,
    repair_started_seq: Option<u64>,
    repair_min_expires: Option<u64>,
    min_expires: Option<u64>,
    have_sha256: Option<[u8; 32]>,
    known_holders: BTreeSet<PeerId>,
    /// Whole-replica `BlobBody::None` votes: `peer -> max Want sent_seq`.
    none_from: BTreeMap<PeerId, u64>,
    peer_track: BTreeMap<PeerId, PeerTrack>,
    rr_offset: usize,
    ready_at: Nanos,
    transfer: Option<Transfer>,
}

impl FetchTask {
    fn new(blob: BlobRef, stat_state: StatState, now: Nanos, rr_offset: usize) -> Self {
        Self {
            blob,
            stat_state,
            pending_stat: None,
            pending_restage: None,
            needs_paced_stat: false,
            needs_restat: false,
            want_started_seq: None,
            load_ids: BTreeSet::new(),
            offer_reply: BTreeMap::new(),
            sync_started_seq: None,
            sync_min_expires: None,
            question_started_seq: None,
            question_min_expires: None,
            repair_started_seq: None,
            repair_min_expires: None,
            min_expires: None,
            have_sha256: None,
            known_holders: BTreeSet::new(),
            none_from: BTreeMap::new(),
            peer_track: BTreeMap::new(),
            rr_offset,
            ready_at: now,
            transfer: None,
        }
    }

    fn is_wanted(&self) -> bool {
        self.want_started_seq.is_some()
    }

    fn is_sync(&self) -> bool {
        self.sync_started_seq.is_some()
    }

    fn is_question(&self) -> bool {
        self.question_started_seq.is_some()
    }

    fn is_repair(&self) -> bool {
        self.repair_started_seq.is_some()
    }

    fn has_waiters(&self) -> bool {
        self.is_wanted()
            || !self.load_ids.is_empty()
            || !self.offer_reply.is_empty()
            || self.is_sync()
            || self.is_question()
            || self.is_repair()
    }

    fn is_foreground(&self) -> bool {
        self.is_wanted()
            || !self.load_ids.is_empty()
            || !self.offer_reply.is_empty()
            || self.is_question()
            || self.is_repair()
    }

    fn recompute_offer_meta(&mut self) {
        let mut req: Option<u64> = None;
        for reply in self.offer_reply.values() {
            req = merge_opt_expiry(req, reply.expires);
        }
        if self.is_sync()
            && let Some(se) = self.sync_min_expires
        {
            req = merge_opt_expiry(req, se);
        }
        if self.is_question()
            && let Some(qe) = self.question_min_expires
        {
            req = merge_opt_expiry(req, qe);
        }
        if self.is_repair()
            && let Some(re) = self.repair_min_expires
        {
            req = merge_opt_expiry(req, re);
        }
        self.min_expires = req;
        let still_offered = self
            .have_sha256
            .is_some_and(|sha| self.offer_reply.values().any(|r| r.sha256 == sha));
        if !still_offered {
            self.have_sha256 = self.offer_reply.values().next().map(|r| r.sha256);
        }
    }

    fn can_transfer(&self) -> bool {
        matches!(self.stat_state, StatState::Absent { .. })
    }

    fn has_fresh_stat_for(&self, whole: bool, current_whole_gen: u64, started_seq: u64) -> bool {
        match self.stat_state {
            StatState::Absent {
                whole_gen,
                stat_seq,
            } => stat_seq >= started_seq && (!whole || whole_gen == Some(current_whole_gen)),
            StatState::Unchecked | StatState::PresentNeedsUpgrade => false,
        }
    }

    /// Returns the maximum `started_seq` across active absence-eligible
    /// waiters (`want`, `load`, `sync`, `question`), if any.
    fn max_waiter_seq(&self, loads: &BTreeMap<u64, LoadWaiter>) -> Option<u64> {
        let mut max_s: Option<u64> = None;
        let mut push = |s: u64| {
            max_s = Some(max_s.map_or(s, |m| m.max(s)));
        };
        if let Some(s) = self.want_started_seq {
            push(s);
        }
        if let Some(s) = self.sync_started_seq {
            push(s);
        }
        if let Some(s) = self.question_started_seq {
            push(s);
        }
        if let Some(s) = self.repair_started_seq {
            push(s);
        }
        for lid in &self.load_ids {
            if let Some(w) = loads.get(lid) {
                push(w.started_seq);
            }
        }
        max_s
    }

    /// A peer is completely exhausted (skipped by `choose_peer`) only when no
    /// `offer_reply` is waiting on it and its latest `None` vote covers every
    /// active waiter's `started_seq`.
    fn peer_exhausted(&self, peer: PeerId, loads: &BTreeMap<u64, LoadWaiter>) -> bool {
        if self.offer_reply.contains_key(&peer) {
            return false;
        }
        let Some(&vote_seq) = self.none_from.get(&peer) else {
            return false;
        };
        match self.max_waiter_seq(loads) {
            Some(need) => vote_seq >= need,
            // Offer-only task (from another peer): skip a peer that already
            // answered `None` since the offer task started.
            None => true,
        }
    }

    fn peer_has_stale_none(&self, peer: PeerId) -> bool {
        self.none_from.contains_key(&peer)
    }

    fn record_none(&mut self, peer: PeerId, sent_seq: u64) {
        self.none_from
            .entry(peer)
            .and_modify(|prev| *prev = (*prev).max(sent_seq))
            .or_insert(sent_seq);
    }
}

struct SyncInFlight {
    ask: u64,
    after: Option<BlobRef>,
    max: usize,
    backoff: Nanos,
    retry_at: Nanos,
}

struct SyncPeer {
    after: Option<BlobRef>,
    done: bool,
    next_send: Option<Nanos>,
    in_flight: Option<SyncInFlight>,
}

impl SyncPeer {
    fn new() -> Self {
        Self {
            after: None,
            done: false,
            next_send: None,
            in_flight: None,
        }
    }
}

struct SyncState {
    pins: Vec<(u32, u64)>,
    peers: BTreeMap<PeerId, SyncPeer>,
    reserved: usize,
    rr: usize,
}

/// Primary-side retry state for an active wholeness question.
struct ActiveQuestion {
    epoch: u32,
    view: u64,
    nonce: u64,
    pin_lsn: u64,
    missing: BTreeSet<PeerId>,
    next_send: Nanos,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum QuestionOrigin {
    /// Started locally by the primary to verify its own wholeness for its
    /// active membership change.
    PrimarySelf,
    /// Started on receipt of `WholeCheck` from the primary `(node, stint)`.
    Peer(PeerId),
}

/// Separate nonce-tagged wholeness check round that preserves `self.whole`.
struct QuestionRound {
    origin: QuestionOrigin,
    epoch: u32,
    view: u64,
    nonce: u64,
    pin_lsn: u64,
    /// `Some(whole_gen)` if this replica was whole and in `current` when the
    /// round started, allowing it to count itself as 1 of `w(n)` while whole.
    self_whole_gen: Option<u64>,
    peers: BTreeMap<PeerId, SyncPeer>,
    reserved: usize,
    rr: usize,
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct WholeAnswer {
    epoch: u32,
    view: u64,
    nonce: u64,
    whole_gen: u64,
}

struct HaveStatEntry {
    op_id: BlobOpId,
    epoch: u32,
    view: u64,
    ask: u64,
    sha256: [u8; 32],
    expires: u64,
}

struct RestageOp {
    key: BlobKey,
    stat_seq: u64,
    issued_whole_gen: Option<u64>,
    expected_sha256: Option<[u8; 32]>,
}

enum PendingOp {
    OfferStat { offer_id: u64, stat_seq: u64 },
    TaskStat(TaskStatOp),
    HaveStat(HaveStatOp),
    Restage(RestageOp),
    ServeEnd(ServeEndOp),
    ServeChunk(ServeChunkOp),
    ServeNames(ServeNamesOp),
    CopyBegin { key: BlobKey, attempt: u64 },
    CopyWrite(CopyWriteOp),
    CopyFinish(CopyFinishOp),
    CopyAbort,
}

/// Sans-IO state machine coordinating peer blob uploads, missing-blob pulls,
/// and wholeness name-list synchronization for one partition's replica group.
pub struct BlobCopier {
    config: BlobConfig,
    partition: u32,
    members: BlobMembers,
    epoch: u32,
    stint: u64,
    view: u64,
    member_role: MemberRole,
    is_primary: bool,
    loading_open_entry: bool,
    rng: Rng,
    whole: bool,
    whole_gen: u64,
    stopped: bool,
    next_op_id: u64,
    next_attempt_id: u64,
    next_seq: u64,
    task_rr: usize,

    pins: BTreeMap<u32, u64>,
    scope_mismatches: BTreeMap<PeerId, u64>,
    epoch_notice_at: BTreeMap<u16, Nanos>,

    offers: BTreeMap<u64, Offer>,
    offer_by_ask: BTreeMap<u64, u64>,
    offers_by_blob: BTreeMap<BlobKey, BTreeSet<u64>>,
    /// Proposed sets dropped in the current epoch while primary before a
    /// following [`BlobCopier::set_role`] call confirms whether the drop was an
    /// explicit change cancellation or the first half of a step-down. Any new
    /// offer opened in that window inherits these sets (or is refused with
    /// `Overloaded` if more than [`OFFER_DROPPED_SETS`] accumulate before role
    /// confirmation) so it can never complete on `current` alone.
    pending_dropped_next: Vec<Arc<[PeerId]>>,
    pending_dropped_overflow: bool,

    tasks: BTreeMap<BlobKey, FetchTask>,
    wanted_count: usize,
    taking_count: usize,
    sync_count: usize,
    question_count: usize,
    repair_count: usize,
    needed_stat_count: usize,
    active_count: usize,
    closing_writes: usize,
    restaging_count: usize,
    want_by_ask: BTreeMap<u64, (BlobKey, u64)>,

    loads: BTreeMap<u64, LoadWaiter>,

    serving_count: usize,
    sync_stat_count: usize,
    have_stats: BTreeMap<(PeerId, BlobKey), HaveStatEntry>,

    sync: Option<SyncState>,
    active_question: Option<ActiveQuestion>,
    question_round: Option<QuestionRound>,
    highest_question: (u64, u64),
    last_whole_answer: Option<WholeAnswer>,

    pending_ops: BTreeMap<BlobOpId, PendingOp>,

    counters: BlobCounters,
}

impl BlobCopier {
    /// Minimum accepted payload size in bytes for a non-EOF chunk when
    /// `config.chunk >= 4096`. For smaller configured chunks (such as in tests),
    /// the floor scales to `(config.chunk / 4).max(1)`.
    pub const MIN_NON_EOF_CHUNK: usize = 4096;

    /// Creates a new blob copier for `partition` using validated `config`,
    /// `members`, and initial wholeness `start`.
    ///
    /// Starts in [`Role::Backup`] (`is_primary == false`); the driver must
    /// call [`BlobCopier::set_role`] with [`Role::Primary`] before
    /// [`BlobCopier::offer`] will accept uploads.
    pub fn new(
        config: BlobConfig,
        partition: u32,
        members: BlobMembers,
        start: BlobStart,
    ) -> Result<BlobCopier, &'static str> {
        config.validate()?;
        let stint = members.stint_of(config.replica).unwrap_or(0);
        let member_role = if members.contains_current(config.replica, stint) {
            MemberRole::Member
        } else {
            MemberRole::Learner
        };
        let self_peer = (config.replica, stint);
        let (whole, whole_gen, sync) = match start {
            BlobStart::Whole => (true, 1, None),
            BlobStart::NotWhole { pins } => {
                let pins = validate_pins(pins, config.partitions)?;
                let mut peers = BTreeMap::new();
                for p in members.current_peers(self_peer) {
                    peers.insert(p, SyncPeer::new());
                }
                (
                    false,
                    0,
                    Some(SyncState {
                        pins,
                        peers,
                        reserved: 0,
                        rr: 0,
                    }),
                )
            }
        };
        let rng = Rng::new(config.seed);
        Ok(BlobCopier {
            config,
            partition,
            members,
            epoch: 0,
            stint,
            view: 0,
            member_role,
            is_primary: false,
            loading_open_entry: false,
            rng,
            whole,
            whole_gen,
            stopped: false,
            next_op_id: 1,
            next_attempt_id: 1,
            next_seq: 1,
            task_rr: 0,
            pins: BTreeMap::new(),
            scope_mismatches: BTreeMap::new(),
            epoch_notice_at: BTreeMap::new(),
            offers: BTreeMap::new(),
            offer_by_ask: BTreeMap::new(),
            offers_by_blob: BTreeMap::new(),
            pending_dropped_next: Vec::new(),
            pending_dropped_overflow: false,
            tasks: BTreeMap::new(),
            wanted_count: 0,
            taking_count: 0,
            sync_count: 0,
            question_count: 0,
            repair_count: 0,
            needed_stat_count: 0,
            active_count: 0,
            closing_writes: 0,
            restaging_count: 0,
            want_by_ask: BTreeMap::new(),
            loads: BTreeMap::new(),
            serving_count: 0,
            sync_stat_count: 0,
            have_stats: BTreeMap::new(),
            sync,
            active_question: None,
            question_round: None,
            highest_question: (0, 0),
            last_whole_answer: None,
            pending_ops: BTreeMap::new(),
            counters: BlobCounters::default(),
        })
    }

    /// Returns the copier's configuration.
    pub fn config(&self) -> &BlobConfig {
        &self.config
    }

    /// Returns the partition number carried in outgoing and validated on
    /// incoming [`BlobMessage`] headers.
    pub fn partition(&self) -> u32 {
        self.partition
    }

    /// Returns the active membership set(s).
    pub fn members(&self) -> &BlobMembers {
        &self.members
    }

    /// Returns the current membership epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns this replica's membership stint.
    pub fn stint(&self) -> u64 {
        self.stint
    }

    /// Returns the current fenced view number.
    pub fn view(&self) -> u64 {
        self.view
    }

    /// Returns this replica's membership role (`Member`, `Learner`, or `Retired`).
    pub fn member_role(&self) -> MemberRole {
        self.member_role
    }

    /// Returns whether this copier is currently authorized to accept primary
    /// uploads (in [`Role::Primary`] as an active [`MemberRole::Member`]).
    pub fn is_primary(&self) -> bool {
        self.is_primary
    }

    /// Returns whether this replica's blob store is currently whole.
    pub fn is_whole(&self) -> bool {
        self.whole
    }

    /// Returns whether the copier has permanently stopped after a store error.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Returns the number of open upload offers waiting for quorum.
    pub fn open_offers(&self) -> usize {
        self.offers.len()
    }

    /// Returns the number of distinct pin-follower wants currently unresolved.
    pub fn open_wants(&self) -> usize {
        self.wanted_count
    }

    /// Returns the number of client loads currently waiting on a fetch.
    pub fn open_loads(&self) -> usize {
        self.loads.len()
    }

    /// Returns the number of distinct peer-offered blobs queued or transferring.
    pub fn taking(&self) -> usize {
        self.taking_count
    }

    /// Returns the number of bodies actively transferring chunks from peers.
    pub fn active_transfers(&self) -> usize {
        self.active_count
    }

    /// Returns the number of `Want` chunk requests currently in flight across
    /// all active transfers.
    pub fn in_flight_chunks(&self) -> usize {
        self.want_by_ask.len()
    }

    /// Returns the number of local store read/stat/list operations currently in
    /// flight on behalf of peers.
    pub fn serving(&self) -> usize {
        self.serving_count
    }

    /// Returns the number of blobs discovered via name-list sync that have not
    /// yet been confirmed durable locally or absent on a whole quorum.
    pub fn sync_pending(&self) -> usize {
        self.sync_count
    }

    /// Returns the number of blobs discovered during an active wholeness check
    /// round that have not yet been confirmed durable locally or absent on a
    /// whole quorum.
    pub fn question_pending(&self) -> usize {
        self.question_count
    }

    /// Returns the number of locally quarantined blobs currently awaiting
    /// background repair from peers.
    pub fn repairing(&self) -> usize {
        self.repair_count
    }

    /// Returns the number of tracked pending store operations (including
    /// in-flight aborts).
    pub fn pending_ops(&self) -> usize {
        self.pending_ops.len()
    }

    /// Returns the copier's diagnostic counters.
    pub fn counters(&self) -> &BlobCounters {
        &self.counters
    }

    /// Minimum accepted payload size for a non-EOF chunk under this config.
    pub fn min_non_eof_chunk(&self) -> usize {
        if self.config.chunk >= Self::MIN_NON_EOF_CHUNK {
            Self::MIN_NON_EOF_CHUNK
        } else {
            (self.config.chunk / 4).max(1)
        }
    }

    /// Advances this replica's durable pin checkpoint for `partition`
    /// monotonically (never lowers an existing checkpoint).
    pub fn set_pin(&mut self, partition: u32, lsn: u64) -> Result<(), Refusal> {
        if self.stopped {
            return Err(stopped_refusal());
        }
        if let Some(cur) = self.pins.get_mut(&partition) {
            if lsn > *cur {
                *cur = lsn;
            }
            return Ok(());
        }
        if self.pins.len() >= self.config.partitions {
            return Err(self.overloaded());
        }
        self.pins.insert(partition, lsn);
        Ok(())
    }

    /// Transitions this replica to the not-whole state and begins merging name
    /// lists covering `pins` (merged monotonically with any already required
    /// sync pins) from `w(n)` other whole members of `current`.
    pub fn enter_not_whole(
        &mut self,
        now: Nanos,
        pins: Vec<(u32, u64)>,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        let validated = validate_pins(pins, self.config.partitions)?;
        let mut merged: BTreeMap<u32, u64> = BTreeMap::new();
        if let Some(existing) = &self.sync {
            for &(p, lsn) in &existing.pins {
                merged.insert(p, lsn);
            }
        }
        for (p, lsn) in validated {
            let entry = merged.entry(p).or_insert(0);
            if lsn > *entry {
                *entry = lsn;
            }
        }
        if merged.len() > self.config.partitions {
            return Err("more partitions than configured");
        }
        if self.stopped || self.member_role == MemberRole::Retired {
            return Ok(());
        }

        self.whole = false;
        self.whole_gen = self.whole_gen.wrapping_add(1);
        for task in self.tasks.values_mut() {
            if let StatState::Absent { whole_gen, .. } = &mut task.stat_state {
                *whole_gen = None;
            }
        }
        let mut peers = BTreeMap::new();
        for p in self.members.current_peers(self.self_peer()) {
            peers.insert(p, SyncPeer::new());
        }
        self.sync = Some(SyncState {
            pins: merged.into_iter().collect(),
            peers,
            reserved: 0,
            rr: 0,
        });
        self.drive_sync(now, out);
        Ok(())
    }

    /// Updates this replica's consensus role, fenced view number, and whether
    /// an inherited open membership entry is still being loaded from the log.
    ///
    /// Leaving [`Role::Primary`] immediately cancels every open R1 upload offer
    /// with [`RefusalCode::NotLeader`], strips any proposed member list, and
    /// clears any active primary wholeness question. Advancing `fence_view`
    /// prunes stale-view `Have` replies and aborts stale-view wholeness rounds.
    pub fn set_role(
        &mut self,
        now: Nanos,
        role: Role,
        fence_view: u64,
        loading_open_entry: bool,
        out: &mut Vec<BlobOutput>,
    ) {
        if self.stopped {
            return;
        }
        self.pending_dropped_next.clear();
        self.pending_dropped_overflow = false;
        let old_view = self.view;
        if fence_view > self.view {
            self.view = fence_view;
        }
        self.loading_open_entry = loading_open_entry;
        let now_primary = role == Role::Primary && self.member_role == MemberRole::Member;

        if self.is_primary && !now_primary {
            self.is_primary = false;
            self.cancel_all_offers(self.not_leader(), out);
            self.active_question = None;
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
            {
                self.clear_question_round(out);
            }
            if self.members.next().is_some() {
                let single = self.members.without_next();
                self.apply_members_update(now, single, out);
            }
        } else {
            self.is_primary = now_primary;
        }

        if self.view > old_view {
            let cur_view = self.view;
            // Cancel any open offers stamped for an older view.
            let stale_offers: Vec<u64> = self
                .offers
                .iter()
                .filter(|(_, o)| o.view < cur_view)
                .map(|(&id, _)| id)
                .collect();
            for id in stale_offers {
                let refusal = self.not_leader();
                self.fail_offer(id, refusal, out);
            }
            if self
                .active_question
                .as_ref()
                .is_some_and(|q| q.view < cur_view)
            {
                self.active_question = None;
            }
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.view < cur_view)
            {
                self.clear_question_round(out);
            }
            // Prune incoming `Have` replies from older views so a backup never
            // emits `Held` for a fenced primary after voting for a higher view.
            let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
            for key in keys {
                let mut emptied_taking = false;
                if let Some(task) = self.tasks.get_mut(&key)
                    && !task.offer_reply.is_empty()
                {
                    task.offer_reply.retain(|_, r| r.view >= cur_view);
                    if task.offer_reply.is_empty() {
                        emptied_taking = true;
                    }
                    task.recompute_offer_meta();
                }
                if emptied_taking {
                    self.taking_count -= 1;
                    self.cleanup_task_if_idle(key, out);
                }
            }
        }

        self.drive_question(now, out);
        self.maybe_finish_question(out);
    }

    /// Updates the primary's proposed member set from [`crate::Output::Proposed`].
    ///
    /// When `Some(next)` arrives, every already-open offer is immediately
    /// upgraded to require R1 quorum in both `current` and `next` and sends
    /// `Have` to any newly added learner. When `None` arrives, `next` is
    /// stripped for offers made from then on. An offer that was open under
    /// `next` keeps needing a quorum of it until the offer ends, whatever the
    /// driver calls next: a step-down reaches the copier as this call and a
    /// later [`BlobCopier::set_role`], and a tick or a `Held` may run between
    /// the two. Such an offer completes once both sets have their quorum, is
    /// cancelled by the role change, or ends at its deadline. No `Have` goes
    /// to a member that only the dropped set named, so an offer that needs
    /// such a member ends at its deadline and its caller tries again.
    pub fn set_proposed(
        &mut self,
        now: Nanos,
        epoch: u32,
        proposed: Option<&Members>,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        let next = proposed.map(|m| {
            m.as_slice()
                .iter()
                .map(|member| (member.node, member.stint))
                .collect::<Vec<_>>()
        });
        self.set_proposed_stints(now, epoch, next, out)
    }

    /// Updates the primary's proposed `(node, stint)` member set for `epoch`.
    pub fn set_proposed_stints(
        &mut self,
        now: Nanos,
        epoch: u32,
        proposed: Option<Vec<(u16, u64)>>,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        if self.stopped || epoch != self.epoch {
            return Ok(());
        }
        match proposed {
            Some(next) => {
                if !self.is_primary || self.member_role != MemberRole::Member {
                    return Ok(());
                }
                let joint =
                    BlobMembers::joint_stints(self.members.current().iter().copied(), next)?;
                self.apply_members_update(now, joint, out);
            }
            None => {
                self.active_question = None;
                if self
                    .question_round
                    .as_ref()
                    .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
                {
                    self.clear_question_round(out);
                }
                if self.members.next().is_some() {
                    let single = self.members.without_next();
                    self.apply_members_update(now, single, out);
                }
            }
        }
        Ok(())
    }

    /// Applies an authoritative membership record update from
    /// [`crate::Output::Members`].
    pub fn set_group_record(
        &mut self,
        now: Nanos,
        record: &GroupRecord,
        role: MemberRole,
        stint: u64,
        view: u64,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        let current = record
            .members
            .as_slice()
            .iter()
            .map(|m| (m.node, m.stint))
            .collect();
        self.set_epoch_members(now, record.epoch, view, stint, role, current, out)
    }

    /// Applies a membership epoch, view, stint, role, and `current` member
    /// list update.
    #[allow(clippy::too_many_arguments)]
    pub fn set_epoch_members(
        &mut self,
        now: Nanos,
        epoch: u32,
        view: u64,
        stint: u64,
        role: MemberRole,
        current: Vec<(u16, u64)>,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        let single = BlobMembers::single_stints(current)?;
        if self.stopped || epoch < self.epoch {
            return Ok(());
        }
        if role == MemberRole::Retired {
            self.set_retired(epoch, out);
            return Ok(());
        }
        if epoch == self.epoch {
            self.stint = stint;
            self.member_role = role;
            if view > self.view {
                self.view = view;
            }
            if role != MemberRole::Member && self.is_primary {
                self.is_primary = false;
                self.cancel_all_offers(self.not_leader(), out);
                self.active_question = None;
                if self
                    .question_round
                    .as_ref()
                    .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
                {
                    self.clear_question_round(out);
                }
            }
            let updated = if self.is_primary
                && let Some(next) = self.members.next()
            {
                BlobMembers::joint_stints(single.current().iter().copied(), next.iter().copied())?
            } else {
                single
            };
            self.apply_members_update(now, updated, out);
            return Ok(());
        }

        // Epoch strictly advanced.
        let keep_primary_role = self.is_primary && role == MemberRole::Member;
        self.epoch = epoch;
        self.stint = stint;
        self.view = view;
        self.member_role = role;
        if role != MemberRole::Member {
            self.is_primary = false;
        }
        self.highest_question = (0, 0);
        self.last_whole_answer = None;
        self.epoch_notice_at.clear();
        self.active_question = None;
        self.pending_dropped_next.clear();
        self.pending_dropped_overflow = false;
        self.clear_question_round(out);

        // Old-epoch offers cannot receive new-epoch `Held` acknowledgments;
        // fail them cleanly so callers retry in the new epoch.
        let refusal = if keep_primary_role {
            self.overloaded()
        } else {
            self.not_leader()
        };
        self.cancel_all_offers(refusal, out);

        self.members = single;
        let self_peer = self.self_peer();
        self.scope_mismatches
            .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));

        // Reset epoch-scoped peer state on open fetch tasks while preserving
        // local `want`, `load`, and `sync` obligations across the epoch edge.
        let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
        for key in keys {
            let mut drop_asks = Vec::new();
            let mut emptied_taking = false;
            if let Some(task) = self.tasks.get_mut(&key) {
                if !task.offer_reply.is_empty() {
                    task.offer_reply.clear();
                    emptied_taking = true;
                }
                task.none_from.clear();
                task.known_holders
                    .retain(|&p| p != self_peer && self.members.contains_current(p.0, p.1));
                task.peer_track
                    .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));
                task.recompute_offer_meta();
                if let Some(tr) = &mut task.transfer {
                    tr.source_peer = None;
                    for req in tr.in_flight.values() {
                        drop_asks.push(req.ask);
                    }
                    tr.in_flight.clear();
                }
            }
            if emptied_taking {
                self.taking_count -= 1;
            }
            for ask in drop_asks {
                self.want_by_ask.remove(&ask);
            }
            self.resolve_absent_if_quorum(key, out);
            self.cleanup_task_if_idle(key, out);
        }

        // Restart not-whole name-list sync against the new epoch's `current`
        // members so R3 completes from `w(n_new)` whole members of the new list.
        if let Some(sync) = &mut self.sync {
            sync.peers.clear();
            sync.reserved = 0;
            for p in self.members.current_peers(self_peer) {
                sync.peers.insert(p, SyncPeer::new());
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
        Ok(())
    }

    /// Marks this partition slot as permanently retired at `epoch`.
    ///
    /// Cancels all open offers, loads, transfers, and syncs, and refuses all
    /// future work while continuing to answer lower-epoch peer blob messages
    /// with [`BlobOutput::EpochNotice`].
    pub fn set_retired(&mut self, epoch: u32, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        if epoch > self.epoch {
            self.epoch = epoch;
            self.epoch_notice_at.clear();
        }
        self.member_role = MemberRole::Retired;
        self.is_primary = false;
        self.loading_open_entry = false;
        self.active_question = None;
        self.clear_question_round(out);
        self.sync = None;
        self.cancel_all_offers(self.not_leader(), out);

        // Fail all open client loads cleanly.
        let open_loads: Vec<(u64, BlobKey)> =
            self.loads.iter().map(|(&id, w)| (id, w.key)).collect();
        self.loads.clear();
        for (id, key) in open_loads {
            self.counters.loads_timed_out += 1;
            out.push(BlobOutput::LoadFailed {
                id,
                blob: BlobRef::from(key),
                refusal: self.not_leader(),
            });
        }

        // Abort any active transfers so open store write handles are released.
        let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
        for key in keys {
            self.remove_task(key, out);
        }
        self.wanted_count = 0;
        self.taking_count = 0;
        self.sync_count = 0;
        self.question_count = 0;
        self.repair_count = 0;
        self.needed_stat_count = 0;
    }

    /// Synchronizes the primary's active wholeness question from
    /// [`crate::Replica::blob_whole_question`].
    pub fn sync_whole_question(
        &mut self,
        now: Nanos,
        question: Option<&BlobWholeQuestion>,
        out: &mut Vec<BlobOutput>,
    ) {
        if self.stopped {
            return;
        }
        let Some(q) = question else {
            self.active_question = None;
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
            {
                self.clear_question_round(out);
            }
            return;
        };
        if !self.is_primary
            || self.member_role != MemberRole::Member
            || q.epoch != self.epoch
            || q.view != self.view
            || q.nonce == 0
        {
            self.active_question = None;
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
            {
                self.clear_question_round(out);
            }
            return;
        }

        let self_peer = self.self_peer();
        let new_missing: BTreeSet<PeerId> = q.missing.iter().copied().collect();
        let mut to_send: Vec<u16> = Vec::new();
        let same_question = self
            .active_question
            .as_ref()
            .is_some_and(|cur| cur.epoch == q.epoch && cur.view == q.view && cur.nonce == q.nonce);
        if same_question {
            if let Some(cur) = &mut self.active_question {
                for &p in &new_missing {
                    if p != self_peer && !cur.missing.contains(&p) {
                        to_send.push(p.0);
                    }
                }
                cur.missing = new_missing.clone();
                cur.pin_lsn = q.pin_lsn;
            }
        } else {
            for &p in &new_missing {
                if p != self_peer {
                    to_send.push(p.0);
                }
            }
            self.active_question = Some(ActiveQuestion {
                epoch: q.epoch,
                view: q.view,
                nonce: q.nonce,
                pin_lsn: q.pin_lsn,
                missing: new_missing.clone(),
                next_send: now.saturating_add(self.config.retry),
            });
        }

        for peer_node in to_send {
            self.send_with_view(
                peer_node,
                q.nonce,
                q.view,
                BlobBody::WholeCheck {
                    nonce: q.nonce,
                    pin_lsn: q.pin_lsn,
                },
                out,
            );
        }

        // Primary also verifies its own wholeness against other whole members
        // of `current` (for example in `{A, B, C} -> {A, B}` when a blob is on
        // `{B, C}`).
        if new_missing.contains(&self_peer) {
            let local_pin = self.pins.get(&self.partition).copied().unwrap_or(0);
            let already_answered = self.whole
                && self.repair_count == 0
                && self.wanted_count == 0
                && local_pin >= q.pin_lsn
                && self.last_whole_answer
                    == Some(WholeAnswer {
                        epoch: q.epoch,
                        view: q.view,
                        nonce: q.nonce,
                        whole_gen: self.whole_gen,
                    });
            if already_answered {
                out.push(BlobOutput::WholeReported {
                    epoch: q.epoch,
                    view: q.view,
                    node: self.config.replica,
                    stint: self.stint,
                    nonce: q.nonce,
                });
            } else {
                let running_same = self.question_round.as_ref().is_some_and(|r| {
                    r.origin == QuestionOrigin::PrimarySelf
                        && r.epoch == q.epoch
                        && r.view == q.view
                        && r.nonce == q.nonce
                });
                if !running_same {
                    self.start_question_round(
                        QuestionOrigin::PrimarySelf,
                        q.epoch,
                        q.view,
                        q.nonce,
                        q.pin_lsn,
                        out,
                    );
                }
            }
        } else if self
            .question_round
            .as_ref()
            .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
        {
            self.clear_question_round(out);
        }

        self.drive_question(now, out);
        self.maybe_finish_question(out);
    }

    /// Updates the active replica set(s), e.g. entering or leaving a joint
    /// membership configuration.
    pub fn set_members(
        &mut self,
        now: Nanos,
        members: BlobMembers,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        if self.stopped {
            return Ok(());
        }
        if let Some(s) = members.stint_of(self.config.replica) {
            self.stint = s;
        }
        if self.member_role != MemberRole::Retired {
            self.member_role = if members.contains_current(self.config.replica, self.stint) {
                MemberRole::Member
            } else {
                MemberRole::Learner
            };
        }
        if self.member_role != MemberRole::Member && self.is_primary {
            self.is_primary = false;
            self.cancel_all_offers(self.not_leader(), out);
            self.active_question = None;
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.origin == QuestionOrigin::PrimarySelf)
            {
                self.clear_question_round(out);
            }
        }
        self.apply_members_update(now, members, out);
        Ok(())
    }

    fn apply_members_update(
        &mut self,
        now: Nanos,
        members: BlobMembers,
        out: &mut Vec<BlobOutput>,
    ) {
        // A proposed set that this update drops or replaces stays a
        // requirement of every offer that was open under it, and of any new
        // offer opened before the next `set_role` confirms whether the replica
        // stayed primary or is stepping down. The copier cannot tell a dropped
        // change from the first half of a step-down on its own, so neither an
        // existing offer nor a newly opened offer may complete on `current`
        // alone during that window.
        let dropped_next: Option<Arc<[PeerId]>> = match (self.members.next(), members.next()) {
            (Some(old), new) if new != Some(old) => Some(old.into()),
            _ => None,
        };
        if let Some(set) = &dropped_next
            && self.is_primary
            && !self
                .pending_dropped_next
                .iter()
                .any(|kept| kept[..] == set[..])
        {
            if self.pending_dropped_next.len() >= OFFER_DROPPED_SETS {
                self.pending_dropped_overflow = true;
            } else {
                self.pending_dropped_next.push(set.clone());
            }
        }
        self.members = members;
        let self_peer = self.self_peer();
        self.scope_mismatches
            .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));

        // Update offers: prune departed peers and allocate asks for newly added
        // peers. Open offers are never completed here: live primaries complete
        // eligible offers in `tick_offers` or on the next `Held`.
        let offer_ids: Vec<u64> = self.offers.keys().copied().collect();
        let all_peers: Vec<PeerId> = self.members.peers(self_peer).collect();
        let cur_peers: Vec<PeerId> = self.members.current_peers(self_peer).collect();
        for id in offer_ids {
            let mut removed_asks = Vec::new();
            let mut add_peers = Vec::new();
            let (local_confirmed, offer_view, blob, sha256, expires) = {
                let Some(offer) = self.offers.get_mut(&id) else {
                    continue;
                };
                if let Some(set) = &dropped_next
                    && !offer.dropped_next.iter().any(|kept| kept[..] == set[..])
                {
                    if offer.dropped_next.len() >= OFFER_DROPPED_SETS {
                        let refusal = self.overloaded();
                        self.fail_offer(id, refusal, out);
                        continue;
                    }
                    offer.dropped_next.push(set.clone());
                }
                // A holder in a dropped set still counts toward that set.
                let dropped = &offer.dropped_next;
                offer.holders.retain(|&r| {
                    self.members.contains(r.0, r.1)
                        || dropped.iter().any(|set| set.binary_search(&r).is_ok())
                });
                offer
                    .peer_next_offset
                    .retain(|&p, _| self.members.contains(p.0, p.1));
                offer
                    .peer_last_want
                    .retain(|&p, _| self.members.contains(p.0, p.1));
                offer.peer_asks.retain(|&p, &mut ask| {
                    let keep = p != self_peer && self.members.contains(p.0, p.1);
                    if !keep {
                        removed_asks.push(ask);
                    }
                    keep
                });
                for &p in &all_peers {
                    if !offer.peer_asks.contains_key(&p) {
                        add_peers.push(p);
                    }
                }
                (
                    offer.local_confirmed,
                    offer.view,
                    offer.blob,
                    offer.sha256,
                    offer.expires,
                )
            };
            for ask in removed_asks {
                self.offer_by_ask.remove(&ask);
            }
            for p in add_peers {
                let ask = self.draw_ask();
                if let Some(offer) = self.offers.get_mut(&id) {
                    offer.peer_asks.insert(p, ask);
                    self.offer_by_ask.insert(ask, id);
                }
                if local_confirmed && self.is_primary && offer_view == self.view {
                    self.send_with_view(
                        p.0,
                        ask,
                        offer_view,
                        BlobBody::Have {
                            scope: self.config.scope,
                            blob,
                            sha256,
                            expires,
                        },
                        out,
                    );
                }
            }
        }

        // Update tasks: prune peers no longer in `current`, cancel their
        // in-flight requests, and re-check R2 absence quorum.
        let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
        for key in keys {
            let mut drop_asks = Vec::new();
            let mut emptied_taking = false;
            if let Some(task) = self.tasks.get_mut(&key) {
                let had_reply = !task.offer_reply.is_empty();
                task.known_holders
                    .retain(|&p| p != self_peer && self.members.contains_current(p.0, p.1));
                task.none_from
                    .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));
                task.peer_track
                    .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));
                task.offer_reply
                    .retain(|&p, _| p != self_peer && self.members.contains_current(p.0, p.1));
                if had_reply && task.offer_reply.is_empty() {
                    emptied_taking = true;
                }
                task.recompute_offer_meta();
                if let Some(tr) = &mut task.transfer {
                    if tr
                        .source_peer
                        .is_some_and(|p| p == self_peer || !self.members.contains_current(p.0, p.1))
                    {
                        tr.source_peer = None;
                    }
                    tr.in_flight.retain(|_, req| {
                        let keep = req.peer != self_peer
                            && self.members.contains_current(req.peer.0, req.peer.1);
                        if !keep {
                            drop_asks.push(req.ask);
                        }
                        keep
                    });
                }
            }
            if emptied_taking {
                self.taking_count -= 1;
            }
            for ask in drop_asks {
                self.want_by_ask.remove(&ask);
            }
            self.resolve_absent_if_quorum(key, out);
            self.cleanup_task_if_idle(key, out);
        }

        // Update name-list sync peers (`current` members only).
        if let Some(sync) = &mut self.sync {
            let mut freed = 0usize;
            sync.peers.retain(|&p, sp| {
                let keep = p != self_peer && self.members.contains_current(p.0, p.1);
                if !keep && let Some(req) = &sp.in_flight {
                    freed += req.max;
                }
                keep
            });
            sync.reserved = sync.reserved.saturating_sub(freed);
            for &p in &cur_peers {
                sync.peers.entry(p).or_insert_with(SyncPeer::new);
            }
        }
        // Update wholeness-question peers (`current` members only).
        if let Some(round) = &mut self.question_round {
            let mut freed = 0usize;
            round.peers.retain(|&p, sp| {
                let keep = p != self_peer && self.members.contains_current(p.0, p.1);
                if !keep && let Some(req) = &sp.in_flight {
                    freed += req.max;
                }
                keep
            });
            round.reserved = round.reserved.saturating_sub(freed);
            for &p in &cur_peers {
                round.peers.entry(p).or_insert_with(SyncPeer::new);
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.drive_question(now, out);
        self.maybe_finish_question(out);
        self.schedule_transfers(now, out);
    }

    /// Offers a locally stored blob for R1 quorum replication.
    ///
    /// Only accepted when this replica is the partition's active primary
    /// ([`Role::Primary`], [`MemberRole::Member`], and not loading an inherited
    /// open membership entry). Non-primaries refuse with
    /// [`RefusalCode::NotLeader`]. Local durability is confirmed via
    /// [`BlobOp::Stat`] before counting this replica or sending `Have` to
    /// peers. Completes with [`BlobOutput::Held`] once `quorum(n)` members in
    /// `current`, in `next` while it is active, and in every proposed set
    /// dropped while the offer was open hold `blob` with a covering expiry
    /// in the offer's epoch and view, or [`BlobOutput::TimedOut`] if the offer
    /// times out, fails local confirmation, or this replica steps down.
    pub fn offer(
        &mut self,
        now: Nanos,
        id: u64,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), Refusal> {
        if self.stopped {
            return Err(stopped_refusal());
        }
        if !self.is_primary || self.member_role != MemberRole::Member {
            self.counters.non_primary_offers_refused += 1;
            return Err(self.not_leader());
        }
        if self.loading_open_entry || self.pending_dropped_overflow {
            self.counters.non_primary_offers_refused += 1;
            return Err(self.overloaded());
        }
        if self.offers.contains_key(&id) {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "offer id is already open",
            ));
        }
        if self.offers.len() >= self.config.offers {
            return Err(self.overloaded());
        }

        let peers: Vec<PeerId> = self.members.peers(self.self_peer()).collect();
        let mut peer_asks = BTreeMap::new();
        for p in peers {
            let ask = self.draw_ask();
            peer_asks.insert(p, ask);
            self.offer_by_ask.insert(ask, id);
        }
        let stat_seq = self.take_seq();
        let stat_op = self.emit_store(
            BlobOp::Stat { blob },
            PendingOp::OfferStat {
                offer_id: id,
                stat_seq,
            },
            out,
        );
        let key = BlobKey::from(blob);
        self.offers.insert(
            id,
            Offer {
                epoch: self.epoch,
                view: self.view,
                blob,
                sha256,
                expires,
                effective_expires: expires,
                stat_op,
                local_confirmed: false,
                holders: BTreeSet::new(),
                peer_asks,
                peer_next_offset: BTreeMap::new(),
                peer_last_want: BTreeMap::new(),
                dropped_next: self.pending_dropped_next.clone(),
                next_send: now.saturating_add(self.config.retry),
                deadline: now.saturating_add(self.config.offer_timeout),
            },
        );
        self.offers_by_blob.entry(key).or_default().insert(id);
        Ok(())
    }

    /// Registers a missing pinned blob needed by a log follower.
    ///
    /// Idempotent if `blob` is already wanted. Pin-follower wants never time
    /// out: they conclude only with [`BlobOutput::Fetched`] or
    /// [`BlobOutput::Absent`] (once `w(n)` whole members of `current` confirm
    /// absence on checks issued at or after this call).
    pub fn want(
        &mut self,
        now: Nanos,
        blob: BlobRef,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), Refusal> {
        if self.stopped {
            return Err(stopped_refusal());
        }
        if self.member_role == MemberRole::Retired {
            return Err(self.not_leader());
        }
        let key = BlobKey::from(blob);
        if self.tasks.get(&key).is_some_and(FetchTask::is_wanted) {
            return Ok(());
        }
        if self.wanted_count >= self.config.wanted {
            return Err(self.overloaded());
        }
        let started_seq = self.take_seq();
        let rr = self.next_task_rr();
        let task = self
            .tasks
            .entry(key)
            .or_insert_with(|| FetchTask::new(blob, StatState::Unchecked, now, rr));
        task.want_started_seq = Some(started_seq);
        task.ready_at = task.ready_at.min(now);
        self.wanted_count += 1;

        self.ensure_fresh_stat(key, started_seq, out);
        self.resolve_absent_if_quorum(key, out);
        if !self.cleanup_task_if_idle(key, out) {
            self.schedule_transfers(now, out);
        }
        Ok(())
    }

    /// Registers a client load waiting for a missing blob.
    ///
    /// Multiple loads for the same blob share one underlying fetch. Each load
    /// finishes with [`BlobOutput::LoadReady`] or [`BlobOutput::LoadFailed`]
    /// (`NotFound` on whole-quorum absence on checks issued at or after this
    /// call, or `Overloaded` after `load_timeout` without chunk progress).
    pub fn load(
        &mut self,
        now: Nanos,
        id: u64,
        blob: BlobRef,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), Refusal> {
        if self.stopped {
            return Err(stopped_refusal());
        }
        if self.member_role == MemberRole::Retired {
            return Err(self.not_leader());
        }
        if self.loads.contains_key(&id) {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "load id is already open",
            ));
        }
        if self.loads.len() >= self.config.loads {
            return Err(self.overloaded());
        }
        let started_seq = self.take_seq();
        let key = BlobKey::from(blob);
        let deadline = now.saturating_add(self.config.load_timeout);
        self.loads.insert(
            id,
            LoadWaiter {
                key,
                started_seq,
                deadline,
            },
        );
        let rr = self.next_task_rr();
        let task = self
            .tasks
            .entry(key)
            .or_insert_with(|| FetchTask::new(blob, StatState::Unchecked, now, rr));
        task.load_ids.insert(id);
        task.ready_at = task.ready_at.min(now);

        self.ensure_fresh_stat(key, started_seq, out);
        self.resolve_absent_if_quorum(key, out);
        if !self.cleanup_task_if_idle(key, out) {
            self.schedule_transfers(now, out);
        }
        Ok(())
    }

    /// Records that a local read outside the copier discovered corruption in
    /// `blob` and quarantined the local copy (whose prior expiry was `expires`,
    /// where `0` means kept permanently), scheduling background repair from
    /// peers without stopping the copier.
    pub fn note_corrupt(
        &mut self,
        now: Nanos,
        blob: BlobRef,
        expires: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if self.stopped {
            return;
        }
        let seq = self.take_seq();
        self.start_repair(now, BlobKey::from(blob), expires, seq, out);
    }

    /// Processes one decoded incoming peer message.
    ///
    /// Enforces epoch fencing (R5) first, emitting a rate-limited
    /// [`BlobOutput::EpochNotice`] when `message.epoch < self.epoch` even on a
    /// retired slot. Then enforces stint and role checks (R6) while serving
    /// same-epoch read-only `Want` and `List` requests to learners and
    /// accepting learner `Held` and `WholeStatement` replies exclusively at the
    /// primary for the active proposed registration.
    pub fn receive(&mut self, now: Nanos, message: BlobMessage, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        if message.cluster_id != self.config.cluster_id
            || message.partition != self.partition
            || message.from == self.config.replica
            || message.from == NO_NODE
        {
            self.counters.dropped_messages += 1;
            return;
        }
        // R5: epoch check precedes all role, stint, and body handling.
        if message.epoch < self.epoch {
            self.counters.dropped_messages += 1;
            self.maybe_emit_epoch_notice(now, message.from, out);
            return;
        }
        if message.epoch > self.epoch || self.member_role == MemberRole::Retired {
            self.counters.dropped_messages += 1;
            return;
        }
        let from: PeerId = (message.from, message.stint);
        // R6: reject any sender whose node is known in the active list(s) with
        // a different stint, even for read-only requests.
        if self.members.stint_mismatch(from.0, from.1) {
            self.counters.stint_mismatches += 1;
            self.counters.dropped_messages += 1;
            return;
        }
        let in_current = self.members.contains_current(from.0, from.1);
        let in_next = self.is_primary
            && self.member_role == MemberRole::Member
            && self.members.contains_next(from.0, from.1);
        let ask = message.ask;
        let msg_view = message.view;
        match message.body {
            BlobBody::Have {
                scope,
                blob,
                sha256,
                expires,
            } => {
                if !in_current {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_have(
                    now,
                    HaveMsg {
                        from,
                        view: msg_view,
                        ask,
                        scope,
                        blob,
                        sha256,
                        expires,
                    },
                    out,
                );
            }
            BlobBody::Held { blob, expires } => {
                if !in_current && !in_next {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_held(now, from, msg_view, ask, blob, expires, out);
            }
            BlobBody::Want { blob, offset } => {
                // Read-only R6 exception: serve Want to any same-epoch peer
                // whose stint does not contradict a known member's stint.
                self.on_want(from, ask, blob, offset, out);
            }
            BlobBody::Chunk {
                blob,
                sha256,
                expires,
                offset,
                crc,
                chunk,
            } => {
                if !in_current {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_chunk(
                    now,
                    ChunkMsg {
                        from,
                        ask,
                        blob,
                        sha256,
                        expires,
                        offset,
                        crc,
                        chunk,
                    },
                    out,
                );
            }
            BlobBody::None { blob } => {
                if !in_current {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_none(now, from, ask, blob, out);
            }
            BlobBody::List { after, max, pins } => {
                // Read-only R6 exception: serve List to any same-epoch peer
                // whose stint does not contradict a known member's stint.
                self.on_list(from, msg_view, ask, after, max, pins, out);
            }
            BlobBody::Names {
                covers,
                end,
                entries,
            } => {
                if !in_current {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_names(
                    now,
                    NamesReply {
                        from,
                        ask,
                        covers,
                        end,
                        entries,
                    },
                    out,
                );
            }
            BlobBody::WholeCheck { nonce, pin_lsn } => {
                if !in_current {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_whole_check(now, from, msg_view, nonce, pin_lsn, out);
            }
            BlobBody::WholeStatement { nonce } => {
                if !in_next {
                    self.counters.dropped_messages += 1;
                    return;
                }
                self.on_whole_statement(from, msg_view, nonce, out);
            }
        }
    }

    /// Delivers the result of a previously emitted [`BlobOutput::Store`].
    pub fn store_done(
        &mut self,
        now: Nanos,
        id: BlobOpId,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        if self.stopped {
            return;
        }
        let Some(op) = self.pending_ops.remove(&id) else {
            if done == BlobDone::Failed {
                self.stop(out);
            } else {
                self.counters.anomalies += 1;
            }
            return;
        };
        if done == BlobDone::Failed {
            self.stop(out);
            return;
        }
        match op {
            PendingOp::OfferStat { offer_id, stat_seq } => {
                self.on_offer_stat(now, id, offer_id, stat_seq, done, out)
            }
            PendingOp::TaskStat(info) => self.on_task_stat(now, id, info, done, out),
            PendingOp::HaveStat(info) => self.on_have_stat(now, id, info, done, out),
            PendingOp::Restage(info) => self.on_restage(now, id, info, done, out),
            PendingOp::ServeEnd(info) => self.on_serve_end(now, info, done, out),
            PendingOp::ServeChunk(info) => self.on_serve_chunk(now, info, done, out),
            PendingOp::ServeNames(info) => self.on_serve_names(info, done, out),
            PendingOp::CopyBegin { key, attempt } => {
                self.on_copy_begin(now, key, attempt, done, out)
            }
            PendingOp::CopyWrite(info) => self.on_copy_write(now, info, done, out),
            PendingOp::CopyFinish(info) => self.on_copy_finish(now, info, done, out),
            PendingOp::CopyAbort => {
                self.closing_writes = self.closing_writes.saturating_sub(1);
                if done != BlobDone::Done {
                    self.counters.anomalies += 1;
                }
                self.schedule_transfers(now, out);
            }
        }
    }

    /// Advances timeouts, retries, chunk pipelines, name-list sync and
    /// wholeness checks to `now`.
    pub fn tick(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        self.tick_offers(now, out);
        self.tick_deadlines(now, out);
        self.tick_transfers(now, out);
        self.tick_active_question(now, out);
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.drive_question(now, out);
        self.maybe_finish_question(out);
        self.schedule_transfers(now, out);
    }

    // -----------------------------------------------------------------------
    // Incoming peer messages
    // -----------------------------------------------------------------------

    fn on_have(&mut self, now: Nanos, msg: HaveMsg, out: &mut Vec<BlobOutput>) {
        // Race A: reject `Have` from any primary speaking for an older view.
        if msg.view < self.view {
            self.counters.dropped_messages += 1;
            return;
        }
        if msg.scope != self.config.scope {
            self.counters.scope_mismatches += 1;
            if self.scope_mismatches.get(&msg.from) != Some(&msg.scope) {
                self.scope_mismatches.insert(msg.from, msg.scope);
                out.push(BlobOutput::ScopeMismatch {
                    peer: msg.from.0,
                    scope: msg.scope,
                });
            }
            return;
        }
        self.scope_mismatches.remove(&msg.from);

        let key = BlobKey::from(msg.blob);
        if self.tasks.contains_key(&key) {
            let reply_deadline = now.saturating_add(self.config.offer_timeout);
            let mut need_taking_slot = false;
            if let Some(task) = self.tasks.get(&key) {
                if let Some(existing) = task.offer_reply.get(&msg.from)
                    && existing.epoch == self.epoch
                    && msg.view < existing.view
                {
                    self.counters.dropped_messages += 1;
                    return;
                }
                if task.offer_reply.is_empty() {
                    if self.taking_count >= self.config.taking {
                        self.counters.dropped_overloaded += 1;
                        return;
                    }
                    need_taking_slot = true;
                }
            }
            if need_taking_slot {
                self.taking_count += 1;
            }
            let mut need_stat = false;
            if let Some(task) = self.tasks.get_mut(&key) {
                task.none_from.remove(&msg.from);
                task.known_holders.insert(msg.from);
                if let Some(pt) = task.peer_track.get_mut(&msg.from) {
                    pt.cooldown_until = pt.cooldown_until.min(now);
                }
                let merged_expires = match task.offer_reply.get(&msg.from) {
                    Some(old) if old.epoch == self.epoch && old.view == msg.view => {
                        merge_expiry(old.expires, msg.expires)
                    }
                    _ => msg.expires,
                };
                task.offer_reply.insert(
                    msg.from,
                    OfferReply {
                        epoch: self.epoch,
                        view: msg.view,
                        ask: msg.ask,
                        sha256: msg.sha256,
                        expires: merged_expires,
                        deadline: reply_deadline,
                    },
                );
                if task.have_sha256.is_none() {
                    task.have_sha256 = Some(msg.sha256);
                }
                task.recompute_offer_meta();
                task.ready_at = task.ready_at.min(now);
                if task.stat_state == StatState::Unchecked && task.pending_stat.is_none() {
                    if task.needs_paced_stat {
                        task.needs_paced_stat = false;
                        self.needed_stat_count -= 1;
                    }
                    need_stat = true;
                }
            }
            if need_stat {
                self.issue_task_stat(key, false, out);
            } else {
                self.schedule_transfers(now, out);
            }
            return;
        }

        // Deduplicate concurrent HaveStat checks for the same (peer, blob).
        if let Some(existing) = self.have_stats.get_mut(&(msg.from, key)) {
            if existing.epoch == self.epoch && msg.view < existing.view {
                self.counters.dropped_messages += 1;
                return;
            }
            if existing.epoch == self.epoch && existing.view == msg.view {
                existing.ask = msg.ask;
                existing.sha256 = msg.sha256;
                existing.expires = merge_expiry(existing.expires, msg.expires);
            } else {
                existing.epoch = self.epoch;
                existing.view = msg.view;
                existing.ask = msg.ask;
                existing.sha256 = msg.sha256;
                existing.expires = msg.expires;
            }
            return;
        }
        if self.serving_count >= self.config.serving {
            self.counters.dropped_overloaded += 1;
            return;
        }
        self.serving_count += 1;
        let stat_seq = self.take_seq();
        let issued_whole_gen = self.current_whole_gen();
        let op_id = self.emit_store(
            BlobOp::Stat { blob: msg.blob },
            PendingOp::HaveStat(HaveStatOp {
                from: msg.from,
                key,
                stat_seq,
                issued_whole_gen,
            }),
            out,
        );
        self.have_stats.insert(
            (msg.from, key),
            HaveStatEntry {
                op_id,
                epoch: self.epoch,
                view: msg.view,
                ask: msg.ask,
                sha256: msg.sha256,
                expires: msg.expires,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_held(
        &mut self,
        now: Nanos,
        from: PeerId,
        msg_view: u64,
        ask: u64,
        blob: BlobRef,
        expires: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if !self.is_primary || self.member_role != MemberRole::Member {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(&offer_id) = self.offer_by_ask.get(&ask) else {
            self.counters.dropped_messages += 1;
            return;
        };
        let (done, effective_expires) = {
            let Some(offer) = self.offers.get_mut(&offer_id) else {
                self.counters.dropped_messages += 1;
                return;
            };
            if !offer.local_confirmed
                || offer.epoch != self.epoch
                || offer.view != self.view
                || msg_view != offer.view
                || offer.blob != blob
                || offer.peer_asks.get(&from) != Some(&ask)
            {
                self.counters.dropped_messages += 1;
                return;
            }
            if !expiry_covers(expires, offer.expires) {
                self.counters.dropped_messages += 1;
                return;
            }
            if offer.holders.insert(from) {
                offer.deadline = offer
                    .deadline
                    .max(now.saturating_add(self.config.offer_timeout));
            }
            (offer.has_quorum(&self.members), offer.effective_expires)
        };
        if done {
            self.remove_offer(offer_id);
            self.counters.offers_held += 1;
            out.push(BlobOutput::Held {
                id: offer_id,
                blob,
                expires: effective_expires,
            });
        }
    }

    fn on_want(
        &mut self,
        from: PeerId,
        ask: u64,
        blob: BlobRef,
        offset: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if offset > blob.len {
            self.counters.dropped_messages += 1;
            return;
        }
        if self.serving_count >= self.config.serving {
            self.counters.dropped_overloaded += 1;
            return;
        }
        self.serving_count += 1;
        let issued_whole_gen = self.current_whole_gen();
        let epoch = self.epoch;
        if offset == blob.len {
            self.emit_store(
                BlobOp::Stat { blob },
                PendingOp::ServeEnd(ServeEndOp {
                    to: from,
                    epoch,
                    ask,
                    blob,
                    issued_whole_gen,
                }),
                out,
            );
        } else {
            let len = (blob.len - offset).min(self.config.chunk as u64) as usize;
            self.emit_store(
                BlobOp::ReadRaw { blob, offset, len },
                PendingOp::ServeChunk(ServeChunkOp {
                    to: from,
                    epoch,
                    ask,
                    blob,
                    offset,
                    requested: len,
                    issued_whole_gen,
                }),
                out,
            );
        }
    }

    fn on_chunk(&mut self, now: Nanos, msg: ChunkMsg, out: &mut Vec<BlobOutput>) {
        let max_payload = self
            .config
            .max_frame
            .saturating_sub(BlobMessage::CHUNK_OVERHEAD);
        let Some(end) = msg.offset.checked_add(msg.chunk.len() as u64) else {
            self.counters.dropped_messages += 1;
            return;
        };
        if msg.chunk.len() > max_payload
            || end > msg.blob.len
            || (msg.chunk.is_empty() && msg.offset != msg.blob.len)
        {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(&(key, expected_off)) = self.want_by_ask.get(&msg.ask) else {
            self.counters.dropped_messages += 1;
            return;
        };
        if key != BlobKey::from(msg.blob) || msg.offset != expected_off {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(req_expected_len) = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .and_then(|tr| tr.in_flight.get(&msg.offset))
            .filter(|req| req.peer == msg.from && req.ask == msg.ask)
            .map(|req| req.expected_len)
        else {
            self.counters.dropped_messages += 1;
            return;
        };

        // Remove matched in-flight entry before validating payload so a bad
        // chunk is rejected and re-requested under a fresh `ask`.
        self.want_by_ask.remove(&msg.ask);
        if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
            tr.in_flight.remove(&msg.offset);
        }

        // Reject CRC mismatch or sub-minimum non-EOF chunks (prevents 1-byte
        // slowloris deadline stretching and incoming-slot pinning).
        let is_tiny_non_eof = end < msg.blob.len && msg.chunk.len() < self.min_non_eof_chunk();
        if crc32c(&msg.chunk) != msg.crc || is_tiny_non_eof {
            self.counters.bad_chunks += 1;
            if let Some(task) = self.tasks.get_mut(&key) {
                task.peer_track.entry(msg.from).or_default().record_failure(
                    now,
                    self.config.retry,
                    self.config.pause,
                );
                if let Some(tr) = &mut task.transfer
                    && tr.source_peer == Some(msg.from)
                {
                    tr.source_peer = None;
                }
            }
            self.fill_window(now, key, out);
            return;
        }

        let sha_ok = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| tr.expected_sha256.is_none_or(|exp| exp == msg.sha256));
        if !sha_ok {
            self.counters.bad_chunks += 1;
            if let Some(task) = self.tasks.get_mut(&key) {
                task.peer_track.entry(msg.from).or_default().record_failure(
                    now,
                    self.config.retry,
                    self.config.pause,
                );
                if let Some(tr) = &mut task.transfer {
                    tr.saw_sha_conflict = true;
                    if tr.source_peer == Some(msg.from) {
                        tr.source_peer = None;
                    }
                }
            }
            self.fill_window(now, key, out);
            return;
        }

        let load_deadline = now.saturating_add(self.config.load_timeout);
        let reply_deadline = now.saturating_add(self.config.offer_timeout);
        let tasks = &mut self.tasks;
        let loads = &mut self.loads;
        if let Some(task) = tasks.get_mut(&key) {
            task.none_from.remove(&msg.from);
            task.known_holders.insert(msg.from);
            task.peer_track
                .entry(msg.from)
                .or_default()
                .record_success();

            let mut made_progress = false;
            if let Some(tr) = &mut task.transfer {
                tr.source_peer = Some(msg.from);
                if tr.expected_sha256.is_none() {
                    tr.expected_sha256 = Some(msg.sha256);
                    if msg.blob.len == 0 {
                        made_progress = true;
                    }
                }
                tr.copy_expires = merge_opt_expiry(tr.copy_expires, msg.expires);
                tr.contributors.insert(msg.from);
                if !msg.chunk.is_empty() {
                    let full_len = msg.chunk.len();
                    let keep = (req_expected_len as usize).min(full_len);
                    let chunk = if full_len > keep {
                        Bytes::copy_from_slice(&msg.chunk[..keep])
                    } else {
                        msg.chunk
                    };
                    let kept_end = msg.offset + chunk.len() as u64;
                    // Record observed peer chunk size on non-EOF chunks (or
                    // when the peer met or exceeded our chunk size), capped to
                    // `config.chunk` so a larger-chunk peer cannot inflate our
                    // buffered window.
                    if end < msg.blob.len || full_len >= self.config.chunk {
                        tr.peer_chunk = Some((full_len as u64).min(self.config.chunk as u64));
                    }
                    if kept_end > tr.writing_end() {
                        tr.buffered.insert(msg.offset, chunk);
                        made_progress = true;
                    }
                }
                if made_progress {
                    tr.last_progress = now;
                }
            }
            if made_progress {
                for reply in task.offer_reply.values_mut() {
                    reply.deadline = reply.deadline.max(reply_deadline);
                }
                for lid in &task.load_ids {
                    if let Some(w) = loads.get_mut(lid) {
                        w.deadline = w.deadline.max(load_deadline);
                    }
                }
            }
        }

        self.drive_write(key, out);
        self.fill_window(now, key, out);
    }

    fn on_none(
        &mut self,
        now: Nanos,
        from: PeerId,
        ask: u64,
        blob: BlobRef,
        out: &mut Vec<BlobOutput>,
    ) {
        let Some(&(key, expected_off)) = self.want_by_ask.get(&ask) else {
            self.counters.dropped_messages += 1;
            return;
        };
        if key != BlobKey::from(blob) {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(sent_seq) = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .and_then(|tr| tr.in_flight.get(&expected_off))
            .and_then(|req| (req.peer == from && req.ask == ask).then_some(req.sent_seq))
        else {
            self.counters.dropped_messages += 1;
            return;
        };

        // Cancel every in-flight chunk request currently directed to `from` for
        // this blob and record its whole-replica absence vote tagged with the
        // `Want`'s original `sent_seq`.
        let mut cancel_asks = Vec::new();
        if let Some(task) = self.tasks.get_mut(&key) {
            task.known_holders.remove(&from);
            task.record_none(from, sent_seq);
            if let Some(tr) = &mut task.transfer {
                if tr.source_peer == Some(from) {
                    tr.source_peer = None;
                }
                tr.in_flight.retain(|_, req| {
                    if req.peer == from {
                        cancel_asks.push(req.ask);
                        false
                    } else {
                        true
                    }
                });
            }
        }
        for a in cancel_asks {
            self.want_by_ask.remove(&a);
        }

        self.resolve_absent_if_quorum(key, out);
        if self.cleanup_task_if_idle(key, out) {
            self.maybe_finish_sync(out);
            self.drive_question(now, out);
            self.maybe_finish_question(out);
            self.schedule_transfers(now, out);
            return;
        }
        self.fill_window(now, key, out);
        self.maybe_demote_if_stuck(now, key, out);
        self.schedule_transfers(now, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_list(
        &mut self,
        from: PeerId,
        msg_view: u64,
        ask: u64,
        after: Option<BlobRef>,
        max: u32,
        pins: Vec<(u32, u64)>,
        out: &mut Vec<BlobOutput>,
    ) {
        if max == 0 || pins.len() > BlobMessage::MAX_PINS || !is_strictly_sorted_pins(&pins) {
            self.counters.dropped_messages += 1;
            return;
        }
        // Only a whole full member of the current epoch whose fenced view has
        // reached the requester's view and whose pins cover all asked positions
        // may answer `covers: true`. Learners and stale-view replicas answer
        // `covers: false`.
        let covers = self.whole
            && self.repair_count == 0
            && self.member_role == MemberRole::Member
            && self.view >= msg_view
            && pins
                .iter()
                .all(|&(part, need)| self.pins.get(&part).copied().unwrap_or(0) >= need);
        if !covers {
            self.send(
                from.0,
                ask,
                BlobBody::Names {
                    covers: false,
                    end: false,
                    entries: Vec::new(),
                },
                out,
            );
            return;
        }
        if self.serving_count >= self.config.serving {
            self.counters.dropped_overloaded += 1;
            return;
        }
        let page_max = (max as usize).min(self.config.names_page);
        self.serving_count += 1;
        let issued_whole_gen = self.current_whole_gen();
        let epoch = self.epoch;
        self.emit_store(
            BlobOp::Names {
                after,
                max: page_max,
            },
            PendingOp::ServeNames(ServeNamesOp {
                to: from,
                epoch,
                min_view: msg_view,
                ask,
                after,
                max: page_max,
                issued_whole_gen,
            }),
            out,
        );
    }

    fn on_names(&mut self, now: Nanos, reply: NamesReply, out: &mut Vec<BlobOutput>) {
        // Match against not-whole `SyncState` first, else against an active
        // wholeness `QuestionRound`.
        let matches_sync = self
            .sync
            .as_ref()
            .and_then(|s| s.peers.get(&reply.from))
            .and_then(|sp| sp.in_flight.as_ref())
            .is_some_and(|req| req.ask == reply.ask);
        if matches_sync {
            let Some(sync) = &mut self.sync else {
                return;
            };
            let Some(sp) = sync.peers.get_mut(&reply.from) else {
                return;
            };
            let Some(req) = &sp.in_flight else {
                return;
            };
            if reply.covers {
                if reply.entries.len() > req.max
                    || !is_strictly_sorted_names(&reply.entries)
                    || (reply.entries.is_empty() && !reply.end)
                {
                    self.counters.dropped_messages += 1;
                    return;
                }
                if let (Some(cursor), Some(first)) = (req.after, reply.entries.first())
                    && key(&first.blob) <= key(&cursor)
                {
                    self.counters.dropped_messages += 1;
                    return;
                }
            }
            let reserved = req.max;
            sp.in_flight = None;
            sync.reserved = sync.reserved.saturating_sub(reserved);

            if !reply.covers {
                sp.after = None;
                sp.done = false;
                sp.next_send = Some(now.saturating_add(self.config.pause));
                return;
            }
            if reply.end {
                sp.done = true;
                sp.next_send = None;
            } else {
                sp.after = reply.entries.last().map(|e| e.blob);
                sp.next_send = Some(now);
            }

            for entry in reply.entries {
                let bkey = BlobKey::from(entry.blob);
                let started_seq = self.take_seq();
                let rr = self.next_task_rr();
                let task = self
                    .tasks
                    .entry(bkey)
                    .or_insert_with(|| FetchTask::new(entry.blob, StatState::Unchecked, now, rr));
                if !task.is_sync() {
                    self.sync_count += 1;
                }
                task.sync_started_seq = Some(started_seq);
                task.sync_min_expires = merge_opt_expiry(task.sync_min_expires, entry.expires);
                task.recompute_offer_meta();
                task.none_from.remove(&reply.from);
                task.known_holders.insert(reply.from);
                if let Some(pt) = task.peer_track.get_mut(&reply.from) {
                    pt.cooldown_until = pt.cooldown_until.min(now);
                }
                task.ready_at = task.ready_at.min(now);
                // Always verify against the local store via a fresh `Stat`
                // rather than trusting a cached staged `PresentNeedsUpgrade`.
                if !task.has_fresh_stat_for(
                    self.whole && self.repair_count == 0 && !task.is_repair(),
                    self.whole_gen,
                    started_seq,
                ) {
                    if task.pending_stat.is_some() {
                        task.needs_restat = true;
                    } else if !task.needs_paced_stat {
                        task.needs_paced_stat = true;
                        self.needed_stat_count += 1;
                    }
                }
            }

            self.drive_sync(now, out);
            self.maybe_finish_sync(out);
            self.drive_question(now, out);
            self.maybe_finish_question(out);
            self.schedule_transfers(now, out);
            return;
        }

        let matches_question = self
            .question_round
            .as_ref()
            .and_then(|r| r.peers.get(&reply.from))
            .and_then(|sp| sp.in_flight.as_ref())
            .is_some_and(|req| req.ask == reply.ask);
        if !matches_question {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(round) = &mut self.question_round else {
            return;
        };
        let Some(sp) = round.peers.get_mut(&reply.from) else {
            return;
        };
        let Some(req) = &sp.in_flight else {
            return;
        };
        if reply.covers {
            if reply.entries.len() > req.max
                || !is_strictly_sorted_names(&reply.entries)
                || (reply.entries.is_empty() && !reply.end)
            {
                self.counters.dropped_messages += 1;
                return;
            }
            if let (Some(cursor), Some(first)) = (req.after, reply.entries.first())
                && key(&first.blob) <= key(&cursor)
            {
                self.counters.dropped_messages += 1;
                return;
            }
        }
        let reserved = req.max;
        sp.in_flight = None;
        round.reserved = round.reserved.saturating_sub(reserved);

        if !reply.covers {
            sp.after = None;
            sp.done = false;
            sp.next_send = Some(now.saturating_add(self.config.pause));
            return;
        }
        if reply.end {
            sp.done = true;
            sp.next_send = None;
        } else {
            sp.after = reply.entries.last().map(|e| e.blob);
            sp.next_send = Some(now);
        }

        for entry in reply.entries {
            let bkey = BlobKey::from(entry.blob);
            let started_seq = self.take_seq();
            let rr = self.next_task_rr();
            let task = self
                .tasks
                .entry(bkey)
                .or_insert_with(|| FetchTask::new(entry.blob, StatState::Unchecked, now, rr));
            if !task.is_question() {
                self.question_count += 1;
            }
            task.question_started_seq = Some(started_seq);
            task.question_min_expires = merge_opt_expiry(task.question_min_expires, entry.expires);
            task.recompute_offer_meta();
            task.none_from.remove(&reply.from);
            task.known_holders.insert(reply.from);
            if let Some(pt) = task.peer_track.get_mut(&reply.from) {
                pt.cooldown_until = pt.cooldown_until.min(now);
            }
            task.ready_at = task.ready_at.min(now);
            if !task.has_fresh_stat_for(
                self.whole && self.repair_count == 0 && !task.is_repair(),
                self.whole_gen,
                started_seq,
            ) {
                if task.pending_stat.is_some() {
                    task.needs_restat = true;
                } else if !task.needs_paced_stat {
                    task.needs_paced_stat = true;
                    self.needed_stat_count += 1;
                }
            }
        }

        // `drive_sync` issues bounded local `Stat`s for `needed_stat_count > 0`
        // even when `self.whole == true`.
        self.drive_sync(now, out);
        self.drive_question(now, out);
        self.maybe_finish_question(out);
        self.schedule_transfers(now, out);
    }

    fn on_whole_check(
        &mut self,
        now: Nanos,
        from: PeerId,
        msg_view: u64,
        nonce: u64,
        pin_lsn: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if self.is_primary || nonce == 0 || msg_view != self.view {
            self.counters.dropped_messages += 1;
            return;
        }
        // Under the crash-stop peer model, only the current view's primary
        // issues `WholeCheck` messages (with strictly monotonic nonces per
        // `(epoch, view)`), so keying monotonicity by `(msg_view, nonce)`
        // safely fences older rounds without risking peer-spoofed jumps.
        let key = (msg_view, nonce);
        if key < self.highest_question {
            self.counters.dropped_messages += 1;
            return;
        }
        if key == self.highest_question {
            let local_pin = self.pins.get(&self.partition).copied().unwrap_or(0);
            if self.whole
                && self.repair_count == 0
                && self.wanted_count == 0
                && local_pin >= pin_lsn
                && self.last_whole_answer
                    == Some(WholeAnswer {
                        epoch: self.epoch,
                        view: msg_view,
                        nonce,
                        whole_gen: self.whole_gen,
                    })
            {
                self.send_with_view(
                    from.0,
                    nonce,
                    msg_view,
                    BlobBody::WholeStatement { nonce },
                    out,
                );
                return;
            }
            if self
                .question_round
                .as_ref()
                .is_some_and(|r| r.epoch == self.epoch && r.view == msg_view && r.nonce == nonce)
            {
                return;
            }
        }
        self.highest_question = key;
        self.start_question_round(
            QuestionOrigin::Peer(from),
            self.epoch,
            msg_view,
            nonce,
            pin_lsn,
            out,
        );
        self.drive_question(now, out);
        self.maybe_finish_question(out);
    }

    fn on_whole_statement(
        &mut self,
        from: PeerId,
        msg_view: u64,
        nonce: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if !self.is_primary
            || self.member_role != MemberRole::Member
            || nonce == 0
            || msg_view != self.view
        {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(q) = &mut self.active_question else {
            self.counters.dropped_messages += 1;
            return;
        };
        if q.epoch != self.epoch || q.view != msg_view || q.nonce != nonce {
            self.counters.dropped_messages += 1;
            return;
        }
        q.missing.remove(&from);
        out.push(BlobOutput::WholeReported {
            epoch: self.epoch,
            view: msg_view,
            node: from.0,
            stint: from.1,
            nonce,
        });
    }

    // -----------------------------------------------------------------------
    // Store operation completions
    // -----------------------------------------------------------------------

    fn on_offer_stat(
        &mut self,
        now: Nanos,
        op_id: BlobOpId,
        offer_id: u64,
        stat_seq: u64,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let stat = match done {
            BlobDone::Stat(stat) => stat,
            BlobDone::Corrupt { expires } => {
                let matches = self
                    .offers
                    .get(&offer_id)
                    .is_some_and(|o| o.stat_op == op_id);
                if matches {
                    if let Some(blob) = self.offers.get(&offer_id).map(|o| o.blob) {
                        self.start_repair(now, BlobKey::from(blob), expires, stat_seq, out);
                    }
                    let is_primary = self.is_primary && self.member_role == MemberRole::Member;
                    let refusal =
                        if self.offers.get(&offer_id).is_some_and(|o| {
                            is_primary && o.epoch == self.epoch && o.view == self.view
                        }) {
                            self.overloaded()
                        } else {
                            self.not_leader()
                        };
                    self.fail_offer(offer_id, refusal, out);
                }
                return;
            }
            _ => {
                self.counters.anomalies += 1;
                return;
            }
        };
        let matches = self
            .offers
            .get(&offer_id)
            .is_some_and(|o| o.stat_op == op_id);
        if !matches {
            return;
        }
        let offer_blob = self.offers.get(&offer_id).map(|o| o.blob);
        if let (Some(s), Some(blob)) = (stat, offer_blob) {
            let key = BlobKey::from(blob);
            if self.tasks.contains_key(&key) {
                self.complete_local_blob(key, Some(s.sha256), s.expires, stat_seq, out);
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
            }
        }
        let self_peer = self.self_peer();
        let cur_epoch = self.epoch;
        let cur_view = self.view;
        let is_primary = self.is_primary && self.member_role == MemberRole::Member;
        let Some(offer) = self.offers.get_mut(&offer_id) else {
            return;
        };
        if !is_primary || offer.epoch != cur_epoch || offer.view != cur_view {
            let refusal = self.not_leader();
            self.fail_offer(offer_id, refusal, out);
            return;
        }
        let Some(effective) = (match stat {
            Some(s) if s.sha256 == offer.sha256 && expiry_covers(s.expires, offer.expires) => {
                Some(s.expires)
            }
            _ => None,
        }) else {
            let refusal = self.overloaded();
            self.fail_offer(offer_id, refusal, out);
            return;
        };
        offer.local_confirmed = true;
        offer.effective_expires = effective;
        offer.holders.insert(self_peer);
        offer.next_send = now.saturating_add(self.config.retry);
        let blob = offer.blob;
        let sha256 = offer.sha256;
        let expires = offer.expires;
        let offer_view = offer.view;
        if offer.has_quorum(&self.members) {
            self.remove_offer(offer_id);
            self.counters.offers_held += 1;
            out.push(BlobOutput::Held {
                id: offer_id,
                blob,
                expires: effective,
            });
            return;
        }
        let sends: Vec<(PeerId, u64)> = offer.peer_asks.iter().map(|(&p, &a)| (p, a)).collect();
        for (peer, ask) in sends {
            self.send_with_view(
                peer.0,
                ask,
                offer_view,
                BlobBody::Have {
                    scope: self.config.scope,
                    blob,
                    sha256,
                    expires,
                },
                out,
            );
        }
    }

    fn on_task_stat(
        &mut self,
        now: Nanos,
        op_id: BlobOpId,
        info: TaskStatOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        if info.from_sync_budget {
            self.sync_stat_count = self.sync_stat_count.saturating_sub(1);
        }
        let matches = self
            .tasks
            .get(&info.key)
            .and_then(|t| t.pending_stat)
            .is_some_and(|(expected, _)| expected == op_id);
        if !matches {
            self.drive_sync(now, out);
            self.drive_question(now, out);
            return;
        }
        if let Some(task) = self.tasks.get_mut(&info.key) {
            task.pending_stat = None;
        }
        let stat = match done {
            BlobDone::Stat(stat) => stat,
            BlobDone::Corrupt { expires } => {
                self.start_repair(now, info.key, expires, info.stat_seq, out);
                self.drive_sync(now, out);
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
                self.schedule_transfers(now, out);
                return;
            }
            _ => {
                self.counters.anomalies += 1;
                if let Some(task) = self.tasks.get_mut(&info.key)
                    && !task.needs_paced_stat
                {
                    task.needs_paced_stat = true;
                    self.needed_stat_count += 1;
                }
                self.drive_sync(now, out);
                self.drive_question(now, out);
                return;
            }
        };
        match stat {
            Some(s) => {
                self.complete_local_blob(info.key, Some(s.sha256), s.expires, info.stat_seq, out);
            }
            None => {
                let repairing_this = self.tasks.get(&info.key).is_some_and(FetchTask::is_repair);
                let whole_gen = (self.repair_count == 0
                    && !repairing_this
                    && self.is_whole_since(info.issued_whole_gen))
                .then_some(self.whole_gen);
                if let Some(task) = self.tasks.get_mut(&info.key) {
                    let prev_seq = match task.stat_state {
                        StatState::Absent { stat_seq, .. } if task.is_repair() => stat_seq,
                        _ => 0,
                    };
                    task.stat_state = StatState::Absent {
                        whole_gen,
                        stat_seq: info.stat_seq.max(prev_seq),
                    };
                    if task
                        .pending_restage
                        .is_some_and(|(_, rseq)| info.stat_seq >= rseq)
                    {
                        task.pending_restage = None;
                        self.restaging_count = self.restaging_count.saturating_sub(1);
                    }
                }
                self.resolve_absent_if_quorum(info.key, out);
                self.cleanup_task_if_idle(info.key, out);
            }
        }
        let need_restat = self.tasks.get_mut(&info.key).is_some_and(|task| {
            let stale_whole = self.whole
                && self.repair_count == 0
                && !task.is_repair()
                && (task.is_wanted() || !task.load_ids.is_empty() || task.is_question())
                && matches!(
                    task.stat_state,
                    StatState::Absent { whole_gen, .. } if whole_gen != Some(self.whole_gen)
                );
            if task.needs_restat || stale_whole {
                task.needs_restat = false;
                if task.needs_paced_stat {
                    task.needs_paced_stat = false;
                    self.needed_stat_count -= 1;
                }
                true
            } else {
                false
            }
        });
        if need_restat {
            self.issue_task_stat(info.key, false, out);
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.drive_question(now, out);
        self.maybe_finish_question(out);
        self.schedule_transfers(now, out);
    }

    fn on_restage(
        &mut self,
        now: Nanos,
        op_id: BlobOpId,
        info: RestageOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let matches = self
            .tasks
            .get(&info.key)
            .and_then(|t| t.pending_restage)
            .is_some_and(|(expected, _)| expected == op_id);
        if !matches {
            return;
        }
        if let Some(task) = self.tasks.get_mut(&info.key) {
            task.pending_restage = None;
        }
        self.restaging_count = self.restaging_count.saturating_sub(1);
        match done {
            BlobDone::Stat(Some(s)) => {
                self.complete_local_blob(info.key, Some(s.sha256), s.expires, info.stat_seq, out);
                self.drive_sync(now, out);
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
                self.schedule_transfers(now, out);
            }
            BlobDone::Stat(None) => {
                let repairing_this = self.tasks.get(&info.key).is_some_and(FetchTask::is_repair);
                let whole_gen = (self.repair_count == 0
                    && !repairing_this
                    && self.is_whole_since(info.issued_whole_gen))
                .then_some(self.whole_gen);
                if let Some(task) = self.tasks.get_mut(&info.key) {
                    let prev_seq = match task.stat_state {
                        StatState::Absent { stat_seq, .. } => stat_seq,
                        _ => 0,
                    };
                    task.stat_state = StatState::Absent {
                        whole_gen,
                        stat_seq: info.stat_seq.max(prev_seq),
                    };
                }
                self.resolve_absent_if_quorum(info.key, out);
                self.cleanup_task_if_idle(info.key, out);
                self.schedule_transfers(now, out);
            }
            BlobDone::Mismatch => {
                let mut emptied = false;
                if let Some(task) = self.tasks.get_mut(&info.key) {
                    let had = !task.offer_reply.is_empty();
                    if let Some(bad_sha) = info.expected_sha256 {
                        task.offer_reply.retain(|_, r| r.sha256 != bad_sha);
                    }
                    task.recompute_offer_meta();
                    emptied = had && task.offer_reply.is_empty();
                }
                if emptied {
                    self.taking_count = self.taking_count.saturating_sub(1);
                }
                self.cleanup_task_if_idle(info.key, out);
                self.schedule_transfers(now, out);
            }
            BlobDone::Corrupt { expires } => {
                self.start_repair(now, info.key, expires, info.stat_seq, out);
                self.drive_sync(now, out);
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
                self.schedule_transfers(now, out);
            }
            BlobDone::Full => {
                self.counters.store_full += 1;
                self.drop_offers_and_backoff(now, info.key);
                self.cleanup_task_if_idle(info.key, out);
                self.schedule_transfers(now, out);
            }
            _ => {
                self.counters.anomalies += 1;
                self.cleanup_task_if_idle(info.key, out);
                self.schedule_transfers(now, out);
            }
        }
    }

    fn on_have_stat(
        &mut self,
        now: Nanos,
        op_id: BlobOpId,
        info: HaveStatOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let matches = self
            .have_stats
            .get(&(info.from, info.key))
            .is_some_and(|e| e.op_id == op_id);
        if !matches {
            self.counters.anomalies += 1;
            return;
        }
        let Some(entry) = self.have_stats.remove(&(info.from, info.key)) else {
            return;
        };
        let (stat, corrupt_expires) = match done {
            BlobDone::Stat(stat) => (stat, None),
            BlobDone::Corrupt { expires } => (None, Some(expires)),
            _ => {
                self.counters.anomalies += 1;
                return;
            }
        };
        let blob = BlobRef::from(info.key);
        if let Some(s) = stat {
            if self.tasks.contains_key(&info.key) {
                self.complete_local_blob(info.key, Some(s.sha256), s.expires, info.stat_seq, out);
            }
            if s.sha256 != entry.sha256 {
                // Local store already holds a durable body under this name with
                // a different SHA-256; do not acknowledge the mismatched offer.
                self.counters.dropped_messages += 1;
                return;
            }
            if expiry_covers(s.expires, entry.expires) {
                // Race A: emit `Held` only if epoch and view still match the
                // `Have` and sender is still in `current`.
                if self.epoch == entry.epoch
                    && self.view == entry.view
                    && self.member_role != MemberRole::Retired
                    && self.members.contains_current(info.from.0, info.from.1)
                    && info.from != self.self_peer()
                {
                    self.send_with_view(
                        info.from.0,
                        entry.ask,
                        entry.view,
                        BlobBody::Held {
                            blob,
                            expires: s.expires,
                        },
                        out,
                    );
                }
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
                return;
            }
        }
        // Drop if epoch advanced, retired, view fenced past `entry.view`, or
        // sender left `current`.
        if self.epoch != entry.epoch
            || self.member_role == MemberRole::Retired
            || entry.view < self.view
            || !self.members.contains_current(info.from.0, info.from.1)
            || info.from == self.self_peer()
        {
            if let Some(exp) = corrupt_expires {
                self.start_repair(now, info.key, exp, info.stat_seq, out);
            }
            return;
        }
        let reply_deadline = now.saturating_add(self.config.offer_timeout);
        if let Some(task) = self.tasks.get(&info.key) {
            if task.offer_reply.is_empty() && self.taking_count >= self.config.taking {
                self.counters.dropped_overloaded += 1;
                if let Some(exp) = corrupt_expires {
                    self.start_repair(now, info.key, exp, info.stat_seq, out);
                }
                return;
            }
        } else if self.taking_count >= self.config.taking {
            self.counters.dropped_overloaded += 1;
            if let Some(exp) = corrupt_expires {
                self.start_repair(now, info.key, exp, info.stat_seq, out);
            }
            return;
        }

        let initial_stat = match stat {
            Some(_) => StatState::PresentNeedsUpgrade,
            None => StatState::Absent {
                whole_gen: (corrupt_expires.is_none()
                    && self.repair_count == 0
                    && self.is_whole_since(info.issued_whole_gen))
                .then_some(self.whole_gen),
                stat_seq: info.stat_seq,
            },
        };
        let rr = self.next_task_rr();
        let task = self
            .tasks
            .entry(info.key)
            .or_insert_with(|| FetchTask::new(blob, initial_stat, now, rr));
        if task.offer_reply.is_empty() {
            self.taking_count += 1;
        }
        if task.stat_state == StatState::Unchecked {
            task.stat_state = initial_stat;
            if task.needs_paced_stat
                && task.sync_started_seq.is_none_or(|s| info.stat_seq >= s)
                && task.question_started_seq.is_none_or(|s| info.stat_seq >= s)
            {
                task.needs_paced_stat = false;
                self.needed_stat_count -= 1;
            }
        }
        task.none_from.remove(&info.from);
        task.known_holders.insert(info.from);
        // Preserve any newer `OfferReply` installed while `HaveStat` was in flight.
        if let Some(existing) = task.offer_reply.get_mut(&info.from) {
            if existing.epoch == entry.epoch && existing.view == entry.view {
                existing.expires = merge_expiry(existing.expires, entry.expires);
                existing.deadline = existing.deadline.max(reply_deadline);
            } else if entry.view > existing.view {
                *existing = OfferReply {
                    epoch: entry.epoch,
                    view: entry.view,
                    ask: entry.ask,
                    sha256: entry.sha256,
                    expires: entry.expires,
                    deadline: reply_deadline,
                };
            }
        } else {
            task.offer_reply.insert(
                info.from,
                OfferReply {
                    epoch: entry.epoch,
                    view: entry.view,
                    ask: entry.ask,
                    sha256: entry.sha256,
                    expires: entry.expires,
                    deadline: reply_deadline,
                },
            );
        }
        if task.have_sha256.is_none() {
            task.have_sha256 = Some(entry.sha256);
        }
        task.recompute_offer_meta();
        task.ready_at = task.ready_at.min(now);
        if let Some(exp) = corrupt_expires {
            self.start_repair(now, info.key, exp, info.stat_seq, out);
        } else {
            self.schedule_transfers(now, out);
        }
    }

    fn on_serve_end(
        &mut self,
        now: Nanos,
        info: ServeEndOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let stat = match done {
            BlobDone::Stat(stat) => stat,
            BlobDone::Corrupt { expires } => {
                let seq = self.take_seq();
                self.start_repair(now, BlobKey::from(info.blob), expires, seq, out);
                return;
            }
            _ => {
                self.counters.anomalies += 1;
                return;
            }
        };
        if self.epoch != info.epoch
            || self.member_role == MemberRole::Retired
            || info.to.0 == self.config.replica
            || self.members.stint_mismatch(info.to.0, info.to.1)
        {
            return;
        }
        match stat {
            Some(s) => {
                // Only known members (in `current` or primary's `next`) may
                // extend open upload offer deadlines.
                if self.members.contains(info.to.0, info.to.1) {
                    self.record_offer_probe(now, info.to, BlobKey::from(info.blob));
                }
                self.send(
                    info.to.0,
                    info.ask,
                    BlobBody::Chunk {
                        blob: info.blob,
                        sha256: s.sha256,
                        expires: s.expires,
                        offset: info.blob.len,
                        crc: 0,
                        chunk: Bytes::new(),
                    },
                    out,
                );
            }
            None if self.is_whole_since(info.issued_whole_gen)
                && self.repair_count == 0
                && self.member_role == MemberRole::Member =>
            {
                self.send(info.to.0, info.ask, BlobBody::None { blob: info.blob }, out);
            }
            None => {}
        }
    }

    fn on_serve_chunk(
        &mut self,
        now: Nanos,
        info: ServeChunkOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let res = match done {
            BlobDone::ReadRaw(res) => res,
            BlobDone::Corrupt { expires } => {
                let seq = self.take_seq();
                self.start_repair(now, BlobKey::from(info.blob), expires, seq, out);
                return;
            }
            _ => {
                self.counters.anomalies += 1;
                return;
            }
        };
        match res {
            Some(read) => {
                if read.data.is_empty()
                    || read.data.len() > info.requested
                    || info
                        .offset
                        .checked_add(read.data.len() as u64)
                        .is_none_or(|end| end > info.blob.len)
                {
                    self.stop(out);
                    return;
                }
                if self.epoch != info.epoch
                    || self.member_role == MemberRole::Retired
                    || info.to.0 == self.config.replica
                    || self.members.stint_mismatch(info.to.0, info.to.1)
                {
                    return;
                }
                if self.members.contains(info.to.0, info.to.1) {
                    let step = (read.data.len() as u64).max(self.config.chunk as u64);
                    let next_offset = info.offset.saturating_add(step);
                    self.record_offer_progress(
                        now,
                        info.to,
                        BlobKey::from(info.blob),
                        info.offset,
                        next_offset,
                    );
                }
                let crc = crc32c(&read.data);
                self.send(
                    info.to.0,
                    info.ask,
                    BlobBody::Chunk {
                        blob: info.blob,
                        sha256: read.stat.sha256,
                        expires: read.stat.expires,
                        offset: info.offset,
                        crc,
                        chunk: read.data,
                    },
                    out,
                );
            }
            None if self.is_whole_since(info.issued_whole_gen)
                && self.repair_count == 0
                && self.member_role == MemberRole::Member
                && self.epoch == info.epoch
                && info.to.0 != self.config.replica
                && !self.members.stint_mismatch(info.to.0, info.to.1) =>
            {
                self.send(info.to.0, info.ask, BlobBody::None { blob: info.blob }, out);
            }
            None => {}
        }
    }

    fn on_serve_names(&mut self, info: ServeNamesOp, done: BlobDone, out: &mut Vec<BlobOutput>) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let BlobDone::Names { entries, end } = done else {
            self.counters.anomalies += 1;
            return;
        };
        if entries.len() > info.max
            || !is_strictly_sorted_names(&entries)
            || (entries.is_empty() && !end)
        {
            self.stop(out);
            return;
        }
        if let (Some(cursor), Some(first)) = (info.after, entries.first())
            && key(&first.blob) <= key(&cursor)
        {
            self.stop(out);
            return;
        }
        if self.epoch != info.epoch
            || self.member_role == MemberRole::Retired
            || info.to.0 == self.config.replica
            || self.members.stint_mismatch(info.to.0, info.to.1)
        {
            return;
        }
        if !self.is_whole_since(info.issued_whole_gen)
            || self.repair_count != 0
            || self.member_role != MemberRole::Member
            || self.view < info.min_view
        {
            self.send(
                info.to.0,
                info.ask,
                BlobBody::Names {
                    covers: false,
                    end: false,
                    entries: Vec::new(),
                },
                out,
            );
            return;
        }
        self.send(
            info.to.0,
            info.ask,
            BlobBody::Names {
                covers: true,
                end,
                entries,
            },
            out,
        );
    }

    fn on_copy_begin(
        &mut self,
        now: Nanos,
        key: BlobKey,
        attempt: u64,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let is_current = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| tr.attempt == attempt && tr.write_state == WriteState::Beginning);
        if !is_current {
            self.closing_writes = self.closing_writes.saturating_sub(1);
            if let BlobDone::Begun(write_id) = done {
                self.emit_abort(write_id, out);
            }
            self.schedule_transfers(now, out);
            return;
        }
        match done {
            BlobDone::Begun(write_id) => {
                if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
                    tr.write_state = WriteState::Ready { id: write_id };
                }
                self.drive_write(key, out);
            }
            BlobDone::Full => {
                if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
                    tr.write_state = WriteState::Idle;
                }
                self.handle_store_full(now, key, out);
            }
            _ => {
                self.counters.anomalies += 1;
                if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
                    tr.write_state = WriteState::Idle;
                }
                self.detach_transfer(key, None, out);
                self.schedule_transfers(now, out);
            }
        }
    }

    fn on_copy_write(
        &mut self,
        now: Nanos,
        info: CopyWriteOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let is_current = self
            .tasks
            .get(&info.key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| {
                tr.attempt == info.attempt
                    && tr.write_state
                        == WriteState::Writing {
                            id: info.write_id,
                            len: info.len,
                        }
            });
        if !is_current {
            self.closing_writes = self.closing_writes.saturating_sub(1);
            self.emit_abort(info.write_id, out);
            self.schedule_transfers(now, out);
            return;
        }
        if done != BlobDone::Done {
            self.counters.anomalies += 1;
            self.detach_transfer(info.key, Some(info.write_id), out);
            self.schedule_transfers(now, out);
            return;
        }
        let mut stale_asks = Vec::new();
        if let Some(tr) = self
            .tasks
            .get_mut(&info.key)
            .and_then(|t| t.transfer.as_mut())
        {
            tr.written = tr.written.saturating_add(info.len);
            tr.write_state = WriteState::Ready { id: info.write_id };
            tr.prune_written_buffered();
            let written = tr.written;
            tr.in_flight.retain(|&off, req| {
                if off < written {
                    stale_asks.push(req.ask);
                    false
                } else {
                    true
                }
            });
        }
        for ask in stale_asks {
            self.want_by_ask.remove(&ask);
        }
        self.drive_write(info.key, out);
        self.fill_window(now, info.key, out);
    }

    fn on_copy_finish(
        &mut self,
        now: Nanos,
        info: CopyFinishOp,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        if let BlobDone::Finished { expires } = done
            && !expiry_covers(expires, info.requested_expires)
        {
            self.stop(out);
            return;
        }
        let is_current = self
            .tasks
            .get(&info.key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| {
                tr.attempt == info.attempt && tr.write_state == WriteState::Finishing
            });
        if !is_current {
            self.closing_writes = self.closing_writes.saturating_sub(1);
            if let BlobDone::Finished { expires } = done
                && self.tasks.contains_key(&info.key)
            {
                let seq = self.take_seq();
                self.complete_local_blob(info.key, Some(info.sha256), expires, seq, out);
                self.maybe_finish_sync(out);
                self.drive_question(now, out);
                self.maybe_finish_question(out);
            }
            self.schedule_transfers(now, out);
            return;
        }

        // `FinishCopy` consumes the write handle in every outcome.
        let taken = self
            .tasks
            .get_mut(&info.key)
            .and_then(|t| t.transfer.take());
        let contributors = if let Some(tr) = taken {
            for req in tr.in_flight.values() {
                self.want_by_ask.remove(&req.ask);
            }
            tr.contributors
        } else {
            BTreeSet::new()
        };
        self.active_count = self.active_count.saturating_sub(1);

        match done {
            BlobDone::Finished { expires } => {
                let seq = self.take_seq();
                self.complete_local_blob(info.key, Some(info.sha256), expires, seq, out);
            }
            BlobDone::Mismatch => {
                self.counters.bad_bodies += 1;
                let self_peer = self.self_peer();
                if let Some(task) = self.tasks.get_mut(&info.key) {
                    for &peer in &contributors {
                        if peer != self_peer && self.members.contains_current(peer.0, peer.1) {
                            task.peer_track
                                .entry(peer)
                                .or_default()
                                .record_pause(now, self.config.pause);
                        }
                    }
                    // If a peer offered `Have` with this exact failing digest
                    // and supplied the body alone (or it was a 0-byte `Have`),
                    // drop its offer so we do not loop on a bogus digest.
                    let had_reply = !task.offer_reply.is_empty();
                    let mut dropped_peers = Vec::new();
                    task.offer_reply.retain(|&peer, reply| {
                        let bogus = reply.sha256 == info.sha256
                            && (contributors.is_empty()
                                || (contributors.len() == 1 && contributors.contains(&peer)));
                        if bogus {
                            dropped_peers.push(peer);
                        }
                        !bogus
                    });
                    if contributors.is_empty() {
                        for peer in dropped_peers {
                            if peer != self_peer && self.members.contains_current(peer.0, peer.1) {
                                task.peer_track
                                    .entry(peer)
                                    .or_default()
                                    .record_pause(now, self.config.pause);
                            }
                        }
                    }
                    if had_reply && task.offer_reply.is_empty() {
                        self.taking_count -= 1;
                    }
                    if task.have_sha256 == Some(info.sha256) {
                        task.have_sha256 = None;
                    }
                    task.recompute_offer_meta();
                    task.ready_at = earliest_peer_ready(
                        &self.members,
                        self_peer,
                        self.config.pause,
                        task,
                        &self.loads,
                        now,
                    );
                }
                self.cleanup_task_if_idle(info.key, out);
            }
            BlobDone::Full => {
                self.counters.store_full += 1;
                self.drop_offers_and_backoff(now, info.key);
                self.cleanup_task_if_idle(info.key, out);
            }
            _ => {
                self.counters.anomalies += 1;
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.drive_question(now, out);
        self.maybe_finish_question(out);
        self.schedule_transfers(now, out);
    }

    // -----------------------------------------------------------------------
    // Completion, absence, and transfer scheduling
    // -----------------------------------------------------------------------

    fn record_offer_probe(&mut self, now: Nanos, peer: PeerId, key: BlobKey) {
        let Some(ids) = self.offers_by_blob.get(&key) else {
            return;
        };
        let timeout = self.config.offer_timeout;
        for &id in ids {
            if let Some(offer) = self.offers.get_mut(&id) {
                if !offer.local_confirmed || offer.holders.contains(&peer) {
                    continue;
                }
                offer.peer_last_want.insert(peer, now);
                if let std::collections::btree_map::Entry::Vacant(v) =
                    offer.peer_next_offset.entry(peer)
                {
                    v.insert(offer.blob.len.saturating_add(1));
                    offer.deadline = offer.deadline.max(now.saturating_add(timeout));
                }
            }
        }
    }

    fn record_offer_progress(
        &mut self,
        now: Nanos,
        peer: PeerId,
        key: BlobKey,
        offset: u64,
        next_offset: u64,
    ) {
        let Some(ids) = self.offers_by_blob.get(&key) else {
            return;
        };
        let timeout = self.config.offer_timeout;
        for &id in ids {
            if let Some(offer) = self.offers.get_mut(&id) {
                if !offer.local_confirmed || offer.holders.contains(&peer) {
                    continue;
                }
                offer.peer_last_want.insert(peer, now);
                let advanced = offer
                    .peer_next_offset
                    .get(&peer)
                    .is_none_or(|&req| offset >= req);
                if advanced {
                    offer.peer_next_offset.insert(peer, next_offset);
                    offer.deadline = offer.deadline.max(now.saturating_add(timeout));
                }
            }
        }
    }

    fn complete_local_blob(
        &mut self,
        key: BlobKey,
        local_sha256: Option<[u8; 32]>,
        effective_expires: u64,
        observed_seq: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        let mut held_replies = Vec::new();
        let mut emit_fetched = false;
        let mut ready_loads = Vec::new();
        let mut need_remove = false;
        let blob = BlobRef::from(key);
        let permanent = effective_expires == 0;

        if let Some(task) = self.tasks.get_mut(&key) {
            if let Some(ws) = task.want_started_seq
                && (permanent || observed_seq >= ws)
            {
                task.want_started_seq = None;
                self.wanted_count -= 1;
                emit_fetched = true;
            }
            let loads = &mut self.loads;
            task.load_ids.retain(|&lid| {
                let eligible = permanent
                    || loads
                        .get(&lid)
                        .is_some_and(|w| observed_seq >= w.started_seq);
                if eligible {
                    loads.remove(&lid);
                    ready_loads.push(lid);
                    false
                } else {
                    true
                }
            });
            let had_reply = !task.offer_reply.is_empty();
            task.offer_reply.retain(|&peer, reply| {
                if let Some(sha) = local_sha256
                    && reply.sha256 != sha
                {
                    // Local durable copy has a different SHA-256; drop offer
                    // without sending `Held`.
                    return false;
                }
                if expiry_covers(effective_expires, reply.expires) {
                    held_replies.push((peer, reply.epoch, reply.view, reply.ask));
                    false
                } else {
                    true
                }
            });
            if had_reply && task.offer_reply.is_empty() {
                self.taking_count -= 1;
            }
            if let Some(ss) = task.sync_started_seq
                && (permanent || observed_seq >= ss)
                && task
                    .sync_min_expires
                    .is_none_or(|need| expiry_covers(effective_expires, need))
            {
                task.sync_started_seq = None;
                task.sync_min_expires = None;
                self.sync_count -= 1;
            }
            if let Some(qs) = task.question_started_seq
                && (permanent || observed_seq >= qs)
                && task
                    .question_min_expires
                    .is_none_or(|need| expiry_covers(effective_expires, need))
            {
                task.question_started_seq = None;
                task.question_min_expires = None;
                self.question_count -= 1;
            }
            if let Some(rs) = task.repair_started_seq
                && (permanent || observed_seq >= rs)
                && task
                    .repair_min_expires
                    .is_none_or(|need| expiry_covers(effective_expires, need))
            {
                task.repair_started_seq = None;
                task.repair_min_expires = None;
                self.repair_count -= 1;
            }
            task.recompute_offer_meta();
            if task.has_waiters() {
                let dominated = !permanent
                    && matches!(
                        task.stat_state,
                        StatState::Absent { stat_seq, .. } if observed_seq < stat_seq
                    );
                if !dominated {
                    task.stat_state = StatState::PresentNeedsUpgrade;
                }
            } else {
                need_remove = true;
            }
        }

        if need_remove {
            self.remove_task(key, out);
        }
        if self.whole && self.repair_count == 0 {
            self.recheck_whole_stats(out);
        }
        for (peer, reply_epoch, reply_view, ask) in held_replies {
            // Race A: emit `Held` only if epoch and view still match the `Have`.
            if self.epoch == reply_epoch
                && self.view == reply_view
                && self.member_role != MemberRole::Retired
                && self.members.contains_current(peer.0, peer.1)
                && peer != self.self_peer()
            {
                self.send_with_view(
                    peer.0,
                    ask,
                    reply_view,
                    BlobBody::Held {
                        blob,
                        expires: effective_expires,
                    },
                    out,
                );
            }
        }
        if emit_fetched {
            self.counters.wants_fetched += 1;
            out.push(BlobOutput::Fetched {
                blob,
                expires: effective_expires,
            });
        }
        for id in ready_loads {
            self.counters.loads_ready += 1;
            out.push(BlobOutput::LoadReady {
                id,
                blob,
                expires: effective_expires,
            });
        }
    }

    fn resolve_absent_if_quorum(&mut self, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let self_peer = self.self_peer();
        let whole = self.whole && self.repair_count == 0 && self.member_role == MemberRole::Member;
        let whole_gen = self.whole_gen;
        let members = &self.members;
        let blob = BlobRef::from(key);
        let mut emit_absent = false;
        let mut fail_loads = Vec::new();
        let mut finished_repair = false;

        // R2: absence requires `w(n)` whole members of `current` only (never
        // `next` or learners). A local absence vote is suppressed whenever a
        // repair is active on the task or its `whole_gen` is `None`.
        let is_absent_for = |has_repair: bool,
                             stat_state: StatState,
                             none_from: &BTreeMap<PeerId, u64>,
                             started_seq: u64|
         -> bool {
            let local_vote = whole
                && !has_repair
                && matches!(
                    stat_state,
                    StatState::Absent {
                        whole_gen: Some(g),
                        stat_seq,
                    } if g == whole_gen && stat_seq >= started_seq
                );
            members.has_whole_quorum(|r| {
                if r == self_peer {
                    local_vote
                } else {
                    none_from
                        .get(&r)
                        .is_some_and(|&vote_seq| vote_seq >= started_seq)
                }
            })
        };

        if let Some(task) = self.tasks.get_mut(&key) {
            let stat_state = task.stat_state;
            let has_repair = task.is_repair();
            if let Some(ws) = task.want_started_seq
                && is_absent_for(has_repair, stat_state, &task.none_from, ws)
            {
                task.want_started_seq = None;
                self.wanted_count -= 1;
                emit_absent = true;
            }
            let none_from = &task.none_from;
            let loads = &mut self.loads;
            task.load_ids.retain(|&lid| {
                let absent = loads.get(&lid).is_some_and(|w| {
                    is_absent_for(has_repair, stat_state, none_from, w.started_seq)
                });
                if absent {
                    loads.remove(&lid);
                    fail_loads.push(lid);
                    false
                } else {
                    true
                }
            });
            if let Some(ss) = task.sync_started_seq
                && is_absent_for(has_repair, stat_state, &task.none_from, ss)
            {
                task.sync_started_seq = None;
                task.sync_min_expires = None;
                self.sync_count -= 1;
            }
            if let Some(qs) = task.question_started_seq
                && is_absent_for(has_repair, stat_state, &task.none_from, qs)
            {
                task.question_started_seq = None;
                task.question_min_expires = None;
                self.question_count -= 1;
            }
            if let Some(rs) = task.repair_started_seq
                && is_absent_for(true, stat_state, &task.none_from, rs)
            {
                task.repair_started_seq = None;
                task.repair_min_expires = None;
                self.repair_count -= 1;
                finished_repair = true;
            }
            task.recompute_offer_meta();
        }
        if finished_repair && self.whole && self.repair_count == 0 {
            self.recheck_whole_stats(out);
        }
        if emit_absent {
            self.counters.wants_absent += 1;
            out.push(BlobOutput::Absent { blob });
        }
        for id in fail_loads {
            self.counters.loads_absent += 1;
            out.push(BlobOutput::LoadFailed {
                id,
                blob,
                refusal: Refusal::new(RefusalCode::NotFound, "blob not found on group quorum"),
            });
        }
    }

    fn cleanup_task_if_idle(&mut self, key: BlobKey, out: &mut Vec<BlobOutput>) -> bool {
        let remove = self.tasks.get(&key).is_some_and(|t| !t.has_waiters());
        if remove {
            self.remove_task(key, out);
            true
        } else {
            false
        }
    }

    fn remove_task(&mut self, key: BlobKey, out: &mut Vec<BlobOutput>) {
        self.cancel_transfer_for_removal(key, out);
        if let Some(removed) = self.tasks.remove(&key) {
            if removed.needs_paced_stat {
                self.needed_stat_count = self.needed_stat_count.saturating_sub(1);
            }
            if removed.pending_restage.is_some() {
                self.restaging_count = self.restaging_count.saturating_sub(1);
            }
        }
    }

    fn cancel_transfer_for_removal(&mut self, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.take()) else {
            return;
        };
        for req in tr.in_flight.values() {
            self.want_by_ask.remove(&req.ask);
        }
        self.active_count = self.active_count.saturating_sub(1);
        match tr.write_state {
            WriteState::Idle => {}
            WriteState::Ready { id } => self.emit_abort(id, out),
            WriteState::Beginning | WriteState::Writing { .. } | WriteState::Finishing => {
                // Keep store write concurrency bounded until the in-flight op
                // returns (and, for `Begin`/`Write`, until its `Abort` completes).
                self.closing_writes += 1;
            }
        }
    }

    fn detach_transfer(
        &mut self,
        key: BlobKey,
        abort_id: Option<BlobWriteId>,
        out: &mut Vec<BlobOutput>,
    ) {
        if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.take()) {
            for req in tr.in_flight.values() {
                self.want_by_ask.remove(&req.ask);
            }
            self.active_count = self.active_count.saturating_sub(1);
            if let Some(id) = abort_id {
                self.emit_abort(id, out);
            } else if let WriteState::Ready { id } = tr.write_state {
                self.emit_abort(id, out);
            } else if tr.has_store_op_in_flight() {
                self.closing_writes += 1;
            }
        }
    }

    fn handle_store_full(&mut self, now: Nanos, key: BlobKey, out: &mut Vec<BlobOutput>) {
        self.counters.store_full += 1;
        self.detach_transfer(key, None, out);
        self.drop_offers_and_backoff(now, key);
        self.cleanup_task_if_idle(key, out);
        self.schedule_transfers(now, out);
    }

    fn drop_offers_and_backoff(&mut self, now: Nanos, key: BlobKey) {
        if let Some(task) = self.tasks.get_mut(&key) {
            if !task.offer_reply.is_empty() {
                task.offer_reply.clear();
                self.taking_count -= 1;
            }
            task.have_sha256 = None;
            task.recompute_offer_meta();
            task.ready_at = now.saturating_add(self.config.pause);
        }
    }

    fn ensure_fresh_stat(&mut self, key: BlobKey, started_seq: u64, out: &mut Vec<BlobOutput>) {
        let action = {
            let Some(task) = self.tasks.get_mut(&key) else {
                return;
            };
            if task.has_fresh_stat_for(
                self.whole && self.repair_count == 0 && !task.is_repair(),
                self.whole_gen,
                started_seq,
            ) {
                return;
            }
            if let Some((_, in_flight_seq)) = task.pending_stat {
                if in_flight_seq < started_seq {
                    task.needs_restat = true;
                }
                false
            } else {
                if task.needs_paced_stat {
                    task.needs_paced_stat = false;
                    self.needed_stat_count -= 1;
                }
                true
            }
        };
        if action {
            self.issue_task_stat(key, false, out);
        }
    }

    fn issue_task_stat(&mut self, key: BlobKey, from_sync_budget: bool, out: &mut Vec<BlobOutput>) {
        let stat_seq = self.take_seq();
        let issued_whole_gen = self.current_whole_gen();
        let op_id = self.emit_store(
            BlobOp::Stat {
                blob: BlobRef::from(key),
            },
            PendingOp::TaskStat(TaskStatOp {
                key,
                from_sync_budget,
                stat_seq,
                issued_whole_gen,
            }),
            out,
        );
        if let Some(task) = self.tasks.get_mut(&key) {
            task.pending_stat = Some((op_id, stat_seq));
        }
    }

    fn schedule_transfers(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        let self_peer = self.self_peer();
        while self.active_count + self.closing_writes + self.restaging_count < self.config.incoming
        {
            let next_key = self
                .tasks
                .iter()
                .filter(|(_, t)| t.transfer.is_none() && t.ready_at <= now)
                .filter(|(_, t)| {
                    if t.stat_state == StatState::PresentNeedsUpgrade {
                        t.pending_restage.is_none() && t.min_expires.is_some()
                    } else if t.can_transfer() {
                        // A 0-byte `Have` needs no peer at all once we know sha256.
                        (t.blob.len == 0 && t.have_sha256.is_some())
                            || choose_peer(&self.members, self_peer, t, &self.loads, None, now)
                                .is_some()
                    } else {
                        false
                    }
                })
                .min_by_key(|&(k, t)| (!t.is_foreground(), t.ready_at, *k))
                .map(|(&k, t)| (k, t.stat_state == StatState::PresentNeedsUpgrade));
            let Some((key, is_restage)) = next_key else {
                break;
            };
            if is_restage {
                let Some((blob, expected_sha256, expires)) = self
                    .tasks
                    .get(&key)
                    .and_then(|t| Some((t.blob, t.have_sha256, t.min_expires?)))
                else {
                    continue;
                };
                let stat_seq = self.take_seq();
                let issued_whole_gen = self.current_whole_gen();
                let op_id = self.emit_store(
                    BlobOp::Restage {
                        blob,
                        expected_sha256,
                        expires,
                    },
                    PendingOp::Restage(RestageOp {
                        key,
                        stat_seq,
                        issued_whole_gen,
                        expected_sha256,
                    }),
                    out,
                );
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.pending_restage = Some((op_id, stat_seq));
                    self.restaging_count += 1;
                }
                continue;
            }
            let attempt = self.next_attempt_id;
            self.next_attempt_id = self.next_attempt_id.wrapping_add(1);
            let mut tr = Transfer::new(attempt, now);
            if let Some(task) = self.tasks.get_mut(&key) {
                let offer_only = !task.is_wanted()
                    && task.load_ids.is_empty()
                    && !task.is_sync()
                    && !task.is_question()
                    && !task.is_repair();
                if task.blob.len == 0
                    && let Some(sha) = task.have_sha256
                {
                    tr.expected_sha256 = Some(sha);
                    tr.copy_expires = task.min_expires;
                } else if offer_only {
                    tr.expected_sha256 = task.have_sha256;
                }
                task.transfer = Some(tr);
            }
            self.active_count += 1;
            self.drive_write(key, out);
            self.fill_window(now, key, out);
        }
    }

    fn has_waiting_ready_task(&self, now: Nanos) -> bool {
        let self_peer = self.self_peer();
        self.tasks.values().any(|t| {
            t.transfer.is_none()
                && t.can_transfer()
                && t.ready_at <= now
                && ((t.blob.len == 0 && t.have_sha256.is_some())
                    || choose_peer(&self.members, self_peer, t, &self.loads, None, now).is_some())
        })
    }

    fn fill_window(&mut self, now: Nanos, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let self_peer = self.self_peer();
        loop {
            let plan = {
                let Some(task) = self.tasks.get(&key) else {
                    return;
                };
                let Some(tr) = &task.transfer else {
                    return;
                };
                if tr.write_state == WriteState::Finishing {
                    return;
                }
                if tr.window_used() >= self.config.window {
                    return;
                }
                if task.blob.len == 0 {
                    if tr.expected_sha256.is_some() || !tr.in_flight.is_empty() {
                        return;
                    }
                    let Some(peer) = choose_peer(
                        &self.members,
                        self_peer,
                        task,
                        &self.loads,
                        tr.source_peer,
                        now,
                    ) else {
                        return;
                    };
                    (peer, 0u64, 0u64, task.blob)
                } else {
                    let start = tr.writing_end();
                    let Some(offset) = next_gap(start, task.blob.len, &tr.buffered, &tr.in_flight)
                    else {
                        return;
                    };
                    let Some(peer) = choose_peer(
                        &self.members,
                        self_peer,
                        task,
                        &self.loads,
                        tr.source_peer,
                        now,
                    ) else {
                        return;
                    };
                    let step = tr
                        .peer_chunk
                        .unwrap_or(self.config.chunk as u64)
                        .min(self.config.chunk as u64)
                        .max(1);
                    let expected_len = (task.blob.len - offset).min(step);
                    (peer, offset, expected_len, task.blob)
                }
            };
            let (peer, offset, expected_len, blob) = plan;
            let ask = self.draw_ask();
            let sent_seq = self.take_seq();
            if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
                tr.in_flight.insert(
                    offset,
                    InFlightChunk {
                        peer,
                        ask,
                        sent_seq,
                        expected_len,
                        backoff: self.config.retry,
                        retry_at: now.saturating_add(self.config.retry),
                    },
                );
                self.want_by_ask.insert(ask, (key, offset));
            }
            self.send(peer.0, ask, BlobBody::Want { blob, offset }, out);
        }
    }

    fn drive_write(&mut self, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let action = {
            let Some(task) = self.tasks.get_mut(&key) else {
                return;
            };
            let blob = task.blob;
            let min_expires = task.min_expires;
            let Some(tr) = &mut task.transfer else {
                return;
            };
            match tr.write_state {
                WriteState::Idle => {
                    let ready = if blob.len == 0 {
                        tr.expected_sha256.is_some()
                    } else {
                        tr.has_buffered_covering(tr.written)
                    };
                    if ready {
                        tr.write_state = WriteState::Beginning;
                        Some(WriteAction::Begin(tr.attempt))
                    } else {
                        None
                    }
                }
                WriteState::Ready { id } => {
                    tr.prune_written_buffered();
                    if tr.written == blob.len {
                        let Some(sha256) = tr.expected_sha256 else {
                            return;
                        };
                        let expires = match (min_expires, tr.copy_expires) {
                            (Some(a), Some(b)) => merge_expiry(a, b),
                            (Some(a), None) => a,
                            (None, Some(b)) => b,
                            (None, None) => 0,
                        };
                        let mut cancel_asks = Vec::new();
                        for req in tr.in_flight.values() {
                            cancel_asks.push(req.ask);
                        }
                        tr.in_flight.clear();
                        tr.buffered.clear();
                        tr.write_state = WriteState::Finishing;
                        Some(WriteAction::Finish {
                            attempt: tr.attempt,
                            id,
                            blob,
                            sha256,
                            expires,
                            cancel_asks,
                        })
                    } else if let Some(data) = tr.take_buffered_covering(tr.written) {
                        let len = data.len() as u64;
                        tr.write_state = WriteState::Writing { id, len };
                        Some(WriteAction::Write {
                            attempt: tr.attempt,
                            id,
                            data,
                            len,
                        })
                    } else {
                        None
                    }
                }
                WriteState::Beginning | WriteState::Writing { .. } | WriteState::Finishing => None,
            }
        };
        match action {
            Some(WriteAction::Begin(attempt)) => {
                self.emit_store(BlobOp::Begin, PendingOp::CopyBegin { key, attempt }, out);
            }
            Some(WriteAction::Write {
                attempt,
                id,
                data,
                len,
            }) => {
                self.emit_store(
                    BlobOp::Write { id, data },
                    PendingOp::CopyWrite(CopyWriteOp {
                        key,
                        attempt,
                        write_id: id,
                        len,
                    }),
                    out,
                );
            }
            Some(WriteAction::Finish {
                attempt,
                id,
                blob,
                sha256,
                expires,
                cancel_asks,
            }) => {
                for a in cancel_asks {
                    self.want_by_ask.remove(&a);
                }
                self.emit_store(
                    BlobOp::FinishCopy {
                        id,
                        blob,
                        sha256,
                        expires,
                    },
                    PendingOp::CopyFinish(CopyFinishOp {
                        key,
                        attempt,
                        sha256,
                        requested_expires: expires,
                    }),
                    out,
                );
            }
            None => {}
        }
    }

    fn maybe_demote_if_stuck(&mut self, now: Nanos, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let stall_limit = {
            let Some(tr) = self.tasks.get(&key).and_then(|t| t.transfer.as_ref()) else {
                return;
            };
            if tr.has_store_op_in_flight() {
                return;
            }
            // Give partially written bodies more grace before aborting written work.
            if tr.written > 0 {
                self.config.pause.saturating_mul(3)
            } else {
                self.config.pause
            }
        };

        let decision = {
            let Some(task) = self.tasks.get(&key) else {
                return;
            };
            let Some(tr) = &task.transfer else {
                return;
            };
            if !tr.in_flight.is_empty() {
                if now >= tr.last_progress.saturating_add(stall_limit)
                    && self.has_waiting_ready_task(now)
                {
                    DemoteAction::Demote(now.saturating_add(self.config.pause))
                } else {
                    return;
                }
            } else if tr.saw_sha_conflict {
                DemoteAction::ResetConflict
            } else if tr.write_state == WriteState::Idle {
                DemoteAction::Demote(earliest_peer_ready(
                    &self.members,
                    self.self_peer(),
                    self.config.pause,
                    task,
                    &self.loads,
                    now,
                ))
            } else {
                let solo_limit = if tr.written > 0 {
                    self.config.pause.saturating_mul(4)
                } else {
                    self.config.pause.saturating_mul(2)
                };
                let stalled = now >= tr.last_progress.saturating_add(solo_limit)
                    || (now >= tr.last_progress.saturating_add(stall_limit)
                        && self.has_waiting_ready_task(now));
                if stalled {
                    DemoteAction::Demote(earliest_peer_ready(
                        &self.members,
                        self.self_peer(),
                        self.config.pause,
                        task,
                        &self.loads,
                        now,
                    ))
                } else {
                    return;
                }
            }
        };

        match decision {
            DemoteAction::ResetConflict => {
                let (contributors, failed_sha) = self
                    .tasks
                    .get(&key)
                    .and_then(|t| t.transfer.as_ref())
                    .map(|tr| (tr.contributors.clone(), tr.expected_sha256))
                    .unwrap_or_default();
                self.detach_transfer(key, None, out);
                let self_peer = self.self_peer();
                if let Some(task) = self.tasks.get_mut(&key) {
                    for &p in &contributors {
                        if p != self_peer && self.members.contains_current(p.0, p.1) {
                            task.peer_track
                                .entry(p)
                                .or_default()
                                .record_pause(now, self.config.pause);
                        }
                    }
                    // Allow non-contributor peers a fresh attempt from offset 0
                    // with their own SHA-256 digest.
                    for (&p, track) in &mut task.peer_track {
                        if !contributors.contains(&p) {
                            track.cooldown_until = now;
                            track.strikes = 0;
                        }
                    }
                    // Rotate away from any poisoned `have_sha256` so an honest
                    // peer's offer or chunk digest can proceed.
                    if let Some(bad_sha) = failed_sha
                        && task.have_sha256 == Some(bad_sha)
                    {
                        task.have_sha256 = task
                            .offer_reply
                            .iter()
                            .find(|(p, r)| !contributors.contains(p) && r.sha256 != bad_sha)
                            .map(|(_, r)| r.sha256);
                    }
                    task.rr_offset = task.rr_offset.wrapping_add(1);
                    task.ready_at = earliest_peer_ready(
                        &self.members,
                        self_peer,
                        self.config.pause,
                        task,
                        &self.loads,
                        now,
                    );
                }
            }
            DemoteAction::Demote(ready_at) => {
                self.detach_transfer(key, None, out);
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.ready_at = ready_at.max(now.saturating_add(self.config.retry));
                    task.rr_offset = task.rr_offset.wrapping_add(1);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Timers and retries
    // -----------------------------------------------------------------------

    fn tick_offers(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if self.offers.is_empty() {
            return;
        }
        let is_primary = self.is_primary && self.member_role == MemberRole::Member;
        let cur_epoch = self.epoch;
        let cur_view = self.view;
        let ids: Vec<u64> = self.offers.keys().copied().collect();
        for id in ids {
            let decision = {
                let Some(offer) = self.offers.get_mut(&id) else {
                    continue;
                };
                if !is_primary || offer.epoch != cur_epoch || offer.view != cur_view {
                    OfferTick::FailNotLeader
                } else if offer.local_confirmed && offer.has_quorum(&self.members) {
                    OfferTick::Held(offer.blob, offer.effective_expires)
                } else if now >= offer.deadline {
                    OfferTick::Expired
                } else if offer.local_confirmed && now >= offer.next_send {
                    offer.next_send = now.saturating_add(self.config.retry);
                    let mut to_send = Vec::new();
                    for (&peer, &ask) in &offer.peer_asks {
                        if offer.holders.contains(&peer) {
                            continue;
                        }
                        let recently_pulling = offer
                            .peer_last_want
                            .get(&peer)
                            .is_some_and(|&t| now < t.saturating_add(self.config.retry));
                        if !recently_pulling {
                            to_send.push((peer.0, ask, offer.view, offer.sha256, offer.expires));
                        }
                    }
                    OfferTick::Send(offer.blob, to_send)
                } else {
                    OfferTick::Idle
                }
            };
            match decision {
                OfferTick::FailNotLeader => {
                    let refusal = self.not_leader();
                    self.fail_offer(id, refusal, out);
                }
                OfferTick::Held(blob, expires) => {
                    self.remove_offer(id);
                    self.counters.offers_held += 1;
                    out.push(BlobOutput::Held { id, blob, expires });
                }
                OfferTick::Expired => {
                    let refusal = self.overloaded();
                    self.fail_offer(id, refusal, out);
                }
                OfferTick::Send(blob, sends) => {
                    for (peer, ask, offer_view, sha256, expires) in sends {
                        self.send_with_view(
                            peer,
                            ask,
                            offer_view,
                            BlobBody::Have {
                                scope: self.config.scope,
                                blob,
                                sha256,
                                expires,
                            },
                            out,
                        );
                    }
                }
                OfferTick::Idle => {}
            }
        }
    }

    fn tick_deadlines(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if !self.loads.is_empty() && self.loads.values().any(|w| now >= w.deadline) {
            let expired_loads: Vec<(u64, BlobKey)> = self
                .loads
                .iter()
                .filter(|(_, w)| now >= w.deadline)
                .map(|(&id, w)| (id, w.key))
                .collect();
            for (id, key) in expired_loads {
                self.loads.remove(&id);
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.load_ids.remove(&id);
                }
                self.counters.loads_timed_out += 1;
                out.push(BlobOutput::LoadFailed {
                    id,
                    blob: BlobRef::from(key),
                    refusal: self.overloaded(),
                });
                self.cleanup_task_if_idle(key, out);
            }
        }

        if self.taking_count > 0 {
            let keys: Vec<BlobKey> = self
                .tasks
                .iter()
                .filter(|(_, t)| {
                    !t.offer_reply.is_empty() && t.offer_reply.values().any(|r| now >= r.deadline)
                })
                .map(|(&k, _)| k)
                .collect();
            for key in keys {
                let mut emptied = false;
                if let Some(task) = self.tasks.get_mut(&key)
                    && !task.offer_reply.is_empty()
                {
                    task.offer_reply.retain(|_, r| now < r.deadline);
                    if task.offer_reply.is_empty() {
                        emptied = true;
                    }
                    task.recompute_offer_meta();
                }
                if emptied {
                    self.taking_count -= 1;
                    self.cleanup_task_if_idle(key, out);
                }
            }
        }
    }

    fn tick_transfers(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if self.active_count == 0 {
            return;
        }
        let active_keys: Vec<BlobKey> = self
            .tasks
            .iter()
            .filter(|(_, t)| t.transfer.is_some())
            .map(|(&k, _)| k)
            .collect();

        for key in active_keys {
            let timed_out: Vec<(u64, PeerId, u64, Nanos)> = {
                let Some(tr) = self.tasks.get(&key).and_then(|t| t.transfer.as_ref()) else {
                    continue;
                };
                tr.in_flight
                    .iter()
                    .filter(|(_, req)| now >= req.retry_at)
                    .map(|(&off, req)| (off, req.peer, req.ask, req.backoff))
                    .collect()
            };
            let blob = BlobRef::from(key);
            let self_peer = self.self_peer();
            for (offset, old_peer, old_ask, old_backoff) in timed_out {
                let next_backoff = old_backoff.saturating_mul(2).min(self.config.pause);
                let alt_peer = {
                    let Some(task) = self.tasks.get_mut(&key) else {
                        continue;
                    };
                    task.peer_track.entry(old_peer).or_default().record_failure(
                        now,
                        self.config.retry,
                        self.config.pause,
                    );
                    if let Some(tr) = &mut task.transfer
                        && tr.source_peer == Some(old_peer)
                    {
                        tr.source_peer = None;
                    }
                    choose_peer(&self.members, self_peer, task, &self.loads, None, now)
                };
                match alt_peer {
                    Some(new_peer) if new_peer != old_peer => {
                        self.want_by_ask.remove(&old_ask);
                        let new_ask = self.draw_ask();
                        let sent_seq = self.take_seq();
                        if let Some(req) = self
                            .tasks
                            .get_mut(&key)
                            .and_then(|t| t.transfer.as_mut())
                            .and_then(|tr| tr.in_flight.get_mut(&offset))
                        {
                            req.peer = new_peer;
                            req.ask = new_ask;
                            req.sent_seq = sent_seq;
                            req.backoff = next_backoff;
                            req.retry_at = now.saturating_add(next_backoff);
                            self.want_by_ask.insert(new_ask, (key, offset));
                        }
                        self.send(new_peer.0, new_ask, BlobBody::Want { blob, offset }, out);
                    }
                    _ => {
                        // No alternate ready peer right now: keep waiting on
                        // `old_peer` by re-sending the SAME `ask` (keeping the
                        // original `sent_seq`) so slow links with RTT > `retry`
                        // do not livelock.
                        if let Some(req) = self
                            .tasks
                            .get_mut(&key)
                            .and_then(|t| t.transfer.as_mut())
                            .and_then(|tr| tr.in_flight.get_mut(&offset))
                        {
                            req.backoff = next_backoff;
                            req.retry_at = now.saturating_add(next_backoff);
                        }
                        self.send(old_peer.0, old_ask, BlobBody::Want { blob, offset }, out);
                    }
                }
            }
            self.fill_window(now, key, out);
            self.maybe_demote_if_stuck(now, key, out);
        }
    }

    fn tick_active_question(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if !self.is_primary || self.member_role != MemberRole::Member {
            return;
        }
        let self_peer = self.self_peer();
        let (view, nonce, pin_lsn, peers) = {
            let Some(q) = &mut self.active_question else {
                return;
            };
            if q.epoch != self.epoch || q.view != self.view || now < q.next_send {
                return;
            }
            q.next_send = now.saturating_add(self.config.retry);
            let peers: Vec<u16> = q
                .missing
                .iter()
                .filter(|&&p| p != self_peer)
                .map(|&(n, _)| n)
                .collect();
            (q.view, q.nonce, q.pin_lsn, peers)
        };
        for to in peers {
            self.send_with_view(
                to,
                nonce,
                view,
                BlobBody::WholeCheck { nonce, pin_lsn },
                out,
            );
        }
    }

    // -----------------------------------------------------------------------
    // Wholeness name-list sync (R3) and reconfiguration wholeness check
    // -----------------------------------------------------------------------

    fn drive_sync(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        // Issue bounded local `Stat` checks for discovered sync and question
        // entries.
        let stat_cap = self.config.serving;
        if self.needed_stat_count > 0 && self.sync_stat_count < stat_cap {
            let need = (stat_cap - self.sync_stat_count).min(self.needed_stat_count);
            let to_stat: Vec<BlobKey> = self
                .tasks
                .iter()
                .filter(|(_, t)| t.needs_paced_stat && t.pending_stat.is_none())
                .take(need)
                .map(|(&k, _)| k)
                .collect();
            for key in to_stat {
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.needs_paced_stat = false;
                    self.needed_stat_count -= 1;
                }
                self.sync_stat_count += 1;
                self.issue_task_stat(key, true, out);
            }
        }

        if self.whole || self.member_role == MemberRole::Retired {
            return;
        }
        let self_peer = self.self_peer();
        let quorum_listed = self.sync.as_ref().is_some_and(|sync| {
            self.members
                .has_sync_quorum(self_peer, |p| sync.peers.get(&p).is_some_and(|sp| sp.done))
        });
        if quorum_listed {
            return;
        }

        // Retry timed-out in-flight `List` requests reusing their `ask` and
        // reservation, or release stalled reservations at `pause` backoff when
        // another non-done peer is starved with `avail == 0`.
        let mut retries = Vec::new();
        if let Some(sync) = &mut self.sync {
            let initial_avail = self
                .config
                .taking
                .saturating_sub(self.sync_count.saturating_add(sync.reserved));
            let other_waiting = sync.peers.values().any(|sp| {
                !sp.done && sp.in_flight.is_none() && sp.next_send.is_none_or(|t| now >= t)
            });
            for (&peer, sp) in &mut sync.peers {
                let mut release_max = None;
                if let Some(req) = &mut sp.in_flight
                    && now >= req.retry_at
                {
                    if initial_avail == 0 && other_waiting && req.backoff >= self.config.pause {
                        release_max = Some(req.max);
                    } else {
                        req.backoff = req.backoff.saturating_mul(2).min(self.config.pause);
                        req.retry_at = now.saturating_add(req.backoff);
                        retries.push((peer.0, req.ask, req.after, req.max as u32));
                    }
                }
                if let Some(max) = release_max {
                    sp.in_flight = None;
                    sync.reserved = sync.reserved.saturating_sub(max);
                    sp.next_send = Some(now.saturating_add(self.config.pause));
                }
            }
        } else {
            return;
        }
        for (peer, ask, after, max) in retries {
            let pins = self
                .sync
                .as_ref()
                .map(|s| s.pins.clone())
                .unwrap_or_default();
            self.send(peer, ask, BlobBody::List { after, max, pins }, out);
        }

        // Issue new `List` pages within the `taking` sync budget so memory stays
        // strictly bounded regardless of how many blobs peers hold.
        let (ready_peers, avail) = match &self.sync {
            Some(sync) => {
                let avail = self
                    .config
                    .taking
                    .saturating_sub(self.sync_count.saturating_add(sync.reserved));
                if avail == 0 {
                    return;
                }
                let mut candidates: Vec<PeerId> = sync
                    .peers
                    .iter()
                    .filter(|(_, sp)| {
                        !sp.done && sp.in_flight.is_none() && sp.next_send.is_none_or(|t| now >= t)
                    })
                    .map(|(&p, _)| p)
                    .collect();
                if candidates.is_empty() {
                    return;
                }
                let rot = sync.rr % candidates.len();
                candidates.rotate_left(rot);
                (candidates, avail)
            }
            None => return,
        };

        let mut left = avail;
        let per_peer = (avail / ready_peers.len())
            .max(1)
            .min(self.config.names_page);
        let mut sent_any = false;
        for peer in ready_peers {
            if left == 0 {
                break;
            }
            let max = per_peer.min(left);
            let ask = self.draw_ask();
            let (after, pins) = {
                let Some(sync) = &mut self.sync else {
                    break;
                };
                let Some(sp) = sync.peers.get_mut(&peer) else {
                    continue;
                };
                let after = sp.after;
                sp.in_flight = Some(SyncInFlight {
                    ask,
                    after,
                    max,
                    backoff: self.config.retry,
                    retry_at: now.saturating_add(self.config.retry),
                });
                sync.reserved += max;
                (after, sync.pins.clone())
            };
            left -= max;
            sent_any = true;
            self.send(
                peer.0,
                ask,
                BlobBody::List {
                    after,
                    max: max as u32,
                    pins,
                },
                out,
            );
        }
        if sent_any && let Some(sync) = &mut self.sync {
            sync.rr = sync.rr.wrapping_add(1);
        }
    }

    fn maybe_finish_sync(&mut self, out: &mut Vec<BlobOutput>) {
        if self.whole
            || self.stopped
            || self.member_role == MemberRole::Retired
            || self.sync_count != 0
            || self.repair_count != 0
        {
            return;
        }
        let self_peer = self.self_peer();
        let done = self.sync.as_ref().is_some_and(|sync| {
            self.members
                .has_sync_quorum(self_peer, |p| sync.peers.get(&p).is_some_and(|sp| sp.done))
        });
        if !done {
            return;
        }
        self.whole = true;
        self.whole_gen = self.whole_gen.wrapping_add(1);
        self.sync = None;
        out.push(BlobOutput::Whole);

        self.recheck_whole_stats(out);
    }

    /// Re-stats every open `want`, `load`, or `question` whose prior local
    /// absence was not observed in the current clean whole epoch, without
    /// disrupting any active transfer.
    fn recheck_whole_stats(&mut self, out: &mut Vec<BlobOutput>) {
        if !self.whole || self.repair_count != 0 {
            return;
        }
        let to_recheck: Vec<BlobKey> = self
            .tasks
            .iter()
            .filter(|(_, t)| {
                !t.is_repair()
                    && (t.is_wanted() || !t.load_ids.is_empty() || t.is_question())
                    && matches!(
                        t.stat_state,
                        StatState::Absent { whole_gen, .. } if whole_gen != Some(self.whole_gen)
                    )
            })
            .map(|(&k, _)| k)
            .collect();
        for key in to_recheck {
            let issue_now = self.tasks.get_mut(&key).is_some_and(|task| {
                if task.pending_stat.is_some() {
                    task.needs_restat = true;
                    false
                } else {
                    if task.needs_paced_stat {
                        task.needs_paced_stat = false;
                        self.needed_stat_count -= 1;
                    }
                    true
                }
            });
            if issue_now {
                self.issue_task_stat(key, false, out);
            }
        }
    }

    fn start_repair(
        &mut self,
        now: Nanos,
        key: BlobKey,
        expires: u64,
        seq: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        self.counters.damaged_local += 1;
        if self.stopped || self.member_role == MemberRole::Retired {
            return;
        }
        self.last_whole_answer = None;
        if let Some(round) = &mut self.question_round {
            round.self_whole_gen = None;
        }
        if self
            .members
            .current_peers(self.self_peer())
            .next()
            .is_none()
        {
            return;
        }
        let already_repairing = self.tasks.get(&key).is_some_and(FetchTask::is_repair);
        if !already_repairing && self.repair_count >= self.config.taking {
            if let Some(task) = self.tasks.get_mut(&key) {
                task.stat_state = StatState::Absent {
                    whole_gen: None,
                    stat_seq: seq,
                };
                if task.pending_restage.take().is_some() {
                    self.restaging_count = self.restaging_count.saturating_sub(1);
                }
                if task.needs_paced_stat {
                    task.needs_paced_stat = false;
                    self.needed_stat_count = self.needed_stat_count.saturating_sub(1);
                }
                task.ready_at = task.ready_at.min(now);
            }
            let pins: Vec<(u32, u64)> = self.pins.iter().map(|(&p, &lsn)| (p, lsn)).collect();
            let _ = self.enter_not_whole(now, pins, out);
            self.schedule_transfers(now, out);
            return;
        }
        let blob = BlobRef::from(key);
        let rr = self.next_task_rr();
        let task = self.tasks.entry(key).or_insert_with(|| {
            FetchTask::new(
                blob,
                StatState::Absent {
                    whole_gen: None,
                    stat_seq: seq,
                },
                now,
                rr,
            )
        });
        if !already_repairing {
            self.repair_count += 1;
        }
        task.repair_started_seq = Some(seq);
        task.repair_min_expires = merge_opt_expiry(task.repair_min_expires, expires);
        task.stat_state = StatState::Absent {
            whole_gen: None,
            stat_seq: seq,
        };
        if task.pending_restage.take().is_some() {
            self.restaging_count = self.restaging_count.saturating_sub(1);
        }
        if task.needs_paced_stat {
            task.needs_paced_stat = false;
            self.needed_stat_count = self.needed_stat_count.saturating_sub(1);
        }
        task.recompute_offer_meta();
        task.ready_at = task.ready_at.min(now);
        self.schedule_transfers(now, out);
    }

    fn start_question_round(
        &mut self,
        origin: QuestionOrigin,
        epoch: u32,
        view: u64,
        nonce: u64,
        pin_lsn: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        self.clear_question_round(out);
        let self_peer = self.self_peer();
        let self_whole_gen = (self.whole
            && self.repair_count == 0
            && self.member_role == MemberRole::Member
            && self.members.contains_current(self_peer.0, self_peer.1))
        .then_some(self.whole_gen);
        let mut peers = BTreeMap::new();
        for p in self.members.current_peers(self_peer) {
            peers.insert(p, SyncPeer::new());
        }
        self.question_round = Some(QuestionRound {
            origin,
            epoch,
            view,
            nonce,
            pin_lsn,
            self_whole_gen,
            peers,
            reserved: 0,
            rr: 0,
        });
    }

    fn clear_question_round(&mut self, out: &mut Vec<BlobOutput>) {
        self.question_round = None;
        if self.question_count == 0 {
            return;
        }
        let keys: Vec<BlobKey> = self
            .tasks
            .iter()
            .filter(|(_, t)| t.is_question())
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            if let Some(task) = self.tasks.get_mut(&key)
                && task.is_question()
            {
                task.question_started_seq = None;
                task.question_min_expires = None;
                self.question_count = self.question_count.saturating_sub(1);
                task.recompute_offer_meta();
            }
            self.cleanup_task_if_idle(key, out);
        }
    }

    fn question_need_others(&self, round: &QuestionRound) -> usize {
        let w = BlobMembers::whole_quorum_of(self.members.current().len());
        let self_counts = self.member_role == MemberRole::Member
            && self
                .members
                .contains_current(self.config.replica, self.stint)
            && self.is_whole_since(round.self_whole_gen);
        if self_counts { w.saturating_sub(1) } else { w }
    }

    fn drive_question(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if !self.whole || self.stopped || self.member_role == MemberRole::Retired {
            return;
        }
        let Some(round) = &self.question_round else {
            return;
        };
        if round.epoch != self.epoch || round.view != self.view {
            return;
        }
        let need = self.question_need_others(round);
        let done = round
            .peers
            .iter()
            .filter(|&(peer, sp)| sp.done && self.members.contains_current(peer.0, peer.1))
            .count();
        if done >= need {
            return;
        }

        let round_view = round.view;
        let round_pins = if round.pin_lsn > 0 {
            vec![(self.partition, round.pin_lsn)]
        } else {
            Vec::new()
        };

        let mut retries = Vec::new();
        if let Some(round) = &mut self.question_round {
            let initial_avail = self
                .config
                .taking
                .saturating_sub(self.question_count.saturating_add(round.reserved));
            let other_waiting = round.peers.values().any(|sp| {
                !sp.done && sp.in_flight.is_none() && sp.next_send.is_none_or(|t| now >= t)
            });
            for (&peer, sp) in &mut round.peers {
                let mut release_max = None;
                if let Some(req) = &mut sp.in_flight
                    && now >= req.retry_at
                {
                    if initial_avail == 0 && other_waiting && req.backoff >= self.config.pause {
                        release_max = Some(req.max);
                    } else {
                        req.backoff = req.backoff.saturating_mul(2).min(self.config.pause);
                        req.retry_at = now.saturating_add(req.backoff);
                        retries.push((peer.0, req.ask, req.after, req.max as u32));
                    }
                }
                if let Some(max) = release_max {
                    sp.in_flight = None;
                    round.reserved = round.reserved.saturating_sub(max);
                    sp.next_send = Some(now.saturating_add(self.config.pause));
                }
            }
        }
        for (peer, ask, after, max) in retries {
            self.send_with_view(
                peer,
                ask,
                round_view,
                BlobBody::List {
                    after,
                    max,
                    pins: round_pins.clone(),
                },
                out,
            );
        }

        let (ready_peers, avail) = match &self.question_round {
            Some(round) => {
                let avail = self
                    .config
                    .taking
                    .saturating_sub(self.question_count.saturating_add(round.reserved));
                if avail == 0 {
                    return;
                }
                let mut candidates: Vec<PeerId> = round
                    .peers
                    .iter()
                    .filter(|(_, sp)| {
                        !sp.done && sp.in_flight.is_none() && sp.next_send.is_none_or(|t| now >= t)
                    })
                    .map(|(&p, _)| p)
                    .collect();
                if candidates.is_empty() {
                    return;
                }
                let rot = round.rr % candidates.len();
                candidates.rotate_left(rot);
                (candidates, avail)
            }
            None => return,
        };

        let mut left = avail;
        let per_peer = (avail / ready_peers.len())
            .max(1)
            .min(self.config.names_page);
        let mut sent_any = false;
        for peer in ready_peers {
            if left == 0 {
                break;
            }
            let max = per_peer.min(left);
            let ask = self.draw_ask();
            let after = {
                let Some(round) = &mut self.question_round else {
                    break;
                };
                let Some(sp) = round.peers.get_mut(&peer) else {
                    continue;
                };
                let after = sp.after;
                sp.in_flight = Some(SyncInFlight {
                    ask,
                    after,
                    max,
                    backoff: self.config.retry,
                    retry_at: now.saturating_add(self.config.retry),
                });
                round.reserved += max;
                after
            };
            left -= max;
            sent_any = true;
            self.send_with_view(
                peer.0,
                ask,
                round_view,
                BlobBody::List {
                    after,
                    max: max as u32,
                    pins: round_pins.clone(),
                },
                out,
            );
        }
        if sent_any && let Some(round) = &mut self.question_round {
            round.rr = round.rr.wrapping_add(1);
        }
    }

    fn maybe_finish_question(&mut self, out: &mut Vec<BlobOutput>) {
        if self.stopped
            || !self.whole
            || self.repair_count != 0
            || self.member_role == MemberRole::Retired
            || self.question_count != 0
            || self.wanted_count != 0
        {
            return;
        }
        let ready = {
            let Some(round) = &self.question_round else {
                return;
            };
            if round.epoch != self.epoch || round.view != self.view {
                return;
            }
            let local_pin = self.pins.get(&self.partition).copied().unwrap_or(0);
            if local_pin < round.pin_lsn {
                return;
            }
            let need = self.question_need_others(round);
            let done = round
                .peers
                .iter()
                .filter(|&(peer, sp)| sp.done && self.members.contains_current(peer.0, peer.1))
                .count();
            done >= need
        };
        if !ready {
            return;
        }
        let Some(round) = self.question_round.take() else {
            return;
        };
        self.last_whole_answer = Some(WholeAnswer {
            epoch: round.epoch,
            view: round.view,
            nonce: round.nonce,
            whole_gen: self.whole_gen,
        });
        match round.origin {
            QuestionOrigin::PrimarySelf => {
                if self.is_primary && self.member_role == MemberRole::Member {
                    let self_peer = self.self_peer();
                    if let Some(q) = &mut self.active_question
                        && q.epoch == round.epoch
                        && q.view == round.view
                        && q.nonce == round.nonce
                    {
                        q.missing.remove(&self_peer);
                    }
                    out.push(BlobOutput::WholeReported {
                        epoch: round.epoch,
                        view: round.view,
                        node: self.config.replica,
                        stint: self.stint,
                        nonce: round.nonce,
                    });
                }
            }
            QuestionOrigin::Peer((to_node, _)) => {
                self.send_with_view(
                    to_node,
                    round.nonce,
                    round.view,
                    BlobBody::WholeStatement { nonce: round.nonce },
                    out,
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn self_peer(&self) -> PeerId {
        (self.config.replica, self.stint)
    }

    fn current_whole_gen(&self) -> Option<u64> {
        self.whole.then_some(self.whole_gen)
    }

    fn is_whole_since(&self, issued_whole_gen: Option<u64>) -> bool {
        self.whole && issued_whole_gen == Some(self.whole_gen)
    }

    fn take_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        s
    }

    fn fail_offer(&mut self, id: u64, refusal: Refusal, out: &mut Vec<BlobOutput>) {
        let Some(blob) = self.offers.get(&id).map(|o| o.blob) else {
            return;
        };
        self.remove_offer(id);
        self.counters.offers_timed_out += 1;
        out.push(BlobOutput::TimedOut { id, blob, refusal });
    }

    fn cancel_all_offers(&mut self, refusal: Refusal, out: &mut Vec<BlobOutput>) {
        let ids: Vec<u64> = self.offers.keys().copied().collect();
        for id in ids {
            self.fail_offer(id, refusal.clone(), out);
        }
    }

    fn remove_offer(&mut self, id: u64) {
        let Some(offer) = self.offers.remove(&id) else {
            return;
        };
        for ask in offer.peer_asks.values() {
            self.offer_by_ask.remove(ask);
        }
        let key = BlobKey::from(offer.blob);
        if let Some(set) = self.offers_by_blob.get_mut(&key) {
            set.remove(&id);
            if set.is_empty() {
                self.offers_by_blob.remove(&key);
            }
        }
    }

    fn maybe_emit_epoch_notice(&mut self, now: Nanos, to: u16, out: &mut Vec<BlobOutput>) {
        let retry = self.config.retry;
        if self
            .epoch_notice_at
            .get(&to)
            .is_some_and(|&t| now < t.saturating_add(retry))
        {
            return;
        }
        let limit = (MAX_REPLICAS as usize) * 4;
        if !self.epoch_notice_at.contains_key(&to) && self.epoch_notice_at.len() >= limit {
            self.epoch_notice_at
                .retain(|_, t| now < t.saturating_add(retry));
            if self.epoch_notice_at.len() >= limit
                && let Some((&oldest, _)) = self.epoch_notice_at.iter().min_by_key(|&(_, t)| *t)
            {
                self.epoch_notice_at.remove(&oldest);
            }
        }
        self.epoch_notice_at.insert(to, now);
        self.counters.epoch_notices_sent += 1;
        out.push(BlobOutput::EpochNotice { to });
    }

    fn send(&self, to: u16, ask: u64, body: BlobBody, out: &mut Vec<BlobOutput>) {
        self.send_with_view(to, ask, self.view, body, out);
    }

    fn send_with_view(
        &self,
        to: u16,
        ask: u64,
        view: u64,
        body: BlobBody,
        out: &mut Vec<BlobOutput>,
    ) {
        out.push(BlobOutput::Send {
            to,
            message: BlobMessage {
                cluster_id: self.config.cluster_id,
                partition: self.partition,
                from: self.config.replica,
                epoch: self.epoch,
                stint: self.stint,
                view,
                ask,
                body,
            },
        });
    }

    fn emit_store(
        &mut self,
        op: BlobOp,
        pending: PendingOp,
        out: &mut Vec<BlobOutput>,
    ) -> BlobOpId {
        let id = BlobOpId(self.next_op_id);
        self.next_op_id = self.next_op_id.wrapping_add(1);
        self.pending_ops.insert(id, pending);
        out.push(BlobOutput::Store { id, op });
        id
    }

    fn emit_abort(&mut self, write_id: BlobWriteId, out: &mut Vec<BlobOutput>) {
        self.closing_writes += 1;
        self.emit_store(BlobOp::Abort { id: write_id }, PendingOp::CopyAbort, out);
    }

    fn draw_ask(&mut self) -> u64 {
        loop {
            let candidate = self.rng.next_u64();
            if candidate == 0 {
                continue;
            }
            if self.offer_by_ask.contains_key(&candidate)
                || self.want_by_ask.contains_key(&candidate)
            {
                continue;
            }
            let in_sync = self.sync.as_ref().is_some_and(|sync| {
                sync.peers
                    .values()
                    .any(|sp| sp.in_flight.as_ref().is_some_and(|r| r.ask == candidate))
            });
            let in_question = self.question_round.as_ref().is_some_and(|round| {
                round
                    .peers
                    .values()
                    .any(|sp| sp.in_flight.as_ref().is_some_and(|r| r.ask == candidate))
            });
            if !in_sync && !in_question {
                return candidate;
            }
        }
    }

    fn next_task_rr(&mut self) -> usize {
        let v = self.task_rr;
        self.task_rr = self.task_rr.wrapping_add(1);
        v
    }

    fn overloaded(&self) -> Refusal {
        Refusal::overloaded(retry_ms(self.config.retry))
    }

    fn not_leader(&self) -> Refusal {
        Refusal::not_leader(None, "not the partition primary")
    }

    fn stop(&mut self, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.offers.clear();
        self.offer_by_ask.clear();
        self.offers_by_blob.clear();
        self.tasks.clear();
        self.wanted_count = 0;
        self.taking_count = 0;
        self.sync_count = 0;
        self.question_count = 0;
        self.repair_count = 0;
        self.needed_stat_count = 0;
        self.active_count = 0;
        self.closing_writes = 0;
        self.restaging_count = 0;
        self.want_by_ask.clear();
        self.loads.clear();
        self.serving_count = 0;
        self.sync_stat_count = 0;
        self.have_stats.clear();
        self.sync = None;
        self.active_question = None;
        self.question_round = None;
        self.last_whole_answer = None;
        self.epoch_notice_at.clear();
        self.pending_ops.clear();
        out.push(BlobOutput::Stopped);
    }
}

fn stopped_refusal() -> Refusal {
    Refusal::new(RefusalCode::Stopped, "the blob copier has stopped")
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PeerRank {
    stale_none: bool,
    strikes: u32,
    not_preferred: bool,
    not_known: bool,
    rot: usize,
}

fn choose_peer(
    members: &BlobMembers,
    self_peer: PeerId,
    task: &FetchTask,
    loads: &BTreeMap<u64, LoadWaiter>,
    preferred: Option<PeerId>,
    now: Nanos,
) -> Option<PeerId> {
    let mut best: Option<(PeerRank, PeerId)> = None;
    let peer_count = members
        .current()
        .len()
        .saturating_sub(usize::from(
            members.contains_current(self_peer.0, self_peer.1),
        ))
        .max(1);
    for (idx, p) in members.current_peers(self_peer).enumerate() {
        if task.peer_exhausted(p, loads) {
            continue;
        }
        let track = task.peer_track.get(&p).copied().unwrap_or_default();
        if track.cooldown_until > now {
            continue;
        }
        let rank = PeerRank {
            stale_none: task.peer_has_stale_none(p),
            strikes: track.strikes,
            not_preferred: preferred != Some(p) || track.strikes > 0,
            not_known: !task.known_holders.contains(&p),
            rot: (idx + peer_count - (task.rr_offset % peer_count)) % peer_count,
        };
        if best.is_none_or(|(b, _)| rank < b) {
            best = Some((rank, p));
        }
    }
    best.map(|(_, p)| p)
}

fn earliest_peer_ready(
    members: &BlobMembers,
    self_peer: PeerId,
    pause: Nanos,
    task: &FetchTask,
    loads: &BTreeMap<u64, LoadWaiter>,
    now: Nanos,
) -> Nanos {
    let mut earliest: Option<Nanos> = None;
    for p in members.current_peers(self_peer) {
        if task.peer_exhausted(p, loads) {
            continue;
        }
        let ready = task
            .peer_track
            .get(&p)
            .map_or(now, |pt| pt.cooldown_until.max(now));
        earliest = Some(match earliest {
            Some(cur) => cur.min(ready),
            None => ready,
        });
    }
    earliest.unwrap_or_else(|| now.saturating_add(pause))
}

enum OfferTick {
    FailNotLeader,
    Held(BlobRef, u64),
    Expired,
    Send(BlobRef, Vec<(u16, u64, u64, [u8; 32], u64)>),
    Idle,
}

enum WriteAction {
    Begin(u64),
    Write {
        attempt: u64,
        id: BlobWriteId,
        data: Bytes,
        len: u64,
    },
    Finish {
        attempt: u64,
        id: BlobWriteId,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
        cancel_asks: Vec<u64>,
    },
}

enum DemoteAction {
    ResetConflict,
    Demote(Nanos),
}

/// Finds the lowest byte offset in `[start, total)` not covered by any entry
/// in `buffered` or `in_flight`.
fn next_gap(
    start: u64,
    total: u64,
    buffered: &BTreeMap<u64, Bytes>,
    in_flight: &BTreeMap<u64, InFlightChunk>,
) -> Option<u64> {
    let mut cursor = start;
    while cursor < total {
        let buf_end = buffered
            .range(..=cursor)
            .map(|(&off, data)| off.saturating_add(data.len() as u64))
            .max()
            .unwrap_or(0);
        if buf_end > cursor {
            cursor = buf_end;
            continue;
        }
        let fly_end = in_flight
            .range(..=cursor)
            .map(|(&off, req)| off.saturating_add(req.expected_len))
            .max()
            .unwrap_or(0);
        if fly_end > cursor {
            cursor = fly_end;
            continue;
        }
        return Some(cursor);
    }
    None
}
