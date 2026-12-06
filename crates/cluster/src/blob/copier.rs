//! Sans-IO peer blob replication state machine for a partition's group.
//!
//! [`BlobCopier`] opens no socket, reads no clock and touches no disk. The
//! driver feeds it monotonic timestamps (`Nanos`), incoming [`BlobMessage`]s,
//! local requests ([`BlobCopier::offer`], [`BlobCopier::want`],
//! [`BlobCopier::load`]) and the results of store operations
//! ([`BlobCopier::store_done`]), and carries out each [`BlobOutput`] in order.
//!
//! Three safety rules govern every transition:
//!
//! * **Upload durability:** an [`offer`](BlobCopier::offer) completes with
//!   [`BlobOutput::Held`] only once `f + 1` replicas in every active member set
//!   (including this replica after local durability is confirmed by `stat`)
//!   hold the body durably with an expiry covering the requested expiry (`0`
//!   means kept permanently and covers every staged expiry).
//! * **Missing bodies:** a [`want`](BlobCopier::want) or
//!   [`load`](BlobCopier::load) concludes [`BlobOutput::Absent`] (or
//!   [`RefusalCode::NotFound`]) only once `f + 1` **whole** replicas in every
//!   active member set (including this replica only when whole and locally
//!   checked absent while whole) report that they do not hold it.
//! * **Wholeness sync:** a replica that starts or enters the not-whole state
//!   (new blob store beside a non-empty log, lost disk, or skipped pin
//!   checkpoint) still accepts uploads and serves bodies it holds, never sends
//!   `BlobBody::None` and never sends a covering `BlobBody::Names`. It becomes
//!   whole ([`BlobOutput::Whole`]) only after merging complete covering name
//!   lists from `f + 1` **other** whole replicas in every active member set
//!   whose pin checkpoints have reached all required starting positions, and
//!   holding every listed body (unless `f + 1` whole peers confirm a staged
//!   body has since been swept).
//!
//! Every internal table is strictly bounded by [`BlobConfig`] and
//! [`BlobMembers`]. Failed store operations are never retried: the copier emits
//! [`BlobOutput::Stopped`] once and ignores all later work.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use zr_base::{Rng, crc32c};
use zr_core::{BlobRef, BlobWriteId, Nanos, Refusal, RefusalCode};

use super::config::BlobConfig;
use super::key;
use super::message::{BlobBody, BlobMessage, BlobName};
use crate::config::MAX_REPLICAS;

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

/// One replica set, or two overlapping sets during a membership change.
///
/// Quorum is a strict majority (`len / 2 + 1`, which equals `f + 1` for
/// `2f + 1` replicas). When a second (`next`) set is present, quorum checks
/// require a majority in **both** sets simultaneously.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobMembers {
    current: Vec<u16>,
    next: Option<Vec<u16>>,
    all: Vec<u16>,
}

impl BlobMembers {
    /// Builds a single active replica set from distinct node numbers.
    pub fn single(replicas: impl IntoIterator<Item = u16>) -> Result<BlobMembers, &'static str> {
        let current = normalize_set(replicas)?;
        let all = current.clone();
        Ok(BlobMembers {
            current,
            next: None,
            all,
        })
    }

    /// Builds a single active replica set containing nodes `0..count`.
    pub fn group(count: u16) -> Result<BlobMembers, &'static str> {
        Self::single(0..count)
    }

    /// Builds a joint membership configuration requiring quorum in both
    /// `current` and `next`.
    pub fn joint(
        current: impl IntoIterator<Item = u16>,
        next: impl IntoIterator<Item = u16>,
    ) -> Result<BlobMembers, &'static str> {
        let current = normalize_set(current)?;
        let next = normalize_set(next)?;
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

    /// Returns the sorted current replica set.
    pub fn current(&self) -> &[u16] {
        &self.current
    }

    /// Returns the sorted incoming replica set, if a membership change is
    /// active.
    pub fn next(&self) -> Option<&[u16]> {
        self.next.as_deref()
    }

    /// Returns whether `replica` belongs to any active set.
    pub fn contains(&self, replica: u16) -> bool {
        self.all.binary_search(&replica).is_ok()
    }

    /// Returns the strict-majority quorum size (`count / 2 + 1`) for a set of
    /// `count` replicas.
    pub const fn quorum_of(count: usize) -> usize {
        count / 2 + 1
    }

    /// Returns whether `holds` is true for at least a majority in every active
    /// set.
    pub fn has_quorum(&self, holds: impl Fn(u16) -> bool) -> bool {
        set_quorum(&self.current, None, &holds)
            && self
                .next
                .as_ref()
                .is_none_or(|s| set_quorum(s, None, &holds))
    }

    /// Returns whether `holds` is true for at least a majority of replicas
    /// **other than** `exclude` in every active set.
    pub fn has_other_quorum(&self, exclude: u16, holds: impl Fn(u16) -> bool) -> bool {
        set_quorum(&self.current, Some(exclude), &holds)
            && self
                .next
                .as_ref()
                .is_none_or(|s| set_quorum(s, Some(exclude), &holds))
    }

    /// Iterates over all distinct member replicas other than `self_id` in
    /// ascending order without allocating.
    pub fn peers(&self, self_id: u16) -> impl Iterator<Item = u16> + '_ {
        self.all.iter().copied().filter(move |&r| r != self_id)
    }
}

fn normalize_set(replicas: impl IntoIterator<Item = u16>) -> Result<Vec<u16>, &'static str> {
    let mut set = Vec::new();
    for r in replicas {
        if set.len() >= MAX_REPLICAS as usize {
            return Err("too many replicas in member set");
        }
        set.push(r);
    }
    if set.is_empty() {
        return Err("member set is empty");
    }
    set.sort_unstable();
    for pair in set.windows(2) {
        if pair[0] == pair[1] {
            return Err("duplicate replica in member set");
        }
    }
    Ok(set)
}

fn set_quorum(set: &[u16], exclude: Option<u16>, holds: &impl Fn(u16) -> bool) -> bool {
    let need = BlobMembers::quorum_of(set.len());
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
        /// `BlobConfig::partitions`.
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
    /// later expiry if the blob is already stored.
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
    /// Abandon an in-progress incoming copy (`BlobStore::abort`).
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
        /// Effective expiry now stored (`0` = kept permanently).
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
    /// An upload passed to [`BlobCopier::offer`] could not reach quorum within
    /// `offer_timeout` (or was not locally durable on confirmation).
    TimedOut {
        /// Caller offer identifier.
        id: u64,
        /// Blob reference that timed out.
        blob: BlobRef,
        /// Refusal reason (`RefusalCode::Overloaded`).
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
    /// A blob requested via [`BlobCopier::want`] is absent on `f + 1` whole
    /// replicas in every active member set.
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
    /// differs from this replica's `BlobConfig::scope`. Reported once per peer
    /// until that peer's scope changes.
    ScopeMismatch {
        /// Sender node number.
        peer: u16,
        /// Mismatched check value sent by `peer`.
        scope: u64,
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
    /// Incoming chunks rejected for CRC-32C failure or SHA-256 mismatch.
    pub bad_chunks: u64,
    /// Finished copies rejected by the store for length or SHA-256 mismatch.
    pub bad_bodies: u64,
    /// `Have` messages dropped because `scope` differed from local config.
    pub scope_mismatches: u64,
    /// Messages dropped for wrong cluster/partition/sender, stale `ask`, or
    /// malformed bounds.
    pub dropped_messages: u64,
    /// Peer requests dropped because `taking` or `serving` was at its bound.
    pub dropped_overloaded: u64,
    /// Incoming copies backed off after [`BlobDone::Full`].
    pub store_full: u64,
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

struct Offer {
    blob: BlobRef,
    sha256: [u8; 32],
    expires: u64,
    effective_expires: u64,
    local_confirmed: bool,
    holders: BTreeSet<u16>,
    peer_asks: BTreeMap<u16, u64>,
    peer_progress: BTreeMap<u16, u64>,
    peer_last_want: BTreeMap<u16, Nanos>,
    next_send: Nanos,
    deadline: Nanos,
}

#[derive(Copy, Clone)]
struct OfferReply {
    ask: u64,
    sha256: [u8; 32],
    expires: u64,
    deadline: Nanos,
}

struct LoadWaiter {
    key: BlobKey,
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
    peer: u16,
    ask: u64,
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
    Finishing { id: BlobWriteId },
}

struct Transfer {
    attempt: u64,
    source_peer: Option<u16>,
    expected_sha256: Option<[u8; 32]>,
    copy_expires: Option<u64>,
    peer_chunk: Option<u64>,
    written: u64,
    write_state: WriteState,
    in_flight: BTreeMap<u64, InFlightChunk>,
    buffered: BTreeMap<u64, Bytes>,
    contributors: BTreeSet<u16>,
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
            WriteState::Beginning | WriteState::Writing { .. } | WriteState::Finishing { .. }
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
    /// Initial `Stat` has not been issued yet (used to pace sync name pages).
    Needed,
    /// A `Stat` operation is currently in flight.
    Pending,
    /// Confirmed absent in local store; `while_whole` indicates whether this
    /// replica was whole when the `Stat(None)` result arrived.
    Absent { while_whole: bool },
    /// Already stored durably with `expires`, kept only because a peer offer
    /// or sync entry requires a longer expiry.
    PresentNeedsUpgrade { expires: u64 },
}

struct FetchTask {
    blob: BlobRef,
    stat_state: StatState,
    is_wanted: bool,
    load_ids: BTreeSet<u64>,
    offer_reply: BTreeMap<u16, OfferReply>,
    is_sync: bool,
    sync_min_expires: Option<u64>,
    min_expires: Option<u64>,
    have_sha256: Option<[u8; 32]>,
    known_holders: BTreeSet<u16>,
    none_from: BTreeSet<u16>,
    peer_track: BTreeMap<u16, PeerTrack>,
    rr_offset: usize,
    ready_at: Nanos,
    transfer: Option<Transfer>,
}

impl FetchTask {
    fn new(blob: BlobRef, stat_state: StatState, now: Nanos, rr_offset: usize) -> Self {
        Self {
            blob,
            stat_state,
            is_wanted: false,
            load_ids: BTreeSet::new(),
            offer_reply: BTreeMap::new(),
            is_sync: false,
            sync_min_expires: None,
            min_expires: None,
            have_sha256: None,
            known_holders: BTreeSet::new(),
            none_from: BTreeSet::new(),
            peer_track: BTreeMap::new(),
            rr_offset,
            ready_at: now,
            transfer: None,
        }
    }

    fn has_waiters(&self) -> bool {
        self.is_wanted || !self.load_ids.is_empty() || !self.offer_reply.is_empty() || self.is_sync
    }

    fn is_foreground(&self) -> bool {
        self.is_wanted || !self.load_ids.is_empty() || !self.offer_reply.is_empty()
    }

    fn recompute_min_expires(&mut self) {
        let mut req: Option<u64> = None;
        for reply in self.offer_reply.values() {
            req = merge_opt_expiry(req, reply.expires);
        }
        if self.is_sync
            && let Some(se) = self.sync_min_expires
        {
            req = merge_opt_expiry(req, se);
        }
        self.min_expires = req;
    }

    fn can_transfer(&self) -> bool {
        matches!(
            self.stat_state,
            StatState::Absent { .. } | StatState::PresentNeedsUpgrade { .. }
        )
    }

    fn local_absent_while_whole(&self) -> bool {
        matches!(self.stat_state, StatState::Absent { while_whole: true })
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
    peers: BTreeMap<u16, SyncPeer>,
    reserved: usize,
    rr: usize,
}

struct HaveStatEntry {
    ask: u64,
    sha256: [u8; 32],
    expires: u64,
}

enum PendingOp {
    OfferStat {
        offer_id: u64,
    },
    TaskStat {
        key: BlobKey,
        from_sync_budget: bool,
    },
    HaveStat {
        from: u16,
        key: BlobKey,
    },
    ServeEnd {
        to: u16,
        ask: u64,
        blob: BlobRef,
    },
    ServeChunk {
        to: u16,
        ask: u64,
        blob: BlobRef,
        offset: u64,
        requested: usize,
    },
    ServeNames {
        to: u16,
        ask: u64,
        after: Option<BlobRef>,
        max: usize,
    },
    CopyBegin {
        key: BlobKey,
        attempt: u64,
    },
    CopyWrite {
        key: BlobKey,
        attempt: u64,
        write_id: BlobWriteId,
        len: u64,
    },
    CopyFinish {
        key: BlobKey,
        attempt: u64,
        sha256: [u8; 32],
    },
}

/// Sans-IO state machine coordinating peer blob uploads, missing-blob pulls,
/// and wholeness name-list synchronization for one partition's replica group.
pub struct BlobCopier {
    config: BlobConfig,
    partition: u32,
    members: BlobMembers,
    rng: Rng,
    whole: bool,
    stopped: bool,
    next_op_id: u64,
    next_attempt_id: u64,
    task_rr: usize,

    pins: BTreeMap<u32, u64>,
    scope_mismatches: BTreeMap<u16, u64>,

    offers: BTreeMap<u64, Offer>,
    offer_by_ask: BTreeMap<u64, u64>,
    offers_by_blob: BTreeMap<BlobKey, BTreeSet<u64>>,

    tasks: BTreeMap<BlobKey, FetchTask>,
    wanted_count: usize,
    taking_count: usize,
    sync_count: usize,
    active_count: usize,
    closing_writes: usize,
    want_by_ask: BTreeMap<u64, (BlobKey, u64)>,

    loads: BTreeMap<u64, LoadWaiter>,

    serving_count: usize,
    sync_stat_count: usize,
    have_stats: BTreeMap<(u16, BlobKey), HaveStatEntry>,

    sync: Option<SyncState>,

    pending_ops: BTreeMap<BlobOpId, PendingOp>,
    pending_aborts: VecDeque<BlobOpId>,

    counters: BlobCounters,
}

impl BlobCopier {
    /// Creates a new blob copier for `partition` using validated `config`,
    /// `members`, and initial wholeness `start`.
    pub fn new(
        config: BlobConfig,
        partition: u32,
        members: BlobMembers,
        start: BlobStart,
    ) -> Result<BlobCopier, &'static str> {
        config.validate()?;
        if !members.contains(config.replica) {
            return Err("this replica is not in the member set");
        }
        let (whole, sync) = match start {
            BlobStart::Whole => (true, None),
            BlobStart::NotWhole { pins } => {
                let pins = validate_pins(pins, config.partitions)?;
                let mut peers = BTreeMap::new();
                for p in members.peers(config.replica) {
                    peers.insert(p, SyncPeer::new());
                }
                (
                    false,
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
            rng,
            whole,
            stopped: false,
            next_op_id: 1,
            next_attempt_id: 1,
            task_rr: 0,
            pins: BTreeMap::new(),
            scope_mismatches: BTreeMap::new(),
            offers: BTreeMap::new(),
            offer_by_ask: BTreeMap::new(),
            offers_by_blob: BTreeMap::new(),
            tasks: BTreeMap::new(),
            wanted_count: 0,
            taking_count: 0,
            sync_count: 0,
            active_count: 0,
            closing_writes: 0,
            want_by_ask: BTreeMap::new(),
            loads: BTreeMap::new(),
            serving_count: 0,
            sync_stat_count: 0,
            have_stats: BTreeMap::new(),
            sync,
            pending_ops: BTreeMap::new(),
            pending_aborts: VecDeque::new(),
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

    /// Returns the number of tracked pending store operations.
    pub fn pending_ops(&self) -> usize {
        self.pending_ops.len() + self.pending_aborts.len()
    }

    /// Returns the copier's diagnostic counters.
    pub fn counters(&self) -> &BlobCounters {
        &self.counters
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
    /// sync pins) from `f + 1` other whole replicas.
    pub fn enter_not_whole(
        &mut self,
        now: Nanos,
        pins: Vec<(u32, u64)>,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        if self.stopped {
            return Ok(());
        }
        let mut merged: BTreeMap<u32, u64> = BTreeMap::new();
        if let Some(existing) = &self.sync {
            for &(p, lsn) in &existing.pins {
                merged.insert(p, lsn);
            }
        }
        let validated = validate_pins(pins, self.config.partitions)?;
        for (p, lsn) in validated {
            let entry = merged.entry(p).or_insert(0);
            if lsn > *entry {
                *entry = lsn;
            }
        }
        if merged.len() > self.config.partitions {
            return Err("more partitions than configured");
        }

        self.whole = false;
        for task in self.tasks.values_mut() {
            if let StatState::Absent { while_whole } = &mut task.stat_state {
                *while_whole = false;
            }
        }
        let mut peers = BTreeMap::new();
        for p in self.members.peers(self.config.replica) {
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

    /// Updates the active replica set(s), e.g. entering or leaving a joint
    /// membership configuration.
    pub fn set_members(
        &mut self,
        now: Nanos,
        members: BlobMembers,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), &'static str> {
        if !members.contains(self.config.replica) {
            return Err("this replica is not in the member set");
        }
        if self.stopped {
            return Ok(());
        }
        self.members = members;
        let self_id = self.config.replica;
        self.scope_mismatches
            .retain(|&p, _| p != self_id && self.members.contains(p));

        // Update offers: prune departed peers, allocate asks for new peers, and
        // check whether any offer now meets the updated quorum.
        let offer_ids: Vec<u64> = self.offers.keys().copied().collect();
        let new_peers: Vec<u16> = self.members.peers(self_id).collect();
        for id in offer_ids {
            let mut removed_asks = Vec::new();
            let mut add_peers = Vec::new();
            let (local_confirmed, blob, sha256, expires, effective_expires, reached) = {
                let Some(offer) = self.offers.get_mut(&id) else {
                    continue;
                };
                offer.holders.retain(|&r| self.members.contains(r));
                offer.peer_progress.retain(|&p, _| self.members.contains(p));
                offer
                    .peer_last_want
                    .retain(|&p, _| self.members.contains(p));
                offer.peer_asks.retain(|&p, &mut ask| {
                    let keep = p != self_id && self.members.contains(p);
                    if !keep {
                        removed_asks.push(ask);
                    }
                    keep
                });
                for &p in &new_peers {
                    if !offer.peer_asks.contains_key(&p) {
                        add_peers.push(p);
                    }
                }
                let reached = offer.local_confirmed
                    && self.members.has_quorum(|r| offer.holders.contains(&r));
                (
                    offer.local_confirmed,
                    offer.blob,
                    offer.sha256,
                    offer.expires,
                    offer.effective_expires,
                    reached,
                )
            };
            for ask in removed_asks {
                self.offer_by_ask.remove(&ask);
            }
            if reached {
                self.remove_offer(id);
                self.counters.offers_held += 1;
                out.push(BlobOutput::Held {
                    id,
                    blob,
                    expires: effective_expires,
                });
                continue;
            }
            for p in add_peers {
                let ask = self.draw_ask();
                if let Some(offer) = self.offers.get_mut(&id) {
                    offer.peer_asks.insert(p, ask);
                    self.offer_by_ask.insert(ask, id);
                }
                if local_confirmed {
                    self.send(
                        p,
                        ask,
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

        // Update tasks: prune departed peers, cancel their in-flight requests,
        // and re-check R2 absent quorum.
        let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
        for key in keys {
            let mut drop_asks = Vec::new();
            let mut emptied_taking = false;
            if let Some(task) = self.tasks.get_mut(&key) {
                let had_reply = !task.offer_reply.is_empty();
                task.known_holders
                    .retain(|&p| p != self_id && self.members.contains(p));
                task.none_from
                    .retain(|&p| p != self_id && self.members.contains(p));
                task.peer_track
                    .retain(|&p, _| p != self_id && self.members.contains(p));
                task.offer_reply
                    .retain(|&p, _| p != self_id && self.members.contains(p));
                if had_reply && task.offer_reply.is_empty() {
                    emptied_taking = true;
                }
                task.recompute_min_expires();
                if let Some(tr) = &mut task.transfer {
                    if tr
                        .source_peer
                        .is_some_and(|p| p == self_id || !self.members.contains(p))
                    {
                        tr.source_peer = None;
                    }
                    tr.in_flight.retain(|_, req| {
                        let keep = req.peer != self_id && self.members.contains(req.peer);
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

        // Update name-list sync peers.
        if let Some(sync) = &mut self.sync {
            let mut freed = 0usize;
            sync.peers.retain(|&p, sp| {
                let keep = p != self_id && self.members.contains(p);
                if !keep && let Some(req) = &sp.in_flight {
                    freed += req.max;
                }
                keep
            });
            sync.reserved = sync.reserved.saturating_sub(freed);
            for &p in &new_peers {
                sync.peers.entry(p).or_insert_with(SyncPeer::new);
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
        Ok(())
    }

    /// Offers a locally stored blob for quorum replication.
    ///
    /// Local durability is confirmed via [`BlobOp::Stat`] before counting this
    /// replica or sending `Have` to peers. Completes with [`BlobOutput::Held`]
    /// once `f + 1` replicas in every active member set hold `blob` with a
    /// covering expiry, or [`BlobOutput::TimedOut`] (`Overloaded`) if no peer
    /// advances for `offer_timeout` (or if local confirmation fails).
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
        if self.offers.contains_key(&id) {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "offer id is already open",
            ));
        }
        if self.offers.len() >= self.config.offers {
            return Err(self.overloaded());
        }

        let peers: Vec<u16> = self.members.peers(self.config.replica).collect();
        let mut peer_asks = BTreeMap::new();
        for p in peers {
            let ask = self.draw_ask();
            peer_asks.insert(p, ask);
            self.offer_by_ask.insert(ask, id);
        }
        let key = BlobKey::from(blob);
        self.offers.insert(
            id,
            Offer {
                blob,
                sha256,
                expires,
                effective_expires: expires,
                local_confirmed: false,
                holders: BTreeSet::new(),
                peer_asks,
                peer_progress: BTreeMap::new(),
                peer_last_want: BTreeMap::new(),
                next_send: now.saturating_add(self.config.retry),
                deadline: now.saturating_add(self.config.offer_timeout),
            },
        );
        self.offers_by_blob.entry(key).or_default().insert(id);
        self.emit_store(
            BlobOp::Stat { blob },
            PendingOp::OfferStat { offer_id: id },
            out,
        );
        Ok(())
    }

    /// Registers a missing pinned blob needed by a log follower.
    ///
    /// Idempotent if `blob` is already wanted. Pin-follower wants never time
    /// out: they conclude only with [`BlobOutput::Fetched`] or
    /// [`BlobOutput::Absent`] (once `f + 1` whole replicas confirm absence).
    pub fn want(
        &mut self,
        now: Nanos,
        blob: BlobRef,
        out: &mut Vec<BlobOutput>,
    ) -> Result<(), Refusal> {
        if self.stopped {
            return Err(stopped_refusal());
        }
        let key = BlobKey::from(blob);
        if let Some(task) = self.tasks.get(&key) {
            if task.is_wanted {
                return Ok(());
            }
            if let StatState::PresentNeedsUpgrade { expires } = task.stat_state {
                self.counters.wants_fetched += 1;
                out.push(BlobOutput::Fetched { blob, expires });
                return Ok(());
            }
        }
        if self.wanted_count >= self.config.wanted {
            return Err(self.overloaded());
        }
        let mut need_stat = false;
        let rr = self.next_task_rr();
        let task = self.tasks.entry(key).or_insert_with(|| {
            need_stat = true;
            FetchTask::new(blob, StatState::Pending, now, rr)
        });
        if task.stat_state == StatState::Needed {
            task.stat_state = StatState::Pending;
            need_stat = true;
        }
        task.is_wanted = true;
        task.ready_at = task.ready_at.min(now);
        self.wanted_count += 1;
        if need_stat {
            self.emit_store(
                BlobOp::Stat { blob },
                PendingOp::TaskStat {
                    key,
                    from_sync_budget: false,
                },
                out,
            );
        } else {
            self.resolve_absent_if_quorum(key, out);
            self.schedule_transfers(now, out);
        }
        Ok(())
    }

    /// Registers a client load waiting for a missing blob.
    ///
    /// Multiple loads for the same blob share one underlying fetch. Each load
    /// finishes with [`BlobOutput::LoadReady`] or [`BlobOutput::LoadFailed`]
    /// (`NotFound` on whole-quorum absence, or `Overloaded` after
    /// `load_timeout` without chunk progress).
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
        if self.loads.contains_key(&id) {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "load id is already open",
            ));
        }
        if self.loads.len() >= self.config.loads {
            return Err(self.overloaded());
        }
        let key = BlobKey::from(blob);
        if let Some(task) = self.tasks.get(&key)
            && let StatState::PresentNeedsUpgrade { expires } = task.stat_state
        {
            self.counters.loads_ready += 1;
            out.push(BlobOutput::LoadReady { id, blob, expires });
            return Ok(());
        }
        let deadline = now.saturating_add(self.config.load_timeout);
        self.loads.insert(id, LoadWaiter { key, deadline });
        let mut need_stat = false;
        let rr = self.next_task_rr();
        let task = self.tasks.entry(key).or_insert_with(|| {
            need_stat = true;
            FetchTask::new(blob, StatState::Pending, now, rr)
        });
        if task.stat_state == StatState::Needed {
            task.stat_state = StatState::Pending;
            need_stat = true;
        }
        task.load_ids.insert(id);
        task.ready_at = task.ready_at.min(now);
        if need_stat {
            self.emit_store(
                BlobOp::Stat { blob },
                PendingOp::TaskStat {
                    key,
                    from_sync_budget: false,
                },
                out,
            );
        } else {
            self.resolve_absent_if_quorum(key, out);
            self.schedule_transfers(now, out);
        }
        Ok(())
    }

    /// Processes one decoded incoming peer message.
    ///
    /// Messages with the wrong cluster, wrong partition, unknown or self
    /// sender, mismatched `ask`, or invalid bounds are dropped without error
    /// or panic.
    pub fn receive(&mut self, now: Nanos, message: BlobMessage, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        if message.cluster_id != self.config.cluster_id
            || message.partition != self.partition
            || message.from == self.config.replica
            || !self.members.contains(message.from)
        {
            self.counters.dropped_messages += 1;
            return;
        }
        let from = message.from;
        let ask = message.ask;
        match message.body {
            BlobBody::Have {
                scope,
                blob,
                sha256,
                expires,
            } => self.on_have(now, from, ask, scope, blob, sha256, expires, out),
            BlobBody::Held { blob, expires } => self.on_held(now, from, ask, blob, expires, out),
            BlobBody::Want { blob, offset } => self.on_want(from, ask, blob, offset, out),
            BlobBody::Chunk {
                blob,
                sha256,
                expires,
                offset,
                crc,
                chunk,
            } => self.on_chunk(
                now, from, ask, blob, sha256, expires, offset, crc, chunk, out,
            ),
            BlobBody::None { blob } => self.on_none(now, from, ask, blob, out),
            BlobBody::List { after, max, pins } => self.on_list(from, ask, after, max, pins, out),
            BlobBody::Names {
                covers,
                end,
                entries,
            } => self.on_names(now, from, ask, covers, end, entries, out),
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
        if let Some(pos) = self.pending_aborts.iter().position(|&aid| aid == id) {
            self.pending_aborts.remove(pos);
            if done == BlobDone::Failed {
                self.stop(out);
            }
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
            PendingOp::OfferStat { offer_id } => self.on_offer_stat(now, offer_id, done, out),
            PendingOp::TaskStat {
                key,
                from_sync_budget,
            } => self.on_task_stat(now, key, from_sync_budget, done, out),
            PendingOp::HaveStat { from, key } => self.on_have_stat(now, from, key, done, out),
            PendingOp::ServeEnd { to, ask, blob } => {
                self.on_serve_end(now, to, ask, blob, done, out)
            }
            PendingOp::ServeChunk {
                to,
                ask,
                blob,
                offset,
                requested,
            } => self.on_serve_chunk(now, to, ask, blob, offset, requested, done, out),
            PendingOp::ServeNames {
                to,
                ask,
                after,
                max,
            } => self.on_serve_names(to, ask, after, max, done, out),
            PendingOp::CopyBegin { key, attempt } => {
                self.on_copy_begin(now, key, attempt, done, out)
            }
            PendingOp::CopyWrite {
                key,
                attempt,
                write_id,
                len,
            } => self.on_copy_write(now, key, attempt, write_id, len, done, out),
            PendingOp::CopyFinish {
                key,
                attempt,
                sha256,
            } => self.on_copy_finish(now, key, attempt, sha256, done, out),
        }
    }

    /// Advances timeouts, retries, chunk pipelines and name-list sync to `now`.
    pub fn tick(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        if self.stopped {
            return;
        }
        self.tick_offers(now, out);
        self.tick_deadlines(now, out);
        self.tick_transfers(now, out);
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
    }

    // -----------------------------------------------------------------------
    // Incoming peer messages
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn on_have(
        &mut self,
        now: Nanos,
        from: u16,
        ask: u64,
        scope: u64,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
        out: &mut Vec<BlobOutput>,
    ) {
        if scope != self.config.scope {
            self.counters.scope_mismatches += 1;
            if self.scope_mismatches.get(&from) != Some(&scope) {
                self.scope_mismatches.insert(from, scope);
                out.push(BlobOutput::ScopeMismatch { peer: from, scope });
            }
            return;
        }
        self.scope_mismatches.remove(&from);

        let key = BlobKey::from(blob);
        if self.tasks.contains_key(&key) {
            let reply_deadline = now.saturating_add(self.config.offer_timeout);
            let mut need_taking_slot = false;
            if let Some(task) = self.tasks.get(&key)
                && task.offer_reply.is_empty()
            {
                if self.taking_count >= self.config.taking {
                    self.counters.dropped_overloaded += 1;
                    return;
                }
                need_taking_slot = true;
            }
            if need_taking_slot {
                self.taking_count += 1;
            }
            if let Some(task) = self.tasks.get_mut(&key) {
                task.none_from.remove(&from);
                task.known_holders.insert(from);
                if let Some(pt) = task.peer_track.get_mut(&from) {
                    pt.cooldown_until = pt.cooldown_until.min(now);
                }
                let merged_expires = task
                    .offer_reply
                    .get(&from)
                    .map_or(expires, |old| merge_expiry(old.expires, expires));
                task.offer_reply.insert(
                    from,
                    OfferReply {
                        ask,
                        sha256,
                        expires: merged_expires,
                        deadline: reply_deadline,
                    },
                );
                if task.have_sha256.is_none() {
                    task.have_sha256 = Some(sha256);
                }
                task.recompute_min_expires();
                task.ready_at = task.ready_at.min(now);
            }
            self.schedule_transfers(now, out);
            return;
        }

        // Deduplicate concurrent HaveStat checks for the same (peer, blob).
        if let Some(existing) = self.have_stats.get_mut(&(from, key)) {
            existing.ask = ask;
            existing.sha256 = sha256;
            existing.expires = merge_expiry(existing.expires, expires);
            return;
        }
        if self.serving_count >= self.config.serving {
            self.counters.dropped_overloaded += 1;
            return;
        }
        self.serving_count += 1;
        self.have_stats.insert(
            (from, key),
            HaveStatEntry {
                ask,
                sha256,
                expires,
            },
        );
        self.emit_store(
            BlobOp::Stat { blob },
            PendingOp::HaveStat { from, key },
            out,
        );
    }

    fn on_held(
        &mut self,
        now: Nanos,
        from: u16,
        ask: u64,
        blob: BlobRef,
        expires: u64,
        out: &mut Vec<BlobOutput>,
    ) {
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
            (
                self.members.has_quorum(|r| offer.holders.contains(&r)),
                offer.effective_expires,
            )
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
        from: u16,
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
        if offset == blob.len {
            self.emit_store(
                BlobOp::Stat { blob },
                PendingOp::ServeEnd {
                    to: from,
                    ask,
                    blob,
                },
                out,
            );
        } else {
            let len = (blob.len - offset).min(self.config.chunk as u64) as usize;
            self.emit_store(
                BlobOp::ReadRaw { blob, offset, len },
                PendingOp::ServeChunk {
                    to: from,
                    ask,
                    blob,
                    offset,
                    requested: len,
                },
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_chunk(
        &mut self,
        now: Nanos,
        from: u16,
        ask: u64,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
        offset: u64,
        crc: u32,
        chunk: Bytes,
        out: &mut Vec<BlobOutput>,
    ) {
        let max_payload = self
            .config
            .max_frame
            .saturating_sub(BlobMessage::CHUNK_OVERHEAD);
        if chunk.len() > max_payload
            || offset
                .checked_add(chunk.len() as u64)
                .is_none_or(|end| end > blob.len)
            || (chunk.is_empty() && offset != blob.len)
        {
            self.counters.dropped_messages += 1;
            return;
        }
        let Some(&(key, expected_off)) = self.want_by_ask.get(&ask) else {
            self.counters.dropped_messages += 1;
            return;
        };
        if key != BlobKey::from(blob) || offset != expected_off {
            self.counters.dropped_messages += 1;
            return;
        }
        let matches_req = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .and_then(|tr| tr.in_flight.get(&offset))
            .is_some_and(|req| req.peer == from && req.ask == ask);
        if !matches_req {
            self.counters.dropped_messages += 1;
            return;
        }

        // Remove matched in-flight entry before validating payload so a corrupt
        // chunk is rejected and re-requested under a fresh `ask`.
        self.want_by_ask.remove(&ask);
        if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
            tr.in_flight.remove(&offset);
        }

        if crc32c(&chunk) != crc {
            self.counters.bad_chunks += 1;
            if let Some(task) = self.tasks.get_mut(&key) {
                task.peer_track.entry(from).or_default().record_failure(
                    now,
                    self.config.retry,
                    self.config.pause,
                );
                if let Some(tr) = &mut task.transfer
                    && tr.source_peer == Some(from)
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
            .is_some_and(|tr| tr.expected_sha256.is_none_or(|exp| exp == sha256));
        if !sha_ok {
            self.counters.bad_chunks += 1;
            if let Some(task) = self.tasks.get_mut(&key) {
                task.peer_track.entry(from).or_default().record_failure(
                    now,
                    self.config.retry,
                    self.config.pause,
                );
                if let Some(tr) = &mut task.transfer {
                    tr.saw_sha_conflict = true;
                    if tr.source_peer == Some(from) {
                        tr.source_peer = None;
                    }
                }
            }
            self.fill_window(now, key, out);
            return;
        }

        let load_ids_to_extend: Vec<u64>;
        {
            let Some(task) = self.tasks.get_mut(&key) else {
                return;
            };
            task.none_from.remove(&from);
            task.known_holders.insert(from);
            task.peer_track.entry(from).or_default().record_success();
            let reply_deadline = now.saturating_add(self.config.offer_timeout);
            for reply in task.offer_reply.values_mut() {
                reply.deadline = reply.deadline.max(reply_deadline);
            }
            load_ids_to_extend = task.load_ids.iter().copied().collect();

            if let Some(tr) = &mut task.transfer {
                tr.last_progress = now;
                tr.source_peer = Some(from);
                if tr.expected_sha256.is_none() {
                    tr.expected_sha256 = Some(sha256);
                }
                tr.copy_expires = merge_opt_expiry(tr.copy_expires, expires);
                tr.contributors.insert(from);
                if !chunk.is_empty() {
                    let end = offset.saturating_add(chunk.len() as u64);
                    // Record observed peer chunk size on non-EOF chunks so
                    // replicas with different chunk settings copy smoothly.
                    if end < blob.len {
                        tr.peer_chunk = Some(chunk.len() as u64);
                    }
                    if end > tr.writing_end() {
                        tr.buffered.insert(offset, chunk);
                    }
                }
            }
        }
        let load_deadline = now.saturating_add(self.config.load_timeout);
        for lid in load_ids_to_extend {
            if let Some(w) = self.loads.get_mut(&lid) {
                w.deadline = w.deadline.max(load_deadline);
            }
        }

        self.drive_write(key, out);
        self.fill_window(now, key, out);
    }

    fn on_none(
        &mut self,
        now: Nanos,
        from: u16,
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
        let matches_req = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .and_then(|tr| tr.in_flight.get(&expected_off))
            .is_some_and(|req| req.peer == from && req.ask == ask);
        if !matches_req {
            self.counters.dropped_messages += 1;
            return;
        }

        // Cancel every in-flight chunk request currently directed to `from` for
        // this blob and record its whole-replica absence vote.
        let mut cancel_asks = Vec::new();
        if let Some(task) = self.tasks.get_mut(&key) {
            task.known_holders.remove(&from);
            task.none_from.insert(from);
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
            self.schedule_transfers(now, out);
            return;
        }
        self.fill_window(now, key, out);
        self.maybe_demote_if_stuck(now, key, out);
        self.schedule_transfers(now, out);
    }

    fn on_list(
        &mut self,
        from: u16,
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
        let covers = self.whole
            && pins
                .iter()
                .all(|&(part, need)| self.pins.get(&part).copied().unwrap_or(0) >= need);
        if !covers {
            self.send(
                from,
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
        self.emit_store(
            BlobOp::Names {
                after,
                max: page_max,
            },
            PendingOp::ServeNames {
                to: from,
                ask,
                after,
                max: page_max,
            },
            out,
        );
    }

    fn on_names(
        &mut self,
        now: Nanos,
        from: u16,
        ask: u64,
        covers: bool,
        end: bool,
        entries: Vec<BlobName>,
        out: &mut Vec<BlobOutput>,
    ) {
        let Some(sync) = &mut self.sync else {
            self.counters.dropped_messages += 1;
            return;
        };
        let Some(sp) = sync.peers.get_mut(&from) else {
            self.counters.dropped_messages += 1;
            return;
        };
        let Some(req) = &sp.in_flight else {
            self.counters.dropped_messages += 1;
            return;
        };
        if req.ask != ask {
            self.counters.dropped_messages += 1;
            return;
        }
        if covers {
            if entries.len() > req.max
                || !is_strictly_sorted_names(&entries)
                || (entries.is_empty() && !end)
            {
                self.counters.dropped_messages += 1;
                return;
            }
            if let (Some(cursor), Some(first)) = (req.after, entries.first())
                && key(&first.blob) <= key(&cursor)
            {
                self.counters.dropped_messages += 1;
                return;
            }
        }
        let reserved = req.max;
        sp.in_flight = None;
        sync.reserved = sync.reserved.saturating_sub(reserved);

        if !covers {
            // Peer is not whole or its pins have not yet reached our required
            // positions; reset cursor in case the peer restarted.
            sp.after = None;
            sp.done = false;
            sp.next_send = Some(now.saturating_add(self.config.pause));
            return;
        }

        if end {
            sp.done = true;
            sp.next_send = None;
        } else {
            sp.after = entries.last().map(|e| e.blob);
            sp.next_send = Some(now);
        }

        for entry in entries {
            let bkey = BlobKey::from(entry.blob);
            if let Some(existing) = self.tasks.get(&bkey)
                && let StatState::PresentNeedsUpgrade { expires } = existing.stat_state
                && expiry_covers(expires, entry.expires)
            {
                continue;
            }
            let rr = self.next_task_rr();
            let task = self
                .tasks
                .entry(bkey)
                .or_insert_with(|| FetchTask::new(entry.blob, StatState::Needed, now, rr));
            if !task.is_sync {
                task.is_sync = true;
                self.sync_count += 1;
            }
            task.sync_min_expires = merge_opt_expiry(task.sync_min_expires, entry.expires);
            task.recompute_min_expires();
            task.none_from.remove(&from);
            task.known_holders.insert(from);
            if let Some(pt) = task.peer_track.get_mut(&from) {
                pt.cooldown_until = pt.cooldown_until.min(now);
            }
            task.ready_at = task.ready_at.min(now);
        }

        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
    }

    // -----------------------------------------------------------------------
    // Store operation completions
    // -----------------------------------------------------------------------

    fn on_offer_stat(
        &mut self,
        now: Nanos,
        offer_id: u64,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let BlobDone::Stat(stat) = done else {
            self.counters.anomalies += 1;
            return;
        };
        let Some(offer) = self.offers.get_mut(&offer_id) else {
            return;
        };
        let Some(effective) = (match stat {
            Some(s) if s.sha256 == offer.sha256 && expiry_covers(s.expires, offer.expires) => {
                Some(s.expires)
            }
            _ => None,
        }) else {
            let blob = offer.blob;
            self.remove_offer(offer_id);
            self.counters.offers_timed_out += 1;
            out.push(BlobOutput::TimedOut {
                id: offer_id,
                blob,
                refusal: self.overloaded(),
            });
            return;
        };
        offer.local_confirmed = true;
        offer.effective_expires = effective;
        offer.holders.insert(self.config.replica);
        offer.next_send = now.saturating_add(self.config.retry);
        let blob = offer.blob;
        let sha256 = offer.sha256;
        let expires = offer.expires;
        if self.members.has_quorum(|r| offer.holders.contains(&r)) {
            self.remove_offer(offer_id);
            self.counters.offers_held += 1;
            out.push(BlobOutput::Held {
                id: offer_id,
                blob,
                expires: effective,
            });
            return;
        }
        let sends: Vec<(u16, u64)> = offer.peer_asks.iter().map(|(&p, &a)| (p, a)).collect();
        for (peer, ask) in sends {
            self.send(
                peer,
                ask,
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
        key: BlobKey,
        from_sync_budget: bool,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        if from_sync_budget {
            self.sync_stat_count = self.sync_stat_count.saturating_sub(1);
        }
        let BlobDone::Stat(stat) = done else {
            self.counters.anomalies += 1;
            if let Some(task) = self.tasks.get_mut(&key)
                && task.stat_state == StatState::Pending
            {
                task.stat_state = StatState::Needed;
            }
            self.drive_sync(now, out);
            return;
        };
        if !self.tasks.contains_key(&key) {
            self.drive_sync(now, out);
            return;
        }
        match stat {
            Some(s) => {
                self.complete_local_blob(key, Some(s.sha256), s.expires, out);
            }
            None => {
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.stat_state = StatState::Absent {
                        while_whole: self.whole,
                    };
                }
                self.resolve_absent_if_quorum(key, out);
                self.cleanup_task_if_idle(key, out);
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
    }

    fn on_have_stat(
        &mut self,
        now: Nanos,
        from: u16,
        key: BlobKey,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let Some(entry) = self.have_stats.remove(&(from, key)) else {
            self.counters.anomalies += 1;
            return;
        };
        let BlobDone::Stat(stat) = done else {
            self.counters.anomalies += 1;
            return;
        };
        let blob = BlobRef::from(key);
        if let Some(s) = stat {
            if self.tasks.contains_key(&key) {
                self.complete_local_blob(key, Some(s.sha256), s.expires, out);
            }
            if s.sha256 != entry.sha256 {
                // Local store already holds a durable body under this name with
                // a different SHA-256; do not acknowledge the mismatched offer.
                self.counters.dropped_messages += 1;
                return;
            }
            if expiry_covers(s.expires, entry.expires) {
                if self.members.contains(from) && from != self.config.replica {
                    self.send(
                        from,
                        entry.ask,
                        BlobBody::Held {
                            blob,
                            expires: s.expires,
                        },
                        out,
                    );
                }
                self.maybe_finish_sync(out);
                return;
            }
        }
        if !self.members.contains(from) || from == self.config.replica {
            return;
        }
        let reply_deadline = now.saturating_add(self.config.offer_timeout);
        if let Some(task) = self.tasks.get(&key) {
            if task.offer_reply.is_empty() && self.taking_count >= self.config.taking {
                self.counters.dropped_overloaded += 1;
                return;
            }
        } else if self.taking_count >= self.config.taking {
            self.counters.dropped_overloaded += 1;
            return;
        }

        let initial_stat = match stat {
            Some(s) => StatState::PresentNeedsUpgrade { expires: s.expires },
            None => StatState::Absent {
                while_whole: self.whole,
            },
        };
        let rr = self.next_task_rr();
        let task = self
            .tasks
            .entry(key)
            .or_insert_with(|| FetchTask::new(blob, initial_stat, now, rr));
        if task.offer_reply.is_empty() {
            self.taking_count += 1;
        }
        if matches!(task.stat_state, StatState::Needed | StatState::Pending) {
            task.stat_state = initial_stat;
        }
        task.none_from.remove(&from);
        task.known_holders.insert(from);
        task.offer_reply.insert(
            from,
            OfferReply {
                ask: entry.ask,
                sha256: entry.sha256,
                expires: entry.expires,
                deadline: reply_deadline,
            },
        );
        if task.have_sha256.is_none() {
            task.have_sha256 = Some(entry.sha256);
        }
        task.recompute_min_expires();
        task.ready_at = task.ready_at.min(now);
        self.schedule_transfers(now, out);
    }

    fn on_serve_end(
        &mut self,
        now: Nanos,
        to: u16,
        ask: u64,
        blob: BlobRef,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let BlobDone::Stat(stat) = done else {
            self.counters.anomalies += 1;
            return;
        };
        if !self.members.contains(to) || to == self.config.replica {
            return;
        }
        match stat {
            Some(s) => {
                self.record_offer_progress(now, to, BlobKey::from(blob), blob.len);
                self.send(
                    to,
                    ask,
                    BlobBody::Chunk {
                        blob,
                        sha256: s.sha256,
                        expires: s.expires,
                        offset: blob.len,
                        crc: 0,
                        chunk: Bytes::new(),
                    },
                    out,
                );
            }
            None if self.whole => {
                self.send(to, ask, BlobBody::None { blob }, out);
            }
            None => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_serve_chunk(
        &mut self,
        now: Nanos,
        to: u16,
        ask: u64,
        blob: BlobRef,
        offset: u64,
        requested: usize,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let BlobDone::ReadRaw(res) = done else {
            self.counters.anomalies += 1;
            return;
        };
        match res {
            Some(read) => {
                if read.data.is_empty()
                    || read.data.len() > requested
                    || offset
                        .checked_add(read.data.len() as u64)
                        .is_none_or(|end| end > blob.len)
                {
                    self.stop(out);
                    return;
                }
                if !self.members.contains(to) || to == self.config.replica {
                    return;
                }
                self.record_offer_progress(now, to, BlobKey::from(blob), offset);
                let crc = crc32c(&read.data);
                self.send(
                    to,
                    ask,
                    BlobBody::Chunk {
                        blob,
                        sha256: read.stat.sha256,
                        expires: read.stat.expires,
                        offset,
                        crc,
                        chunk: read.data,
                    },
                    out,
                );
            }
            None if self.whole => {
                if self.members.contains(to) && to != self.config.replica {
                    self.send(to, ask, BlobBody::None { blob }, out);
                }
            }
            None => {}
        }
    }

    fn on_serve_names(
        &mut self,
        to: u16,
        ask: u64,
        after: Option<BlobRef>,
        max: usize,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        self.serving_count = self.serving_count.saturating_sub(1);
        let BlobDone::Names { entries, end } = done else {
            self.counters.anomalies += 1;
            return;
        };
        if entries.len() > max || !is_strictly_sorted_names(&entries) {
            self.stop(out);
            return;
        }
        if let (Some(cursor), Some(first)) = (after, entries.first())
            && key(&first.blob) <= key(&cursor)
        {
            self.stop(out);
            return;
        }
        if !self.members.contains(to) || to == self.config.replica {
            return;
        }
        if !self.whole {
            self.send(
                to,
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
        self.send(
            to,
            ask,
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
        key: BlobKey,
        attempt: u64,
        write_id: BlobWriteId,
        len: u64,
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let is_current = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| {
                tr.attempt == attempt && tr.write_state == WriteState::Writing { id: write_id, len }
            });
        if !is_current {
            self.closing_writes = self.closing_writes.saturating_sub(1);
            self.emit_abort(write_id, out);
            self.schedule_transfers(now, out);
            return;
        }
        if done != BlobDone::Done {
            self.counters.anomalies += 1;
            self.detach_transfer(key, Some(write_id), out);
            self.schedule_transfers(now, out);
            return;
        }
        let mut stale_asks = Vec::new();
        if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
            tr.written = tr.written.saturating_add(len);
            tr.write_state = WriteState::Ready { id: write_id };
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
        self.drive_write(key, out);
        self.fill_window(now, key, out);
    }

    fn on_copy_finish(
        &mut self,
        now: Nanos,
        key: BlobKey,
        attempt: u64,
        sha256: [u8; 32],
        done: BlobDone,
        out: &mut Vec<BlobOutput>,
    ) {
        let is_current = self
            .tasks
            .get(&key)
            .and_then(|t| t.transfer.as_ref())
            .is_some_and(|tr| {
                tr.attempt == attempt && matches!(tr.write_state, WriteState::Finishing { .. })
            });
        if !is_current {
            self.closing_writes = self.closing_writes.saturating_sub(1);
            if let BlobDone::Finished { expires } = done
                && self.tasks.contains_key(&key)
            {
                self.complete_local_blob(key, Some(sha256), expires, out);
                self.maybe_finish_sync(out);
            }
            self.schedule_transfers(now, out);
            return;
        }

        // `FinishCopy` consumes the write handle in every outcome.
        let taken = self.tasks.get_mut(&key).and_then(|t| t.transfer.take());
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
                self.complete_local_blob(key, Some(sha256), expires, out);
            }
            BlobDone::Mismatch => {
                self.counters.bad_bodies += 1;
                if let Some(task) = self.tasks.get_mut(&key) {
                    for &peer in &contributors {
                        task.peer_track
                            .entry(peer)
                            .or_default()
                            .record_pause(now, self.config.pause);
                    }
                    // If a peer offered `Have` with this exact failing digest
                    // and supplied the body alone (or it was a 0-byte `Have`),
                    // drop its offer so we do not loop on a bogus digest.
                    let had_reply = !task.offer_reply.is_empty();
                    task.offer_reply.retain(|&peer, reply| {
                        let bogus = reply.sha256 == sha256
                            && (contributors.is_empty()
                                || (contributors.len() == 1 && contributors.contains(&peer)));
                        !bogus
                    });
                    if had_reply && task.offer_reply.is_empty() {
                        self.taking_count -= 1;
                    }
                    if task.have_sha256 == Some(sha256) {
                        task.have_sha256 = task.offer_reply.values().next().map(|r| r.sha256);
                    }
                    task.recompute_min_expires();
                    task.ready_at = earliest_peer_ready(
                        &self.members,
                        self.config.replica,
                        self.config.pause,
                        task,
                        now,
                    );
                }
                self.cleanup_task_if_idle(key, out);
            }
            BlobDone::Full => {
                self.counters.store_full += 1;
                self.drop_offers_and_backoff(now, key);
                self.cleanup_task_if_idle(key, out);
            }
            _ => {
                self.counters.anomalies += 1;
            }
        }
        self.drive_sync(now, out);
        self.maybe_finish_sync(out);
        self.schedule_transfers(now, out);
    }

    // -----------------------------------------------------------------------
    // Completion, absence, and transfer scheduling
    // -----------------------------------------------------------------------

    fn record_offer_progress(&mut self, now: Nanos, peer: u16, key: BlobKey, offset: u64) {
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
                    .peer_progress
                    .get(&peer)
                    .is_none_or(|&prev| offset > prev);
                if advanced {
                    offer.peer_progress.insert(peer, offset);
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
        out: &mut Vec<BlobOutput>,
    ) {
        let mut held_replies = Vec::new();
        let mut emit_fetched = false;
        let mut ready_loads = Vec::new();
        let mut need_remove = false;
        let blob = BlobRef::from(key);

        if let Some(task) = self.tasks.get_mut(&key) {
            if task.is_wanted {
                task.is_wanted = false;
                self.wanted_count -= 1;
                emit_fetched = true;
            }
            for lid in std::mem::take(&mut task.load_ids) {
                self.loads.remove(&lid);
                ready_loads.push(lid);
            }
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
                    held_replies.push((peer, reply.ask));
                    false
                } else {
                    true
                }
            });
            if had_reply && task.offer_reply.is_empty() {
                self.taking_count -= 1;
            }
            if task.is_sync
                && task
                    .sync_min_expires
                    .is_none_or(|need| expiry_covers(effective_expires, need))
            {
                task.is_sync = false;
                task.sync_min_expires = None;
                self.sync_count -= 1;
            }
            task.recompute_min_expires();
            if task.has_waiters() {
                task.stat_state = StatState::PresentNeedsUpgrade {
                    expires: effective_expires,
                };
            } else {
                need_remove = true;
            }
        }

        if need_remove {
            self.cancel_transfer_for_removal(key, out);
            self.tasks.remove(&key);
        }
        for (peer, ask) in held_replies {
            if self.members.contains(peer) && peer != self.config.replica {
                self.send(
                    peer,
                    ask,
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
        let self_id = self.config.replica;
        let is_absent = self.tasks.get(&key).is_some_and(|task| {
            let local_vote = self.whole && task.local_absent_while_whole();
            self.members.has_quorum(|r| {
                if r == self_id {
                    local_vote
                } else {
                    task.none_from.contains(&r)
                }
            })
        });
        if !is_absent {
            return;
        }
        let blob = BlobRef::from(key);
        let mut emit_absent = false;
        let mut fail_loads = Vec::new();
        if let Some(task) = self.tasks.get_mut(&key) {
            if task.is_wanted {
                task.is_wanted = false;
                self.wanted_count -= 1;
                emit_absent = true;
            }
            for lid in std::mem::take(&mut task.load_ids) {
                self.loads.remove(&lid);
                fail_loads.push(lid);
            }
            if task.is_sync {
                task.is_sync = false;
                task.sync_min_expires = None;
                self.sync_count -= 1;
            }
            task.recompute_min_expires();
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
            self.cancel_transfer_for_removal(key, out);
            self.tasks.remove(&key);
            true
        } else {
            false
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
            WriteState::Beginning | WriteState::Writing { .. } | WriteState::Finishing { .. } => {
                // Keep store write concurrency bounded until the in-flight op
                // returns, at which point `store_done` emits `Abort` (except
                // for `FinishCopy`, which consumes its handle).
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
            task.recompute_min_expires();
            task.ready_at = now.saturating_add(self.config.pause);
        }
    }

    fn schedule_transfers(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        while self.active_count + self.closing_writes < self.config.incoming {
            let next_key = self
                .tasks
                .iter()
                .filter(|(_, t)| t.transfer.is_none() && t.can_transfer() && t.ready_at <= now)
                .filter(|(_, t)| {
                    // A 0-byte `Have` needs no peer at all once we know sha256.
                    (t.blob.len == 0 && t.have_sha256.is_some())
                        || choose_peer(&self.members, self.config.replica, t, None, now).is_some()
                })
                .min_by_key(|(&k, t)| (!t.is_foreground(), t.ready_at, k))
                .map(|(&k, _)| k);
            let Some(key) = next_key else {
                break;
            };
            let attempt = self.next_attempt_id;
            self.next_attempt_id = self.next_attempt_id.wrapping_add(1);
            let mut tr = Transfer::new(attempt, now);
            if let Some(task) = self.tasks.get_mut(&key) {
                let offer_only = !task.is_wanted && task.load_ids.is_empty() && !task.is_sync;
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
        self.tasks.values().any(|t| {
            t.transfer.is_none()
                && t.can_transfer()
                && t.ready_at <= now
                && ((t.blob.len == 0 && t.have_sha256.is_some())
                    || choose_peer(&self.members, self.config.replica, t, None, now).is_some())
        })
    }

    fn fill_window(&mut self, now: Nanos, key: BlobKey, out: &mut Vec<BlobOutput>) {
        loop {
            let plan = {
                let Some(task) = self.tasks.get(&key) else {
                    return;
                };
                let Some(tr) = &task.transfer else {
                    return;
                };
                if matches!(tr.write_state, WriteState::Finishing { .. }) {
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
                        self.config.replica,
                        task,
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
                        self.config.replica,
                        task,
                        tr.source_peer,
                        now,
                    ) else {
                        return;
                    };
                    let step = tr.peer_chunk.unwrap_or(self.config.chunk as u64).max(1);
                    let expected_len = (task.blob.len - offset).min(step);
                    (peer, offset, expected_len, task.blob)
                }
            };
            let (peer, offset, expected_len, blob) = plan;
            let ask = self.draw_ask();
            if let Some(tr) = self.tasks.get_mut(&key).and_then(|t| t.transfer.as_mut()) {
                tr.in_flight.insert(
                    offset,
                    InFlightChunk {
                        peer,
                        ask,
                        expected_len,
                        backoff: self.config.retry,
                        retry_at: now.saturating_add(self.config.retry),
                    },
                );
                self.want_by_ask.insert(ask, (key, offset));
            }
            self.send(peer, ask, BlobBody::Want { blob, offset }, out);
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
                        tr.write_state = WriteState::Finishing { id };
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
                WriteState::Beginning
                | WriteState::Writing { .. }
                | WriteState::Finishing { .. } => None,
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
                    PendingOp::CopyWrite {
                        key,
                        attempt,
                        write_id: id,
                        len,
                    },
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
                    PendingOp::CopyFinish {
                        key,
                        attempt,
                        sha256,
                    },
                    out,
                );
            }
            None => {}
        }
    }

    fn maybe_demote_if_stuck(&mut self, now: Nanos, key: BlobKey, out: &mut Vec<BlobOutput>) {
        let waiting_other = self.has_waiting_ready_task(now);
        let decision = {
            let Some(task) = self.tasks.get(&key) else {
                return;
            };
            let Some(tr) = &task.transfer else {
                return;
            };
            if tr.has_store_op_in_flight() || !tr.in_flight.is_empty() {
                // Still actively waiting on disk or network unless a transfer
                // has made no chunk progress for a full pause while another
                // ready task is waiting for an incoming slot.
                if !tr.has_store_op_in_flight()
                    && waiting_other
                    && now >= tr.last_progress.saturating_add(self.config.pause)
                {
                    DemoteAction::Demote(now.saturating_add(self.config.pause))
                } else {
                    return;
                }
            } else if tr.saw_sha_conflict {
                DemoteAction::ResetConflict
            } else if tr.write_state == WriteState::Idle
                || (waiting_other && now >= tr.last_progress.saturating_add(self.config.pause))
                || now
                    >= tr
                        .last_progress
                        .saturating_add(self.config.pause.saturating_mul(2))
            {
                DemoteAction::Demote(earliest_peer_ready(
                    &self.members,
                    self.config.replica,
                    self.config.pause,
                    task,
                    now,
                ))
            } else {
                return;
            }
        };

        match decision {
            DemoteAction::ResetConflict => {
                let contributors = self
                    .tasks
                    .get(&key)
                    .and_then(|t| t.transfer.as_ref())
                    .map(|tr| tr.contributors.clone())
                    .unwrap_or_default();
                self.detach_transfer(key, None, out);
                if let Some(task) = self.tasks.get_mut(&key) {
                    for &p in &contributors {
                        task.peer_track
                            .entry(p)
                            .or_default()
                            .record_pause(now, self.config.pause);
                    }
                    // Allow non-contributor peers a fresh attempt from offset 0
                    // with their own SHA-256 digest.
                    for (&p, track) in &mut task.peer_track {
                        if !contributors.contains(&p) {
                            track.cooldown_until = now;
                            track.strikes = 0;
                        }
                    }
                    task.rr_offset = task.rr_offset.wrapping_add(1);
                    task.ready_at = earliest_peer_ready(
                        &self.members,
                        self.config.replica,
                        self.config.pause,
                        task,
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
        let ids: Vec<u64> = self.offers.keys().copied().collect();
        for id in ids {
            let (expired, blob, sends) = {
                let Some(offer) = self.offers.get_mut(&id) else {
                    continue;
                };
                if now >= offer.deadline {
                    (true, offer.blob, Vec::new())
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
                            to_send.push((peer, ask, offer.sha256, offer.expires));
                        }
                    }
                    (false, offer.blob, to_send)
                } else {
                    (false, offer.blob, Vec::new())
                }
            };
            if expired {
                self.remove_offer(id);
                self.counters.offers_timed_out += 1;
                out.push(BlobOutput::TimedOut {
                    id,
                    blob,
                    refusal: self.overloaded(),
                });
            } else {
                for (peer, ask, sha256, expires) in sends {
                    self.send(
                        peer,
                        ask,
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
    }

    fn tick_deadlines(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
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

        let keys: Vec<BlobKey> = self.tasks.keys().copied().collect();
        for key in keys {
            let mut emptied = false;
            if let Some(task) = self.tasks.get_mut(&key)
                && !task.offer_reply.is_empty()
            {
                task.offer_reply.retain(|_, r| now < r.deadline);
                if task.offer_reply.is_empty() {
                    emptied = true;
                }
                task.recompute_min_expires();
            }
            if emptied {
                self.taking_count -= 1;
                self.cleanup_task_if_idle(key, out);
            }
        }
    }

    fn tick_transfers(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        let active_keys: Vec<BlobKey> = self
            .tasks
            .iter()
            .filter(|(_, t)| t.transfer.is_some())
            .map(|(&k, _)| k)
            .collect();

        for key in active_keys {
            let timed_out: Vec<(u64, u16, u64, Nanos)> = {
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
            for (offset, old_peer, old_ask, old_backoff) in timed_out {
                let next_backoff = old_backoff.saturating_mul(2).min(self.config.pause);
                // Look for an alternate healthy peer before putting `old_peer`
                // on cooldown.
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
                    choose_peer(&self.members, self.config.replica, task, None, now)
                };
                match alt_peer {
                    Some(new_peer) if new_peer != old_peer => {
                        self.want_by_ask.remove(&old_ask);
                        let new_ask = self.draw_ask();
                        if let Some(req) = self
                            .tasks
                            .get_mut(&key)
                            .and_then(|t| t.transfer.as_mut())
                            .and_then(|tr| tr.in_flight.get_mut(&offset))
                        {
                            req.peer = new_peer;
                            req.ask = new_ask;
                            req.backoff = next_backoff;
                            req.retry_at = now.saturating_add(next_backoff);
                            self.want_by_ask.insert(new_ask, (key, offset));
                        }
                        self.send(new_peer, new_ask, BlobBody::Want { blob, offset }, out);
                    }
                    _ => {
                        // No alternate ready peer right now: keep waiting on
                        // `old_peer` by re-sending the SAME `ask` so slow links
                        // with RTT > `retry` do not livelock.
                        if let Some(req) = self
                            .tasks
                            .get_mut(&key)
                            .and_then(|t| t.transfer.as_mut())
                            .and_then(|tr| tr.in_flight.get_mut(&offset))
                        {
                            req.backoff = next_backoff;
                            req.retry_at = now.saturating_add(next_backoff);
                        }
                        self.send(old_peer, old_ask, BlobBody::Want { blob, offset }, out);
                    }
                }
            }
            self.fill_window(now, key, out);
            self.maybe_demote_if_stuck(now, key, out);
        }
    }

    // -----------------------------------------------------------------------
    // Wholeness name-list sync (R3)
    // -----------------------------------------------------------------------

    fn drive_sync(&mut self, now: Nanos, out: &mut Vec<BlobOutput>) {
        // First issue bounded local `Stat` checks for discovered sync entries.
        let stat_cap = self.config.serving;
        if self.sync_stat_count < stat_cap {
            let need = stat_cap - self.sync_stat_count;
            let to_stat: Vec<BlobKey> = self
                .tasks
                .iter()
                .filter(|(_, t)| t.stat_state == StatState::Needed)
                .take(need)
                .map(|(&k, _)| k)
                .collect();
            for key in to_stat {
                if let Some(task) = self.tasks.get_mut(&key) {
                    task.stat_state = StatState::Pending;
                }
                self.sync_stat_count += 1;
                self.emit_store(
                    BlobOp::Stat {
                        blob: BlobRef::from(key),
                    },
                    PendingOp::TaskStat {
                        key,
                        from_sync_budget: true,
                    },
                    out,
                );
            }
        }

        if self.whole {
            return;
        }
        let quorum_listed = self.sync.as_ref().is_some_and(|sync| {
            self.members.has_other_quorum(self.config.replica, |p| {
                sync.peers.get(&p).is_some_and(|sp| sp.done)
            })
        });
        if quorum_listed {
            return;
        }

        // Retry any timed-out in-flight `List` requests reusing their `ask` and
        // reservation.
        let mut retries = Vec::new();
        let pins_snapshot = match &mut self.sync {
            Some(sync) => {
                for (&peer, sp) in &mut sync.peers {
                    if let Some(req) = &mut sp.in_flight
                        && now >= req.retry_at
                    {
                        req.backoff = req.backoff.saturating_mul(2).min(self.config.pause);
                        req.retry_at = now.saturating_add(req.backoff);
                        retries.push((peer, req.ask, req.after, req.max as u32));
                    }
                }
                sync.pins.clone()
            }
            None => return,
        };
        for (peer, ask, after, max) in retries {
            self.send(
                peer,
                ask,
                BlobBody::List {
                    after,
                    max,
                    pins: pins_snapshot.clone(),
                },
                out,
            );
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
                let mut candidates: Vec<u16> = sync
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
            let after = {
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
                after
            };
            left -= max;
            sent_any = true;
            self.send(
                peer,
                ask,
                BlobBody::List {
                    after,
                    max: max as u32,
                    pins: pins_snapshot.clone(),
                },
                out,
            );
        }
        if sent_any && let Some(sync) = &mut self.sync {
            sync.rr = sync.rr.wrapping_add(1);
        }
    }

    fn maybe_finish_sync(&mut self, out: &mut Vec<BlobOutput>) {
        if self.whole || self.stopped || self.sync_count != 0 {
            return;
        }
        let done = self.sync.as_ref().is_some_and(|sync| {
            self.members.has_other_quorum(self.config.replica, |p| {
                sync.peers.get(&p).is_some_and(|sp| sp.done)
            })
        });
        if !done {
            return;
        }
        self.whole = true;
        self.sync = None;
        out.push(BlobOutput::Whole);

        // Re-stat any open `want` or `load` whose prior local absence was
        // observed while not whole, so this replica only votes absent after a
        // fresh whole check.
        let to_recheck: Vec<BlobKey> = self
            .tasks
            .iter()
            .filter(|(_, t)| {
                (t.is_wanted || !t.load_ids.is_empty())
                    && t.transfer
                        .as_ref()
                        .is_none_or(|tr| tr.write_state == WriteState::Idle)
                    && matches!(t.stat_state, StatState::Absent { while_whole: false })
            })
            .map(|(&k, _)| k)
            .collect();
        for key in to_recheck {
            if let Some(task) = self.tasks.get_mut(&key) {
                task.stat_state = StatState::Pending;
            }
            self.emit_store(
                BlobOp::Stat {
                    blob: BlobRef::from(key),
                },
                PendingOp::TaskStat {
                    key,
                    from_sync_budget: false,
                },
                out,
            );
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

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

    fn send(&self, to: u16, ask: u64, body: BlobBody, out: &mut Vec<BlobOutput>) {
        out.push(BlobOutput::Send {
            to,
            message: BlobMessage {
                cluster_id: self.config.cluster_id,
                partition: self.partition,
                from: self.config.replica,
                ask,
                body,
            },
        });
    }

    fn emit_store(&mut self, op: BlobOp, pending: PendingOp, out: &mut Vec<BlobOutput>) {
        let id = BlobOpId(self.next_op_id);
        self.next_op_id = self.next_op_id.wrapping_add(1);
        self.pending_ops.insert(id, pending);
        out.push(BlobOutput::Store { id, op });
    }

    fn emit_abort(&mut self, write_id: BlobWriteId, out: &mut Vec<BlobOutput>) {
        let id = BlobOpId(self.next_op_id);
        self.next_op_id = self.next_op_id.wrapping_add(1);
        let cap = self.config.incoming.saturating_mul(4).max(16);
        if self.pending_aborts.len() >= cap {
            self.pending_aborts.pop_front();
        }
        self.pending_aborts.push_back(id);
        out.push(BlobOutput::Store {
            id,
            op: BlobOp::Abort { id: write_id },
        });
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
            if !in_sync {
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
        self.active_count = 0;
        self.closing_writes = 0;
        self.want_by_ask.clear();
        self.loads.clear();
        self.serving_count = 0;
        self.sync_stat_count = 0;
        self.have_stats.clear();
        self.sync = None;
        self.pending_ops.clear();
        self.pending_aborts.clear();
        out.push(BlobOutput::Stopped);
    }
}

fn stopped_refusal() -> Refusal {
    Refusal::new(RefusalCode::Stopped, "the blob copier has stopped")
}

fn choose_peer(
    members: &BlobMembers,
    self_id: u16,
    task: &FetchTask,
    preferred: Option<u16>,
    now: Nanos,
) -> Option<u16> {
    let mut best: Option<((u32, bool, bool, usize), u16)> = None;
    let peer_count = members.all.len().max(1);
    for (idx, p) in members.peers(self_id).enumerate() {
        if task.none_from.contains(&p) {
            continue;
        }
        let track = task.peer_track.get(&p).copied().unwrap_or_default();
        if track.cooldown_until > now {
            continue;
        }
        let not_preferred = preferred != Some(p) || track.strikes > 0;
        let not_known = !task.known_holders.contains(&p);
        let rot = (idx + peer_count - (task.rr_offset % peer_count)) % peer_count;
        let rank = (track.strikes, not_preferred, not_known, rot);
        if best.is_none_or(|(b, _)| rank < b) {
            best = Some((rank, p));
        }
    }
    best.map(|(_, p)| p)
}

fn earliest_peer_ready(
    members: &BlobMembers,
    self_id: u16,
    pause: Nanos,
    task: &FetchTask,
    now: Nanos,
) -> Nanos {
    let mut earliest: Option<Nanos> = None;
    for p in members.peers(self_id) {
        if task.none_from.contains(&p) {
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
