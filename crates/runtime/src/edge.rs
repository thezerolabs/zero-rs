//! Edge ports: how I/O threads talk to the partition cores.
//!
//! An edge is a thread that owns connections: in the server, one per network
//! core. It hands requests to partitions through its port and gets every
//! outcome back through the same port, on one queue that the partitions
//! write and only the edge reads.
//!
//! # Why an answer is never lost
//!
//! A partition core must never wait for an edge, so the queue towards the
//! edge is bounded and written without blocking. Half of it is kept for
//! answers. A port accepts a new request only while it has fewer answers
//! outstanding than that half, and every request gets exactly one answer, so
//! an answer always finds room.
//!
//! The other half carries what a subscription produces. When it is full, an
//! item for a subscriber is not queued: the subscription is ended and the
//! subscriber is told it lagged. Those notices, which are bounded by the
//! number of subscriptions, go to a small side list when the queue has no
//! room for them.
//!
//! # Why a wake is never lost
//!
//! A partition with nothing to do sleeps. It says so, makes a fence and
//! looks at its queue once more before it does. A sender that queues a
//! request has to make a fence and then look at whether the partition
//! sleeps, waking it if so: of two threads that each write and then read
//! behind a fence, at least one sees what the other wrote, so either the
//! partition sees the request or the sender sees it sleep.
//!
//! The fence costs as much as queueing the request, so a port does not make
//! one for every request. It queues each at once and notes the partition,
//! and when the port is flushed it makes one fence and looks at each
//! partition it noted. The partition may fall asleep in between, which is
//! why it is looked at after the fence; until then the request waits, and
//! no longer. A port is flushed by [`EdgePort::flush`], by a poll that finds
//! nothing waiting, by [`EdgePort::sleep`] and when it is dropped, so an
//! edge that flushes at the end of each turn of its loop wakes each
//! partition once a turn at most, and never waits with a request that has
//! not been looked at (D265).
//!
//! # A share of each partition's queue
//!
//! Every port and the embedding program's own calls put their requests in
//! the same queue in front of a partition. So that one port cannot fill it
//! and turn every other away, a port puts a request in a partition's queue
//! only while fewer than its share of that queue
//! ([`RuntimeConfig::edge_share`]) of its own requests are in it; past it,
//! the request is refused as overloaded, and the other ports still enter.
//! A request holds its place from the moment it is queued until the
//! partition takes it from the queue, not until it is answered: one that
//! the partition has taken and that waits for the disk holds none, and the
//! port's bound on all its requests that wait for their answers
//! ([`EdgePort::limit`]) is what bounds those.
//!
//! The port learns that the partition has taken a request from the queue's
//! own counts. Just after it puts a request in, it notes how many requests
//! the queue has been given in all, its mark; the request is out of the
//! queue once the partition has taken as many. Other threads may put theirs
//! in between, so a mark may be later than the request it is for. The
//! count of what the partition has taken is written by its thread as it
//! takes them, so the port reads it only when its own count has reached its
//! share, and a request below the share costs no read of what another
//! thread writes. So the port's count may be too high for a while, and is
//! never too low. A partition's marks are at most its share. A mark keeps
//! its count in 32 bits, from a base the port keeps for the queue, and with
//! its tenant's slot (below) fits in eight bytes. A queue has at most 2^30
//! places, so a mark 2^31 behind a newer one of its queue is out of it: when
//! a count would not fit, the marks that far behind are let go and the base
//! moves up to the oldest left. A count the partition has reached is
//! compared with the marks by its difference from the base, so a mark left
//! however far behind, by a port that has sent nothing for a long while, is
//! still seen to be out.
//!
//! Within the port's share, a tenant's request enters a partition's queue
//! only while the tenant's requests in it, and two more, fit in the places
//! of the share the port has free there: a tenant may hold at most half of
//! what the port's other tenants leave, so that no tenant on a port can keep
//! another out of the partition. Past it the tenant's request is refused as
//! overloaded, and the port's other requests still enter. While the
//! partition drains, k busy tenants settle at about share/(k+1) each; while
//! it takes nothing (a stall), each tenant that arrives finds at most half
//! of what is left (share/2, share/4, ...), so with a share of 7,168 about
//! the thirteenth busy tenant finds fewer than 2 places and is refused until
//! places come back; a tenant that holds nothing is refused only when fewer
//! than 2 places are free. [`RuntimeConfig::tenant_share`] may bound a
//! tenant lower still, or let the share alone bound it. Once the port has
//! let a request in under a tenant, the requests that name no tenant are
//! held as one more tenant is, so that they cannot keep a tenant out
//! either; a port whose requests have named no tenant has its whole share
//! for them. Below the bounds no
//! request can be refused, since a tenant's requests are some of the
//! port's: while the port holds fewer than half its share in the partition,
//! or fewer than the bound set, the tenant's count is not looked at.
//! The tenant is the one the gateway's checks gave the request. In each
//! partition a tenant counted there has a slot of its own, taken when its
//! first request is counted, which is the only time its name is copied.
//! With no request left in the queue the slot is idle: it keeps the tenant,
//! whose next request finds it as it was, until a tenant with no slot takes
//! it. Each mark keeps the
//! slot of the tenant it is counted under, requests that name none under a
//! slot of their own, and gives the place back by that slot as the port lets
//! the mark go, so a tenant's count, like the port's, may be too high for a
//! while and is never too low, and the port reads what the partition has
//! taken only once one of them has reached its bound. The requests that
//! name no tenant are counted as the marks not under a tenant's slot, so
//! that a port whose requests name none counts nothing but its marks. The
//! tenant a request
//! names is found in its partition by comparing it with the one found last,
//! and only when they differ by a hash. Nothing is kept by request for it.
//! A request that names no tenant, on a port that has carried none, is held
//! by the share alone, and nothing of the tenants is looked at for it.
//!
//! The port's blob jobs are held the same way in the runtime's blob queue
//! ([`RuntimeConfig::blob_queue`]): the port has a share of it worked out as
//! its share of a partition's queue is by default, for the ports made so
//! far, and a tenant a part of that share by the same rule, so that neither
//! one port nor one tenant, through one port or more, can fill it for every
//! other. A port that is the only one alive, while no tenant is seen there
//! or in the blob queue, is held by the queue alone until the embedding
//! program sends a blob job, as in 0.2.0. Once it has, the lone port is held
//! to its share only while a blob job of the embedding program's is waiting
//! in the queue; when none is waiting, the lone port may hold the queue less
//! an eighth kept in reserve (at least one place, when the queue holds at
//! least two), so the embedding program's next job still enters. Its share
//! also holds once a second port is alive or a tenant is seen. The
//! bytes of the blobs that wait are held by the same rule: the
//! port has a share of the bytes that may wait in the queue once the ports
//! carry tenants (a blob of [`RuntimeConfig::max_blob`] bytes for each blob
//! worker, and for at least three), worked out as
//! its share of the places is, and a tenant at most half of what the port's
//! other jobs leave of it, the requests that name no tenant counted as one
//! more tenant once the port carries tenants. A blob larger than half the
//! port's share of the bytes counts as half, so that a blob of any size up
//! to the largest is still taken while nothing else of the port's waits in
//! the queue and the queue has room for it. A load brings no bytes and is
//! held in places only. Past any of these bounds the job is refused as
//! overloaded, with the retry hint. The marks and the slots are the same,
//! the blob queue counted as one more partition is, and each mark's bytes
//! are counted beside it, by slot, and let go with it. The embedding
//! program's blob jobs are held to no share, only to the queue's bounds.
//!
//! With [`RuntimeConfig::tenant_in_flight`] the port also counts the
//! requests of each tenant that wait for their answers, blob jobs included,
//! so that one tenant cannot hold the port's whole bound on those
//! ([`EdgePort::limit`]). An answer names
//! the connection and the request id, not the tenant, so the port keeps
//! the tenant of each such request until its answer comes, and keeps
//! nothing by request when no tenant is counted. A connection may send a
//! request under an id that waits for an answer already. If those requests
//! were counted under different tenants, the port cannot tell which of
//! them an answer is for, and keeps all of their counts until the last of
//! them is answered: a count may be too high for a while, and never too
//! low.
//!
//! A drop or an unsubscribe can only reduce work, so it is never refused at
//! the share, at a tenant's limit or for a full queue, and it is never lost:
//! it takes a place in the share as any request does, under its tenant (an
//! unsubscribe under the tenant the checks gave it, a drop under the tenant
//! its subscription was made for), and past the share, past what its tenant
//! may hold or with the queue full it waits at the port, behind any other
//! drop or unsubscribe of its tenant that waits for the same partition. What
//! waits is sent, oldest first, each time a poll finds nothing waiting and
//! before any other request the port sends that partition for that tenant;
//! a new request of the tenant for the partition goes only once all of the
//! tenant's that waits has gone, and is refused as overloaded otherwise, so
//! that what waits is never passed. Another tenant's requests are not held
//! up by it. A tenant's slot is kept while anything of it waits. The port
//! keeps the tenant of each subscription made under a tenant until it ends,
//! for its drop.
//! What waits at a port is bounded: the unsubscribes by the port's bound on
//! the requests that wait for their answers, since an unsubscribe counts
//! there from the moment it is taken, and the drops by the subscriptions the
//! port's connections hold, one drop for each. If the partition's queue
//! closes, a drop that waits is let go, since the partition and its
//! subscriptions are going away, and an unsubscribe that waits is answered
//! by the port with the queue's refusal. A port that is dropped lets go of
//! what waits at it, since nobody would read the answers: the partition ends
//! each subscription of a port that is gone the next time it has an item
//! for it.
//!
//! The embedding program is one more source, held to the same share while a
//! port is alive. What it sends through its handle, the subscriptions it
//! makes and the drops of those it lets go each take a place. Any thread may
//! send for it, so its places in a partition's queue are one count, kept
//! without a lock: a sender takes a place with one `fetch_add` and goes in
//! only if the count was below the share, and gives the place back if it is
//! refused or the queue is full; the partition gives back the places of the
//! embedding program's requests it has taken, once a turn. No two senders
//! both pass at the last place. Past its share a request is refused as
//! overloaded, and the ports still enter. A drop of its own is never
//! refused and never let go: past its share, or with the queue full, it
//! waits in the runtime and goes first, on the program's next call for that
//! partition and as soon as the partition has taken requests from the
//! queue; only a queue that has closed lets it go. While no port is alive,
//! before the first is made and once every port made has been dropped, as
//! when the servers on the runtime have stopped, nothing but the queue
//! bounds it, and its calls go in uncounted, so that a program with no port
//! pays for no count shared by its senders; what it queued before the first
//! port is made stands outside its share until the partition takes it. The
//! default share counts the embedding program as one more port and keeps an eighth
//! of the queue back (see [`RuntimeConfig::edge_share`]), so the shares of
//! all the sources come to less than the queue; shares set by hand may come
//! to more.
//!
//! [`RuntimeConfig::edge_share`]: crate::RuntimeConfig::edge_share
//! [`RuntimeConfig::tenant_share`]: crate::RuntimeConfig::tenant_share
//! [`RuntimeConfig::tenant_in_flight`]: crate::RuntimeConfig::tenant_in_flight

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_base::{SmallBytes, mpsc};
#[cfg(feature = "latency-breakdown")]
use zr_core::Nanos;
use zr_core::{
    App, BlobRef, IdemDomain, IdemKey, Incarnation, Lsn, PartitionId, PartitionRule, Promise,
    ReadSet, Refusal, RefusalCode, Release,
};
use zr_engine::Outcome;

use crate::blob::{BlobJob, EmbeddedBlobs, LoadTo, StoreTo, too_large};
#[cfg(feature = "latency-breakdown")]
use crate::breakdown::{InFlightStamps, RequestStamps, stamp_now};
use crate::request::{CommandMeta, QueryMeta, Request, Token};
use crate::resident::{AtomicPathCounts, PathCounts};
use crate::shared::Shared;

/// Wakes an edge that is asleep in its poller. Called from other threads.
pub trait Notify: Send + Sync + 'static {
    /// Makes the edge's wait return soon. May be called when the edge is not
    /// waiting; that must be harmless.
    fn notify(&self);
}

impl<F: Fn() + Send + Sync + 'static> Notify for F {
    fn notify(&self) {
        self()
    }
}

/// Something for an edge: the outcome of one of its requests, or an item or
/// notice for one of its subscriptions.
pub enum EdgeEvent<A: App> {
    /// From a partition.
    Outcome {
        /// The connection the request came in on.
        conn: u64,
        /// The request, as the connection named it.
        request: u64,
        /// What happened.
        outcome: Outcome<A>,
    },
    /// The answer to [`EdgePort::store_blob`].
    BlobStored {
        /// The connection.
        conn: u64,
        /// The request.
        request: u64,
        /// The name of the stored blob.
        result: Result<BlobRef, Refusal>,
    },
    /// The answer to [`EdgePort::load_blob`].
    Blob {
        /// The connection.
        conn: u64,
        /// The request.
        request: u64,
        /// The blob's content.
        result: Result<(BlobRef, Bytes), Refusal>,
    },
}

impl<A: App> EdgeEvent<A> {
    /// Whether this is the one answer to a request, as opposed to an item or
    /// a notice for a subscription.
    pub fn is_answer(&self) -> bool {
        match self {
            EdgeEvent::Outcome { outcome, .. } => outcome.is_answer(),
            EdgeEvent::BlobStored { .. } | EdgeEvent::Blob { .. } => true,
        }
    }

    /// The connection and request this is for.
    pub fn target(&self) -> (u64, u64) {
        match self {
            EdgeEvent::Outcome { conn, request, .. }
            | EdgeEvent::BlobStored { conn, request, .. }
            | EdgeEvent::Blob { conn, request, .. } => (*conn, *request),
        }
    }
}

/// The partition's applied incarnation and durability release point when an
/// [`EdgeEvent::Outcome`] was released.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EdgeRelease {
    /// The partition's current applied incarnation when the outcome left the
    /// partition or catch-up reader.
    pub incarnation: u32,
    /// The promise reached and durable point at release.
    pub release: Release,
}

type Queued<A> = (EdgeEvent<A>, Option<EdgeRelease>, u16);

#[cfg(feature = "latency-breakdown")]
type PolledEvent<A> = (EdgeEvent<A>, Option<EdgeRelease>, Option<RequestStamps>);

#[cfg(not(feature = "latency-breakdown"))]
type PolledEvent<A> = (EdgeEvent<A>, Option<EdgeRelease>);

/// The part of a port that other threads write to.
pub(crate) struct EdgeShared<A: App> {
    tx: mpsc::Sender<Queued<A>>,
    spilled: Mutex<VecDeque<Queued<A>>>,
    has_spilled: AtomicBool,
    sleeping: AtomicBool,
    pub(crate) closed: AtomicBool,
    notify: Box<dyn Notify>,
    /// Items for subscribers are queued only while `tx.len()` is below this
    /// limit. Because `mpsc::Sender::len` is a conservative upper bound (it
    /// never undercounts what waited at its read of `tail`, and may overcount
    /// by pops completed between its loads of `head` and `tail`), comparing
    /// against `item_limit` protects the half of the queue reserved for
    /// answers (together with the per-producer overshoot slack).
    item_limit: usize,
    /// When this port is lent to a partition resident, the partition whose
    /// thread owns this port (`None` for an ordinary edge port).
    resident_partition: Option<PartitionId>,
    /// Cross-thread hand-off and wake-up counts for this port.
    path_counts: AtomicPathCounts,
    /// Per-request monotonic timestamp table populated when
    /// `latency-breakdown` is enabled.
    #[cfg(feature = "latency-breakdown")]
    pub(crate) stamps: Box<InFlightStamps>,
}

impl<A: App> EdgeShared<A> {
    /// Queues an answer with no release metadata (generation 0), counted as a
    /// cross-thread hand-off.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn answer(&self, event: EdgeEvent<A>) {
        self.answer_gen(0, event);
    }

    /// Queues an answer tagged with `generation` and no release metadata,
    /// counted as a cross-thread hand-off.
    pub(crate) fn answer_gen(&self, generation: u16, event: EdgeEvent<A>) {
        self.answer_released_gen(generation, event, None);
    }

    /// Queues an answer with optional release metadata (generation 0), counted
    /// as a cross-thread hand-off.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn answer_released(&self, event: EdgeEvent<A>, released: Option<EdgeRelease>) {
        self.answer_released_gen(0, event, released);
    }

    /// Queues an answer tagged with `generation` and optional release metadata,
    /// counted as a cross-thread hand-off. There is always room; if there is
    /// not, something is wrong with the accounting, and the answer goes to the
    /// side list rather than being lost.
    pub(crate) fn answer_released_gen(
        &self,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) {
        self.answer_released_from(None, None, generation, event, released);
    }

    /// Queues an answer from partition `from` (or `None` for another thread
    /// such as a blob worker) tagged with `generation`, counting an answer
    /// hand-off on both this port and `part_counts` (when present) before the
    /// answer becomes visible on the queue, only when `from` differs from this
    /// port's resident owner.
    pub(crate) fn answer_released_from(
        &self,
        from: Option<PartitionId>,
        part_counts: Option<&AtomicPathCounts>,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) {
        let cross_thread = match (self.resident_partition, from) {
            (Some(owner), Some(sender)) => owner != sender,
            _ => true,
        };
        if cross_thread {
            self.path_counts
                .answer_handoffs
                .fetch_add(1, Ordering::Relaxed);
            if let Some(counts) = part_counts {
                counts.answer_handoffs.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Err(item) = self.tx.push((event, released, generation)) {
            self.spill_queued(item);
        }
    }

    /// Queues a notice that a subscription is over (generation 0), with
    /// release metadata.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn notice_released(&self, event: EdgeEvent<A>, released: Option<EdgeRelease>) {
        self.notice_released_gen(0, event, released);
    }

    /// Queues a notice that a subscription is over, tagged with `generation`
    /// and release metadata. An overcount from `Sender::len` spills the notice
    /// to the side list without losing it.
    pub(crate) fn notice_released_gen(
        &self,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) {
        if self.tx.len() >= self.item_limit {
            return self.spill_queued((event, released, generation));
        }
        if let Err(item) = self.tx.push((event, released, generation)) {
            self.spill_queued(item);
        }
    }

    /// Queues an item for a subscriber (generation 0) with release metadata,
    /// or hands it back if the edge is not keeping up.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(
        clippy::result_large_err,
        reason = "the event is handed back whole so its caller can offer it again; boxing it would allocate"
    )]
    pub(crate) fn item_released(
        &self,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) -> Result<(), EdgeEvent<A>> {
        self.item_released_gen(0, event, released)
    }

    /// Queues an item for a subscriber tagged with `generation` and release
    /// metadata, or hands it back if the edge is not keeping up.
    ///
    /// Handing an item back ends the live subscription with `Lagged`. Because
    /// `Sender::len` can overcount by pops completed while this thread was
    /// preempted between its loads of `head` and `tail`, a reading at or above
    /// `item_limit` is confirmed once before refusing; both readings remain
    /// conservative upper bounds, so the half kept for answers stays
    /// protected.
    #[allow(
        clippy::result_large_err,
        reason = "the event is handed back whole so its caller can offer it again; boxing it would allocate"
    )]
    pub(crate) fn item_released_gen(
        &self,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) -> Result<(), EdgeEvent<A>> {
        let first = self.tx.len();
        if first >= self.item_limit {
            let second = self.tx.len();
            if second >= self.item_limit {
                return Err(event);
            }
        }
        self.tx
            .push((event, released, generation))
            .map_err(|(event, _, _)| event)
    }

    /// Queues an item a subscription catches up on (generation 0), with
    /// release metadata, or hands it back to be offered again later.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(
        clippy::result_large_err,
        reason = "the event is handed back whole so its caller can offer it again; boxing it would allocate"
    )]
    pub(crate) fn early_item_released(
        &self,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) -> Result<(), EdgeEvent<A>> {
        self.early_item_released_gen(0, event, released)
    }

    /// Queues an item a subscription catches up on, tagged with `generation`
    /// and release metadata, or hands it back to be offered again later. It
    /// takes no more than half the room items have, so that live items still
    /// find room, and it waits while anything is on the side list: what is
    /// there was queued before it and has to come out first (D274). An
    /// overcount from `Sender::len` only defers the item to the next catch-up
    /// round.
    #[allow(
        clippy::result_large_err,
        reason = "the event is handed back whole so its caller can offer it again; boxing it would allocate"
    )]
    pub(crate) fn early_item_released_gen(
        &self,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) -> Result<(), EdgeEvent<A>> {
        if self.has_spilled.load(Ordering::SeqCst) || self.tx.len() >= (self.item_limit / 2).max(1)
        {
            return Err(event);
        }
        self.tx
            .push((event, released, generation))
            .map_err(|(event, _, _)| event)
    }

    pub(crate) fn spill_gen(&self, generation: u16, event: EdgeEvent<A>) {
        self.spill_queued((event, None, generation));
    }

    pub(crate) fn spill_released_gen(
        &self,
        generation: u16,
        event: EdgeEvent<A>,
        released: Option<EdgeRelease>,
    ) {
        self.spill_queued((event, released, generation));
    }

    fn spill_queued(&self, item: Queued<A>) {
        let mut spilled = self
            .spilled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        spilled.push_back(item);
        self.has_spilled.store(true, Ordering::SeqCst);
    }

    /// Wakes the edge if it is asleep. Call after queueing.
    pub(crate) fn wake(&self) {
        self.wake_with(None);
    }

    /// Wakes the edge if it is asleep, crediting both this port and
    /// `part_counts` (when present) before notifying the edge so the awakened
    /// edge observes both counters updated.
    pub(crate) fn wake_with(&self, part_counts: Option<&AtomicPathCounts>) {
        // The edge sets `sleeping` and then looks at the queue; this side
        // queues and then looks at `sleeping`. The fence makes sure that at
        // least one of the two sees the other.
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) && self.sleeping.swap(false, Ordering::SeqCst) {
            self.path_counts
                .edge_wakeups
                .fetch_add(1, Ordering::Relaxed);
            if let Some(counts) = part_counts {
                counts.edge_wakeups.fetch_add(1, Ordering::Relaxed);
            }
            self.notify.notify();
        }
    }
}

/// Who a command or query is from and which key it is for.
///
/// Each part of up to [`SmallBytes::MAX_INLINE`] bytes is carried without
/// an allocation (D248). Built outside this crate with [`Origin::new`] or
/// [`Origin::key`], so that a field added later is not a breaking change.
///
/// ```
/// use zero_rs_runtime::Origin;
///
/// let origin = Origin::new("acct", "alice", "acme");
/// assert_eq!(&*origin.tenant, b"acme");
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_runtime::{Origin, SmallBytes};
///
/// let _ = Origin {
///     key: SmallBytes::new(),
///     principal: SmallBytes::new(),
///     tenant: SmallBytes::new(),
/// };
/// ```
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Origin {
    /// The routing key.
    pub key: SmallBytes,
    /// Who sent it. Empty when unknown.
    pub principal: SmallBytes,
    /// The tenant. Empty when unknown.
    pub tenant: SmallBytes,
    /// Optional server-assigned priority admission class overriding
    /// tenant-prefix heuristics without altering `tenant`.
    pub admission: Option<crate::AdmissionClass>,
}

impl Origin {
    /// An origin with its routing key, principal and tenant.
    pub fn new(
        key: impl Into<SmallBytes>,
        principal: impl Into<SmallBytes>,
        tenant: impl Into<SmallBytes>,
    ) -> Origin {
        Origin {
            key: key.into(),
            principal: principal.into(),
            tenant: tenant.into(),
            admission: None,
        }
    }

    /// An origin known only by the routing key.
    pub fn key(key: impl Into<SmallBytes>) -> Origin {
        Origin {
            key: key.into(),
            principal: SmallBytes::new(),
            tenant: SmallBytes::new(),
            admission: None,
        }
    }

    /// Sets an explicit server-side [`crate::AdmissionClass`] for partition
    /// priority admission without altering `tenant`.
    pub fn with_admission(mut self, class: crate::AdmissionClass) -> Origin {
        self.admission = Some(class);
        self
    }
}

/// One edge's connection to the runtime. Owned by the edge's thread.
///
/// Every request names the connection it came from and the request id the
/// connection gave it; the outcome comes back from [`EdgePort::poll`] with
/// the same two numbers. Connection ids must never be reused within one
/// port.
///
/// A request that returns `Err` was not queued and nothing will come back
/// for it.
///
/// A request that is queued wakes its partition when the port is next
/// flushed, which a poll that finds nothing waiting does too: see
/// [`EdgePort::flush`].
pub struct EdgePort<A: App> {
    id: u32,
    shared: Arc<Shared<A>>,
    me: Arc<EdgeShared<A>>,
    rx: mpsc::Receiver<Queued<A>>,
    outstanding: usize,
    limit: usize,
    /// For each partition and each slot of a tenant there ([`Slots`]), the
    /// drops and unsubscribes of that tenant that wait at the port for room
    /// in the partition's queue, oldest first (see the module's
    /// documentation). They are sent whenever `poll` finds nothing waiting,
    /// and before anything else the port sends that partition for that
    /// tenant.
    held: Box<[Vec<VecDeque<Request<A>>>]>,
    /// How many wait in `held`, in all.
    held_count: usize,
    /// How many wait in `held` for each partition.
    held_in: Box<[usize]>,
    /// The tenant each subscription the port made under a tenant was made
    /// for, by connection and request id, until it ends, so that its drop
    /// is counted under that tenant, and whether the partition has taken it
    /// (answered `Subscribed`): a refusal for its ids ends it only before
    /// then, when it is the subscribe's own; one after is of another
    /// request with the same ids, such as an unsubscribe, which leaves the
    /// subscription as it was. Request ids are the client's choice, so the
    /// map hashes them with a random key.
    subscribed: HashMap<(u16, u64, u64), (SmallBytes, bool)>,
    /// The partitions sent to since the port was last flushed, each once.
    touched: Vec<PartitionId>,
    /// Whether each partition is in `touched`.
    in_touched: Box<[bool]>,
    /// The requests waiting for their answer, by partition and by tenant.
    places: Places,
    /// What `prefetch` names for a command, for the hints sent ahead of it
    /// to a partition whose application has tables.
    hints: ReadSet,
    /// Lending generation of this port (`0` for an ordinary edge port,
    /// incremented on each clean return via `prepare_for_pool` so stale
    /// answers and subscription pushes from an earlier resident never reach a
    /// subsequent resident reusing this port id).
    generation: u16,
    /// When this port is lent to a partition resident, the partition whose
    /// thread owns this port (`None` for an ordinary edge port).
    resident_partition: Option<PartitionId>,
    /// Whether this resident port is currently parked inside the runtime's
    /// reusable pool (so dropping it during runtime shutdown does not
    /// double-decrement live port counts or mark it lost).
    in_pool: bool,
    /// Edge-side `(conn, request, read, decode)` stamps armed for the next
    /// partition request sent through this port.
    #[cfg(feature = "latency-breakdown")]
    pending_stamps: Option<(u64, u64, Nanos, Nanos)>,
}

impl<A: App> EdgePort<A> {
    pub(crate) fn new(
        id: u32,
        shared: Arc<Shared<A>>,
        notify: Box<dyn Notify>,
    ) -> (EdgePort<A>, Arc<EdgeShared<A>>) {
        EdgePort::new_inner(id, shared, notify, None)
    }

    pub(crate) fn new_for_resident(
        id: u32,
        partition: PartitionId,
        shared: Arc<Shared<A>>,
        notify: Box<dyn Notify>,
    ) -> (EdgePort<A>, Arc<EdgeShared<A>>) {
        EdgePort::new_inner(id, shared, notify, Some(partition))
    }

    fn new_inner(
        id: u32,
        shared: Arc<Shared<A>>,
        notify: Box<dyn Notify>,
        resident_partition: Option<PartitionId>,
    ) -> (EdgePort<A>, Arc<EdgeShared<A>>) {
        // The embedding program is held to a share while a port is alive.
        shared.port_made();
        let (tx, rx) = mpsc::channel(shared.cfg.edge_queue);
        let capacity = tx.capacity();
        let limit = capacity / 2;
        // Several partitions and follower threads may look at the length at
        // once and each add an item, so leave them room to overshoot without
        // touching the half that is kept for answers.
        let parts = shared.parts.len();
        let slack = parts + shared.follower_threads + 1;
        let me = Arc::new(EdgeShared {
            tx,
            spilled: Mutex::new(VecDeque::new()),
            has_spilled: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            notify,
            item_limit: (capacity - limit).saturating_sub(slack).max(1),
            resident_partition,
            path_counts: AtomicPathCounts::default(),
            #[cfg(feature = "latency-breakdown")]
            stamps: InFlightStamps::new(),
        });
        let places = Places::new(
            parts,
            shared.cfg.request_queue,
            shared.cfg.max_edges,
            shared.cfg.edge_share.map(NonZeroUsize::get),
            shared.cfg.tenant_in_flight.map(NonZeroUsize::get),
        )
        .with_tenant_share(shared.cfg.tenant_share.map(NonZeroUsize::get))
        .with_blob_queue(
            shared
                .blobs
                .as_ref()
                .map(|blobs| (shared.cfg.blob_queue, blobs.may_wait_tenants())),
        );
        (
            EdgePort {
                id,
                shared,
                me: me.clone(),
                rx,
                outstanding: 0,
                limit,
                held: (0..parts).map(|_| Vec::new()).collect(),
                held_count: 0,
                held_in: vec![0; parts].into_boxed_slice(),
                subscribed: HashMap::new(),
                touched: Vec::with_capacity(parts),
                in_touched: vec![false; parts].into_boxed_slice(),
                places,
                hints: ReadSet::new(),
                generation: 0,
                resident_partition,
                in_pool: false,
                #[cfg(feature = "latency-breakdown")]
                pending_stamps: None,
            },
            me,
        )
    }

    /// This port's number.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// If this port was lent to a partition resident, the partition whose
    /// thread owns it; `None` for an ordinary edge port.
    pub fn resident_partition(&self) -> Option<PartitionId> {
        self.resident_partition
    }

    /// Cleanly returns this lent resident port to its runtime's reusable pool
    /// so a subsequent resident on the same runtime reuses the same port id
    /// without consuming another slot from `max_edges`.
    ///
    /// Equivalent to
    /// [`Runtime::return_resident_port`](crate::Runtime::return_resident_port)
    /// for callers that own only the lent [`EdgePort`] (such as a resident
    /// shutting down cleanly on its partition thread).
    pub fn return_resident(self) -> Result<(), crate::RuntimeError> {
        let shared = self.shared.clone();
        crate::runtime::return_resident_port_inner(&shared, self)
    }

    /// Cross-thread hand-off and wake-up counts observed through this port.
    #[doc(hidden)]
    pub fn path_counts(&self) -> PathCounts {
        self.me.path_counts.snapshot()
    }

    pub(crate) fn same_runtime(&self, shared: &Arc<Shared<A>>) -> bool {
        Arc::ptr_eq(&self.shared, shared)
    }

    /// Arms edge-side `read` and `decode` monotonic timestamps for the next
    /// partition request sent with `(conn, request)` through this port.
    #[cfg(feature = "latency-breakdown")]
    pub fn set_next_stamps(&mut self, conn: u64, request: u64, read: Nanos, decode: Nanos) {
        self.pending_stamps = Some((conn, request, read, decode));
    }

    /// Clears any armed edge-side timestamps that were not consumed by a sent
    /// request (for example after an immediate local refusal).
    #[cfg(feature = "latency-breakdown")]
    pub fn clear_next_stamps(&mut self) {
        self.pending_stamps = None;
    }

    /// Advances the lending generation, drains any already-queued events from
    /// the retiring resident (queueing `Request::Drop` for any stale
    /// subscription pushes), flushes all partitions, and parks the port in the
    /// reusable pool. Returns `false` if the generation space is exhausted and
    /// the port must be retired rather than wrapped.
    pub(crate) fn prepare_for_pool(&mut self) -> bool {
        let Some(next) = self.generation.checked_add(1) else {
            return false;
        };
        #[cfg(feature = "latency-breakdown")]
        let old_gen = self.generation;
        self.generation = next;
        #[cfg(feature = "latency-breakdown")]
        {
            self.pending_stamps = None;
        }
        while self.next_event().is_some() {}
        #[cfg(feature = "latency-breakdown")]
        self.me.stamps.clear_generation(old_gen);
        if self.held_count > 0 {
            self.send_all_held();
        }
        self.flush_inner(true);
        self.awake();
        self.in_pool = true;
        self.shared.port_gone();
        true
    }

    pub(crate) fn resume_from_pool(&mut self) {
        self.in_pool = false;
        self.shared.port_made();
    }

    /// Disarms resident-port loss tracking when port registration fails before
    /// the port is ever handed to a caller.
    pub(crate) fn cancel_resident_init(&mut self) {
        self.resident_partition = None;
    }

    /// The application, for decoding requests and encoding outcomes on the
    /// edge's own thread.
    pub fn app(&self) -> &Arc<A> {
        &self.shared.app
    }

    /// The number of partitions.
    pub fn partitions(&self) -> u32 {
        self.shared.parts.len() as u32
    }

    /// The partition that owns `key`.
    pub fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.shared.partition_of(key)
    }

    /// The partition rule that turns a routing key into its placement key.
    pub fn partition_rule(&self) -> PartitionRule {
        self.shared.placement.rule()
    }

    /// The idempotency key that `input`, carried by the protocol `domain`,
    /// gives: derived with the derivation key of the routing seed the
    /// storage keeps, which the port never hands out.
    pub fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        self.shared.idem_deriver.derive(domain, input)
    }

    /// How many requests are waiting for their answer.
    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// The most requests that may wait for their answer at once.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The most of this port's requests that may be in one partition's
    /// queue at once: its share of each partition's queue, as
    /// [`RuntimeConfig::edge_share`](crate::RuntimeConfig::edge_share) sets
    /// it for the number of ports made so far.
    pub fn share(&self) -> usize {
        self.places.share_for(self.ports())
    }

    /// How many of this port's requests may still be in `partition`'s
    /// queue: never fewer than there are, though for a moment it may count
    /// one the partition has just taken (see the module's documentation).
    pub fn waiting_in(&self, partition: PartitionId) -> usize {
        match self.shared.parts.get(partition as usize) {
            Some(part) => self.places.in_queue(partition, part.tx.taken()),
            None => 0,
        }
    }

    /// How many requests this port has refused because they would have
    /// taken it past its share of a partition's queue, or of the blob
    /// queue.
    pub fn share_refused(&self) -> u64 {
        self.places.share_refused
    }

    /// The most of one tenant's requests that this port may have in one
    /// partition's queue at once, for the number of ports made so far: half
    /// the port's share, which one tenant alone may hold, or less if
    /// [`RuntimeConfig::tenant_share`](crate::RuntimeConfig::tenant_share)
    /// sets less. While the port's other tenants hold places, a tenant may
    /// hold at most half of what they leave (see the module's
    /// documentation). `None` when the share alone bounds a tenant.
    pub fn tenant_share(&self) -> Option<usize> {
        self.places.part(self.share())
    }

    /// How many requests this port has refused for their tenant, the
    /// requests that name none counted as one: because the tenant had its
    /// whole part of the port's share of a partition's queue in use
    /// ([`RuntimeConfig::tenant_share`](crate::RuntimeConfig::tenant_share)),
    /// or of its share of the blob queue, or its whole part of the bytes
    /// that may wait in the blob queue, over every port, or had as many
    /// requests waiting as
    /// [`RuntimeConfig::tenant_in_flight`](crate::RuntimeConfig::tenant_in_flight)
    /// lets one port hold for one tenant.
    pub fn tenant_refused(&self) -> u64 {
        self.places.tenant_refused
    }

    /// How many ports the runtime has made.
    fn ports(&self) -> u32 {
        self.shared.next_edge.load(Ordering::Relaxed)
    }

    /// The tenant to count a request of `tenant` under while it waits for
    /// its answer: none unless tenants are counted so
    /// ([`RuntimeConfig::tenant_in_flight`](crate::RuntimeConfig::tenant_in_flight)).
    fn waiting(&self, tenant: &SmallBytes) -> Option<SmallBytes> {
        (self.places.tenant_limit.is_some() && !tenant.is_empty()).then(|| tenant.clone())
    }

    /// Whether a partition has stopped.
    pub fn is_stopped(&self, partition: PartitionId) -> bool {
        self.shared.parts[partition as usize]
            .stopped
            .load(Ordering::Relaxed)
    }

    /// Builds a `NotLeader` refusal for an unheld group partition slot,
    /// enriched with placement gossip leader hints when available.
    pub fn unheld_refusal(&self, partition: PartitionId) -> Refusal {
        self.shared
            .parts
            .first()
            .and_then(|p| p.group_control.get())
            .map(|ctrl| ctrl.refusal_for_unheld(partition))
            .unwrap_or_else(|| {
                Refusal::new(
                    RefusalCode::NotLeader,
                    format!("partition {partition} is not held on this node"),
                )
            })
    }

    fn room(&self) -> Result<(), Refusal> {
        if self.outstanding >= self.limit {
            return Err(Refusal::overloaded(self.shared.cfg.engine.retry_after_ms));
        }
        Ok(())
    }

    fn token(&self, conn: u64, request: u64) -> Token<A> {
        Token::Edge {
            edge: self.id,
            generation: self.generation,
            conn,
            request,
        }
    }

    /// Whether a request of `tenant` for `partition` may be sent, and if so
    /// the slot to count it under in the partition's queue. It is refused if
    /// the tenant has its most waiting, if drops or unsubscribes of the
    /// tenant wait at the port for the partition and cannot all go first,
    /// if it would take the tenant past what it may hold of the port's share
    /// of the partition's queue, or the port past that share.
    fn admit(&mut self, partition: PartitionId, tenant: &SmallBytes) -> Result<u32, Refusal> {
        let retry = self.shared.cfg.engine.retry_after_ms;
        let ports = self.ports();
        if self.held_in[partition as usize] > 0
            && let Some(slot) = self.places.counted_under(partition, tenant, ports)
            && let Err(blocked) = self.send_held(partition, slot)
        {
            self.places.admit_tenant(tenant, retry)?;
            return Err(self.refuse_blocked(partition, blocked, !tenant.is_empty()));
        }
        let part = &self.shared.parts[partition as usize];
        self.places
            .admit(partition, tenant, ports, retry, || part.tx.taken())
    }

    /// Queues `request`, sent under `id`, the connection and its request id,
    /// for `partition`, once [`EdgePort::admit`] has given it `slot`, and
    /// counts it under `waiting` until its answer (see
    /// [`EdgePort::waiting`]).
    fn send(
        &mut self,
        id: (u64, u64),
        partition: PartitionId,
        slot: u32,
        waiting: Option<SmallBytes>,
        request: Request<A>,
    ) -> Result<(), Refusal> {
        #[cfg(feature = "latency-breakdown")]
        let stamped = match self.pending_stamps.take() {
            Some((conn, req, read, decode)) if conn == id.0 && req == id.1 => {
                let enqueue = stamp_now();
                self.me
                    .stamps
                    .insert(self.generation, id.0, id.1, read, decode, enqueue);
                true
            }
            _ => false,
        };
        match self.shared.enqueue(partition, request) {
            Ok(()) => {
                self.count_request_handoff(partition);
                self.outstanding += 1;
                if let Some(tenant) = waiting {
                    self.places.sent(id, false, tenant);
                }
                self.queued(partition, slot);
                Ok(())
            }
            Err((_, refusal)) => {
                #[cfg(feature = "latency-breakdown")]
                if stamped {
                    self.me.stamps.remove(self.generation, id.0, id.1);
                }
                self.places.unused(partition, slot);
                Err(refusal)
            }
        }
    }

    fn count_request_handoff(&self, partition: PartitionId) {
        if self.resident_partition != Some(partition) {
            self.me
                .path_counts
                .request_handoffs
                .fetch_add(1, Ordering::Relaxed);
            self.shared.parts[partition as usize]
                .path_counts
                .request_handoffs
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts a request just put in `partition`'s queue under `slot` until
    /// the partition takes it, and notes the partition to be woken.
    fn queued(&mut self, partition: PartitionId, slot: u32) {
        let mark = self.shared.parts[partition as usize].tx.pushed();
        self.places.queued_in(partition, mark, slot);
        self.touch(partition);
    }

    /// Notes that `partition` has been sent a request that it has to be
    /// woken for when the port is flushed.
    fn touch(&mut self, partition: PartitionId) {
        let noted = &mut self.in_touched[partition as usize];
        if !*noted {
            *noted = true;
            self.touched.push(partition);
        }
    }

    /// Wakes each partition that this port has sent a request to since it
    /// was last flushed, if it sleeps: one fence for all of the requests,
    /// then a look at each of those partitions.
    ///
    /// A request is queued when it is sent, and a partition that is awake
    /// takes it on its own, but one that sleeps is woken only here. The port
    /// flushes itself when [`poll`](Self::poll) finds nothing waiting, in
    /// [`sleep`](Self::sleep), and when it is dropped. An edge calls this at
    /// the end of each turn of its loop, so that requests do not wait while
    /// it works on, and before it waits for anything but its port (D265).
    pub fn flush(&mut self) {
        self.flush_inner(false);
    }

    fn flush_inner(&mut self, wake_self: bool) {
        if self.touched.is_empty() {
            return;
        }
        // A resident runs on its own partition's thread, so flushing sends to
        // its own partition never needs a fence or wake-up (and must not
        // self-wake when `EdgePort::sleep` runs after `IN_POLL` is published).
        if !wake_self
            && let [partition] = self.touched.as_slice()
            && self.resident_partition == Some(*partition)
        {
            let partition = *partition;
            self.touched.clear();
            self.in_touched[partition as usize] = false;
            return;
        }
        // Pairs with the fence a partition makes between saying that it
        // sleeps and looking at its queue: either it sees the requests, or
        // this sees that it sleeps.
        fence(Ordering::SeqCst);
        for partition in self.touched.drain(..) {
            self.in_touched[partition as usize] = false;
            if !wake_self && self.resident_partition == Some(partition) {
                continue;
            }
            if self.shared.parts[partition as usize].wake_if_sleeping() {
                self.me
                    .path_counts
                    .partition_wakeups
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Offers a command to the partition that owns its key.
    pub fn command(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
    ) -> Result<(), Refusal> {
        self.command_with(conn, request, from, idem, command, Some(Promise::Durable))
    }

    /// Offers a command with an optional requested `promise` (`None` leaves it
    /// to the partition's default promise resolution).
    pub fn command_with(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        self.command_inner(conn, request, from, idem, command, None, promise)
    }

    /// Offers a [`zr_engine::CausalCommand`], persisting its
    /// [`zr_wal::CausalEnvelope`] alongside the committed WAL record.
    pub fn command_causal(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        idem: Option<IdemKey>,
        causal: zr_engine::CausalCommand<A::Command>,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        self.command_inner(
            conn,
            request,
            from,
            idem,
            causal.command,
            Some(causal.envelope),
            promise,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn command_inner(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
        causal: Option<zr_wal::CausalEnvelope>,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let Origin {
            key,
            principal,
            tenant,
            admission,
        } = from;
        let partition = self.shared.route_local(&key)?;
        let slot = self.admit(partition, &tenant)?;
        if let Some(tables) = self.shared.parts[partition as usize].tables() {
            tables.hint(&*self.shared.app, &command, &key, &mut self.hints);
        }
        let waiting = self.waiting(&tenant);
        let message = Request::Command {
            to,
            key,
            principal,
            tenant,
            meta: CommandMeta::with_causal_and_admission(idem, promise, causal, admission),
            command,
        };
        self.send((conn, request), partition, slot, waiting, message)
    }

    /// Offers a query. With `after`, it is refused unless the partition has
    /// reached that position. Under
    /// [`Durability::Strict`](crate::Durability::Strict) that refusal waits,
    /// as an answer does, until what the partition decided before it is
    /// durable, so while a write is held its answer waits for it: it is no
    /// way to see whether a partition answers.
    pub fn query(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        after: Option<Lsn>,
        query: A::Query,
    ) -> Result<(), Refusal> {
        self.query_with(
            conn,
            request,
            from,
            after,
            None,
            query,
            Some(Promise::Durable),
        )
    }

    /// Offers a query with an optional incarnation for `after` and an optional
    /// read point (`promise`).
    #[allow(
        clippy::too_many_arguments,
        reason = "edge query identifiers plus optional barrier incarnation and read point"
    )]
    pub fn query_with(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: A::Query,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let Origin {
            key,
            principal,
            tenant,
            admission,
        } = from;
        let partition = self.shared.route_local(&key)?;
        let slot = self.admit(partition, &tenant)?;
        let waiting = self.waiting(&tenant);
        let message = Request::Query {
            to,
            key,
            principal,
            tenant,
            meta: QueryMeta::new_with_admission(after, after_incarnation, promise, admission),
            query,
        };
        self.send((conn, request), partition, slot, waiting, message)
    }

    /// Passes `payload` on to the subscribers of `key`, as
    /// [`EdgePort::signal_for`] does for no tenant.
    pub fn signal(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
        payload: Bytes,
    ) -> Result<(), Refusal> {
        self.signal_for(conn, request, SmallBytes::new(), key, payload)
    }

    /// Passes `payload` on to the subscribers of `key`, for `tenant`, the
    /// tenant the gateway's checks gave the request. The tenant is only
    /// counted, in the partition's queue (see
    /// [`RuntimeConfig::tenant_share`](crate::RuntimeConfig::tenant_share))
    /// and, with
    /// [`RuntimeConfig::tenant_in_flight`](crate::RuntimeConfig::tenant_in_flight),
    /// among the requests that wait for their answers; the partition is not
    /// told it.
    pub fn signal_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        key: impl Into<SmallBytes>,
        payload: Bytes,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.route_local(&key)?;
        let tenant = tenant.into();
        let slot = self.admit(partition, &tenant)?;
        let waiting = self.waiting(&tenant);
        let message = Request::Signal { to, key, payload };
        self.send((conn, request), partition, slot, waiting, message)
    }

    /// Subscribes the request to `key`. Items and notices for it come back
    /// under the same connection and request.
    ///
    /// This and the other subscribes without a caller ([`EdgePort::subscribe_after`],
    /// [`EdgePort::subscribe_for`], [`EdgePort::subscribe_with`]) are not put
    /// to [`App::admit`](zr_core::App::admit): they are for the embedding
    /// program's own use. A subscribe from the network goes through
    /// [`EdgePort::subscribe_as_with`], with an empty caller if no check named
    /// one, as the server's backend sends every one.
    pub fn subscribe(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.subscribe_for(conn, request, SmallBytes::new(), key, None)
    }

    /// Subscribes the request to `key` from after `after`, a
    /// [`Mark`](zr_core::Mark) (or [`Position`](zr_core::Position)) of the
    /// key's partition: the items published for the key since come first, read
    /// from the log, then the live ones, under the same connection and
    /// request. See [`Handle::subscribe_after`](crate::Handle::subscribe_after).
    pub fn subscribe_after(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
        after: impl Into<zr_core::Mark>,
    ) -> Result<(), Refusal> {
        self.subscribe_for(conn, request, SmallBytes::new(), key, Some(after.into()))
    }

    /// Subscribes the request to `key`, as [`EdgePort::subscribe`] does, or
    /// from after `after` as [`EdgePort::subscribe_after`] does, for
    /// `tenant`, the tenant the gateway's checks gave the request. The
    /// tenant is only counted, in the partition's queue (see
    /// [`RuntimeConfig::tenant_share`](crate::RuntimeConfig::tenant_share))
    /// and, with
    /// [`RuntimeConfig::tenant_in_flight`](crate::RuntimeConfig::tenant_in_flight),
    /// among the requests that wait for their answers; the port keeps it
    /// for the subscription's drop. The partition is not told it.
    pub fn subscribe_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        key: impl Into<SmallBytes>,
        after: Option<zr_core::Mark>,
    ) -> Result<(), Refusal> {
        self.subscribe_with(
            conn,
            request,
            tenant,
            key,
            after,
            None,
            Some(Promise::Durable),
        )
    }

    /// Subscribes the request to `key` with an optional incarnation for
    /// `after` and an optional read point (`promise`).
    #[allow(
        clippy::too_many_arguments,
        reason = "edge subscribe identifiers plus optional mark incarnation and read point"
    )]
    pub fn subscribe_with(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        key: impl Into<SmallBytes>,
        after: Option<zr_core::Mark>,
        after_incarnation: Option<u32>,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        self.subscribe_inner(
            conn,
            request,
            tenant.into(),
            key.into(),
            None,
            after,
            after_incarnation,
            promise,
        )
    }

    /// Subscribes the request to `key` as `caller`, checking
    /// [`App::admit`](zr_core::App::admit) on the partition thread in command
    /// order and recording `caller` for
    /// [`ApplyCtx::end_subscriptions_for`](zr_core::ApplyCtx::end_subscriptions_for).
    pub fn subscribe_as(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
        after: Option<zr_core::Mark>,
        caller: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.subscribe_as_with(
            conn,
            request,
            SmallBytes::new(),
            key,
            after,
            None,
            Some(Promise::Durable),
            caller,
        )
    }

    /// Subscribes the request to `key` as `caller`, with `tenant` accounting,
    /// an optional incarnation for `after`, and an optional read point
    /// (`promise`).
    #[allow(
        clippy::too_many_arguments,
        reason = "edge subscribe identifiers plus tenant, optional mark incarnation, read point, and caller"
    )]
    pub fn subscribe_as_with(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        key: impl Into<SmallBytes>,
        after: Option<zr_core::Mark>,
        after_incarnation: Option<u32>,
        promise: Option<Promise>,
        caller: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.subscribe_inner(
            conn,
            request,
            tenant.into(),
            key.into(),
            Some(caller.into()),
            after,
            after_incarnation,
            promise,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared subscribe queueing helper for anonymous and authenticated subscribes"
    )]
    fn subscribe_inner(
        &mut self,
        conn: u64,
        request: u64,
        tenant: SmallBytes,
        key: SmallBytes,
        caller: Option<SmallBytes>,
        after: Option<zr_core::Mark>,
        after_incarnation: Option<u32>,
        promise: Option<Promise>,
    ) -> Result<(), Refusal> {
        if after.is_none() && after_incarnation.is_some() {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "an incarnation of \"after\" requires an \"after\" mark",
            ));
        }
        self.room()?;
        let to = self.token(conn, request);
        let partition = self.shared.route_local(&key)?;
        let slot = self.admit(partition, &tenant)?;
        let waiting = self.waiting(&tenant);
        let message = Request::Subscribe {
            to,
            key,
            caller,
            after: after.map(Box::new),
            after_incarnation,
            promise,
        };
        self.send((conn, request), partition, slot, waiting, message)?;
        if slot != NO_TENANT {
            self.subscribed
                .insert((self.generation, conn, request), (tenant, false));
        }
        Ok(())
    }

    /// Asks `partition` to answer once `lsn` in `incarnation` is durable.
    pub fn wait_durable(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        partition: PartitionId,
        incarnation: Incarnation,
        lsn: Lsn,
    ) -> Result<(), Refusal> {
        if partition >= self.shared.cfg.partitions {
            return Err(Refusal::no_such_position());
        }
        self.room()?;
        let to = self.token(conn, request);
        let tenant = tenant.into();
        let slot = self.admit(partition, &tenant)?;
        let waiting = self.waiting(&tenant);
        let message = Request::WaitDurable {
            to,
            incarnation: incarnation.0,
            lsn,
        };
        self.send((conn, request), partition, slot, waiting, message)
    }

    /// Asks `partition` for closed incarnation boundaries strictly after
    /// `since` (or all closed incarnations when `since` is `None`).
    pub fn boundaries(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        partition: PartitionId,
        since: Option<u32>,
    ) -> Result<(), Refusal> {
        if partition >= self.shared.cfg.partitions {
            return Err(Refusal::no_such_position());
        }
        self.room()?;
        let to = self.token(conn, request);
        let tenant = tenant.into();
        let slot = self.admit(partition, &tenant)?;
        let waiting = self.waiting(&tenant);
        let message = Request::Boundaries { to, since };
        self.send((conn, request), partition, slot, waiting, message)
    }

    /// Ends the subscription that was made with this connection, request and
    /// key, for no tenant in particular, as [`EdgePort::unsubscribe_for`]
    /// does with an empty tenant. Answered with `Unsubscribed`.
    pub fn unsubscribe(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.unsubscribe_for(conn, request, SmallBytes::new(), key)
    }

    /// Ends the subscription that was made with this connection, request and
    /// key, for `tenant`, the tenant the gateway's checks gave the request,
    /// under which it takes its place in the partition's queue. When `tenant`
    /// is empty and this port still holds a recorded tenant for `(conn,
    /// request)`, that recorded tenant is used without removing the entry;
    /// a non-empty `tenant` is kept as given. Answered with `Unsubscribed`.
    ///
    /// It can only reduce work, so it is never refused at the port's share
    /// of the partition's queue, at what its tenant may hold of it or for
    /// the queue being full: it waits at the port as a drop does (see
    /// [`EdgePort::drop_subscription`]). It is refused only when the port
    /// has its most requests waiting for their answers
    /// ([`EdgePort::limit`]) or the partition's queue has closed.
    pub fn unsubscribe_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: impl Into<SmallBytes>,
        key: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.route_local(&key)?;
        let ports = self.ports();
        let tenant = tenant.into();
        let tenant = if tenant.is_empty() {
            self.subscribed
                .get(&(self.generation, conn, request))
                .map(|(recorded, _)| recorded.clone())
                .unwrap_or(tenant)
        } else {
            tenant
        };
        let slot = self.places.slot_to_hold(partition, &tenant, ports);
        #[cfg(feature = "latency-breakdown")]
        let stamped = match self.pending_stamps.take() {
            Some((c, r, read, decode)) if c == conn && r == request => {
                let enqueue = stamp_now();
                self.me
                    .stamps
                    .insert(self.generation, conn, request, read, decode, enqueue);
                true
            }
            _ => false,
        };
        let put = self.put(partition, slot, Request::Unsubscribe { to, key });
        #[cfg(feature = "latency-breakdown")]
        if put.is_err() && stamped {
            self.me.stamps.remove(self.generation, conn, request);
        }
        put?;
        self.outstanding += 1;
        Ok(())
    }

    /// Ends a subscription without an answer, for a connection that is gone.
    /// It takes its place in the partition's queue under the tenant the
    /// subscription was made for.
    ///
    /// It is never refused. Past the port's share of the partition's queue,
    /// past what its tenant may hold of it, or with the queue full, the port
    /// keeps it, behind any other drop or unsubscribe of its tenant that
    /// waits for the partition, and sends it once there is room: each time
    /// [`EdgePort::poll`] finds nothing waiting, and before any other
    /// request the port sends the partition for that tenant.
    /// [`EdgePort::undropped`] counts those kept. A drop for a partition
    /// whose queue has closed is let go, since the partition and its
    /// subscriptions are going away. Returns whether it was sent at once.
    pub fn drop_subscription(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> bool {
        self.drop_subscription_gen(self.generation, conn, request, key)
    }

    fn drop_subscription_gen(
        &mut self,
        generation: u16,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> bool {
        let tenant = if self.subscribed.is_empty() {
            SmallBytes::new()
        } else {
            let made = self.subscribed.remove(&(generation, conn, request));
            made.map(|(tenant, _)| tenant).unwrap_or_default()
        };
        let to = Token::Edge {
            edge: self.id,
            generation,
            conn,
            request,
        };
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        let ports = self.ports();
        let slot = self.places.slot_to_hold(partition, &tenant, ports);
        self.put(partition, slot, Request::Drop { to, key })
            .unwrap_or(false)
    }

    /// How many drops and unsubscribes wait at the port for room in their
    /// partition's queue. While there are any, poll again soon even if
    /// nothing arrives.
    pub fn undropped(&self) -> usize {
        self.held_count
    }

    /// Sends a drop or an unsubscribe, counted under `slot`, or keeps it at
    /// the port if it cannot go yet: if others of its tenant wait for the
    /// partition still, if it would take the port past its share of the
    /// partition's queue or its tenant past what it may hold there, or if
    /// the queue is full. Returns whether it was sent at once, or the
    /// refusal of a partition whose queue has closed, in which case it is
    /// let go.
    fn put(
        &mut self,
        partition: PartitionId,
        slot: u32,
        request: Request<A>,
    ) -> Result<bool, Refusal> {
        // The slot is kept for the tenant while the request is on its way,
        // though the marks let go meanwhile may leave it none.
        self.places.pin(partition, slot);
        let put = self.put_pinned(partition, slot, request);
        self.places.unpin(partition, slot);
        put
    }

    fn put_pinned(
        &mut self,
        partition: PartitionId,
        slot: u32,
        request: Request<A>,
    ) -> Result<bool, Refusal> {
        if self.send_held(partition, slot).is_ok() {
            let ports = self.ports();
            let part = &self.shared.parts[partition as usize];
            if self
                .places
                .room_for(partition, slot, ports, || part.tx.taken())
                .is_none()
            {
                match self.shared.enqueue(partition, request) {
                    Ok(()) => {
                        self.count_request_handoff(partition);
                        self.queued(partition, slot);
                        return Ok(true);
                    }
                    Err((request, refusal)) => {
                        if self.shared.parts[partition as usize].tx.is_closed() {
                            return Err(refusal);
                        }
                        self.hold(partition, slot, request);
                        return Ok(false);
                    }
                }
            }
        }
        self.hold(partition, slot, request);
        Ok(false)
    }

    /// Keeps a drop or an unsubscribe counted under `slot` at the port,
    /// behind any other of its tenant that waits for its partition.
    fn hold(&mut self, partition: PartitionId, slot: u32, request: Request<A>) {
        let held = &mut self.held[partition as usize];
        if held.len() <= slot as usize {
            held.resize_with(slot as usize + 1, VecDeque::new);
        }
        held[slot as usize].push_back(request);
        self.held_count += 1;
        self.held_in[partition as usize] += 1;
        self.places.pin(partition, slot);
    }

    /// Takes off the counts one drop or unsubscribe under `slot` that no
    /// longer waits at the port.
    fn unhold(&mut self, partition: PartitionId, slot: u32) {
        self.held_count -= 1;
        self.held_in[partition as usize] -= 1;
        self.places.unpin(partition, slot);
    }

    /// Sends what waits at the port for `partition` under `slot`, oldest
    /// first, while there is room for it, and says what stopped it if any
    /// is left. When the partition's queue has closed, a drop is let go,
    /// and an unsubscribe is answered here with the queue's refusal, as the
    /// partition answers what is in its queue when it closes: it was taken,
    /// and is owed its answer.
    fn send_held(&mut self, partition: PartitionId, slot: u32) -> Result<(), Blocked> {
        let at = partition as usize;
        if self.held[at]
            .get(slot as usize)
            .is_none_or(VecDeque::is_empty)
        {
            return Ok(());
        }
        let ports = self.ports();
        while let Some(request) = self.held[at][slot as usize].pop_front() {
            let part = &self.shared.parts[at];
            if let Some(bound) = self
                .places
                .room_for(partition, slot, ports, || part.tx.taken())
            {
                self.held[at][slot as usize].push_front(request);
                return Err(Blocked::At(bound));
            }
            match self.shared.enqueue(partition, request) {
                Ok(()) => {
                    self.count_request_handoff(partition);
                    self.queued(partition, slot);
                    self.unhold(partition, slot);
                }
                Err((request, refusal)) => {
                    if !self.shared.parts[at].tx.is_closed() {
                        self.held[at][slot as usize].push_front(request);
                        return Err(Blocked::Full);
                    }
                    self.unhold(partition, slot);
                    if let Request::Unsubscribe {
                        to:
                            Token::Edge {
                                generation,
                                conn,
                                request,
                                ..
                            },
                        ..
                    } = request
                    {
                        self.me.spill_gen(
                            generation,
                            EdgeEvent::Outcome {
                                conn,
                                request,
                                outcome: Outcome::Refused(refusal),
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends what waits at the port for every partition and tenant, as far
    /// as each has room.
    fn send_all_held(&mut self) {
        for partition in 0..self.held.len() {
            for slot in 0..self.held[partition].len() {
                if self.held_in[partition] == 0 {
                    break;
                }
                // What is left waits for the next try.
                let _ = self.send_held(partition as PartitionId, slot as u32);
            }
        }
    }

    /// The refusal of a request for `partition`, of a tenant if `named`,
    /// that cannot go before what waits at the port for that partition and
    /// tenant.
    fn refuse_blocked(&mut self, partition: PartitionId, blocked: Blocked, named: bool) -> Refusal {
        let retry = self.shared.cfg.engine.retry_after_ms;
        match blocked {
            Blocked::At(Bound::Share) => self.places.refuse_share(retry),
            Blocked::At(Bound::Tenant) => self.places.refuse_part(named, retry),
            Blocked::Full => {
                // Counted as the queue counts a request it has no room for.
                self.shared.parts[partition as usize]
                    .queue_refused
                    .fetch_add(1, Ordering::Relaxed);
                Refusal::overloaded(retry)
            }
        }
    }

    /// Stores `data` as a blob for no tenant in particular, as
    /// [`EdgePort::store_blob_for`] does with an empty tenant.
    pub fn store_blob(&mut self, conn: u64, request: u64, data: Bytes) -> Result<(), Refusal> {
        self.store_blob_for(conn, request, Bytes::new(), data)
    }

    /// Stores `data` as a blob for `tenant`, the tenant the gateway's
    /// checks gave the request. A store that keeps blobs apart by tenant
    /// names it in the tenant's space. Answered with
    /// [`EdgeEvent::BlobStored`]. A blob larger than
    /// [`RuntimeConfig::max_blob`](crate::RuntimeConfig::max_blob) is
    /// refused as too large before any bound is looked at.
    pub fn store_blob_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.refuse_too_large(data.len() as u64)?;
        self.room()?;
        let counted = self.admit_blob(&tenant)?;
        let place = self.blob_place(&tenant, data.len())?;
        let to = StoreTo::Edge {
            edge: self.id,
            generation: self.generation,
            conn,
            request,
        };
        self.queue_blob(
            BlobJob::Store {
                to,
                tenant,
                data,
                partition: None,
            },
            place,
        )?;
        self.blob_sent((conn, request), counted);
        Ok(())
    }

    /// Loads a blob for no tenant in particular, as
    /// [`EdgePort::load_blob_for`] does with an empty tenant.
    pub fn load_blob(&mut self, conn: u64, request: u64, blob: BlobRef) -> Result<(), Refusal> {
        self.load_blob_for(conn, request, Bytes::new(), blob)
    }

    /// Loads a blob for `tenant`. A store that keeps blobs apart by tenant
    /// answers another tenant's blob as it answers one that does not
    /// exist. Answered with [`EdgeEvent::Blob`]. A blob larger than
    /// [`RuntimeConfig::max_blob`](crate::RuntimeConfig::max_blob) is
    /// refused as too large before any bound is looked at.
    pub fn load_blob_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.refuse_too_large(blob.len)?;
        self.room()?;
        let counted = self.admit_blob(&tenant)?;
        let place = self.blob_place(&tenant, 0)?;
        let to = LoadTo::Edge {
            edge: self.id,
            generation: self.generation,
            conn,
            request,
        };
        self.queue_blob(
            BlobJob::Load {
                to,
                tenant,
                blob,
                partition: None,
            },
            place,
        )?;
        self.blob_sent((conn, request), counted);
        Ok(())
    }

    /// Queues `job`, let in by the port's places as `place` says, if the
    /// blob queue takes it: refused past the bytes that may wait, or past
    /// its tenant's part of them over every port, which counts as a refusal
    /// at a tenant's part.
    fn queue_blob(&mut self, job: BlobJob, place: Option<BlobPlace>) -> Result<(), Refusal> {
        let queued = self.shared.port_blob(job, self.places.carries_tenants);
        self.blob_queued(place, queued.is_ok());
        queued.map_err(|(_, refusal, at_part)| {
            if at_part {
                self.places.tenant_refused += 1;
            }
            refusal
        })
    }

    /// Refuses a blob of `len` bytes, to store or to load, that is larger
    /// than [`RuntimeConfig::max_blob`](crate::RuntimeConfig::max_blob), as
    /// too large: before any bound is looked at, since it can never be
    /// taken and must not be told to try again.
    fn refuse_too_large(&self, len: u64) -> Result<(), Refusal> {
        match &self.shared.blobs {
            Some(blobs) if len > blobs.max_blob => Err(too_large()),
            _ => Ok(()),
        }
    }

    /// Refuses a blob job for `tenant` if the tenant has its most waiting,
    /// and otherwise gives the tenant to count the job under.
    fn admit_blob(&mut self, tenant: &Bytes) -> Result<SmallBytes, Refusal> {
        if self.places.tenant_limit.is_none() || tenant.is_empty() {
            return Ok(SmallBytes::new());
        }
        let counted = SmallBytes::from(tenant.clone());
        let retry = self.shared.cfg.engine.retry_after_ms;
        self.places.admit_tenant(&counted, retry)?;
        Ok(counted)
    }

    /// Refuses a blob job of `tenant` that keeps `bytes` in memory while it
    /// waits past the port's share of the blob queue or the tenant's part
    /// of it, in places or in bytes ([`Places::admit_blob`]), and otherwise
    /// gives where and how to count it once it is queued.
    fn blob_place(&mut self, tenant: &Bytes, bytes: usize) -> Result<Option<BlobPlace>, Refusal> {
        let Some(blobs) = self.shared.blobs.as_ref() else {
            return Ok(None);
        };
        // The only port alive, while no tenant is seen, is held by the queue
        // alone before the embedding program sends a blob job, by the queue
        // less its reserve once the embedding program has used it with none
        // waiting, and by its share while any embedded blob job waits.
        let lone = if tenant.is_empty()
            && !self.places.carries_tenants
            && self.shared.live_ports() < 2
            && !blobs.carries_tenants()
        {
            match blobs.embedded_state() {
                EmbeddedBlobs::Never => LoneBlob::Queue,
                EmbeddedBlobs::Idle => LoneBlob::Reserved,
                EmbeddedBlobs::Waiting => LoneBlob::Share,
            }
        } else {
            LoneBlob::Share
        };
        let tenant = SmallBytes::from(tenant.clone());
        let retry = self.shared.cfg.engine.retry_after_ms;
        let ports = self.ports();
        self.places
            .admit_blob(&tenant, bytes, ports, lone, retry, || blobs.tx.taken())
    }

    /// Counts a blob job in the blob queue as `place` says, if it was
    /// `queued`, and otherwise lists a slot taken for it as idle.
    fn blob_queued(&mut self, place: Option<BlobPlace>, queued: bool) {
        let (Some(place), Some(blobs)) = (place, self.shared.blobs.as_ref()) else {
            return;
        };
        if queued {
            self.places.blob_queued(place, blobs.tx.pushed());
        } else {
            self.places.unused(place.at, place.slot);
        }
    }

    /// Counts a blob job that was queued under `id`.
    fn blob_sent(&mut self, id: (u64, u64), tenant: SmallBytes) {
        self.outstanding += 1;
        self.places.sent(id, true, tenant);
    }

    /// The next event, if one is waiting. When none is, the drops and
    /// unsubscribes that wait at the port are sent as far as there is room,
    /// and the port is flushed: a caller that polls until its answers come
    /// wakes the partitions it sent to.
    pub fn poll(&mut self) -> Option<EdgeEvent<A>> {
        self.poll_released().map(|(event, _)| event)
    }

    /// The next event together with its partition incarnation and durability
    /// release metadata, if one is waiting.
    pub fn poll_released(&mut self) -> Option<(EdgeEvent<A>, Option<EdgeRelease>)> {
        #[cfg(feature = "latency-breakdown")]
        {
            self.poll_released_stamped()
                .map(|(event, released, _)| (event, released))
        }
        #[cfg(not(feature = "latency-breakdown"))]
        {
            let item = self.next_event();
            if item.is_none() {
                if self.held_count > 0 {
                    self.send_all_held();
                }
                self.flush();
            }
            item
        }
    }

    /// The next event together with its partition incarnation, durability
    /// release metadata, and per-request monotonic timestamps, if one is
    /// waiting.
    #[cfg(feature = "latency-breakdown")]
    pub fn poll_released_stamped(
        &mut self,
    ) -> Option<(EdgeEvent<A>, Option<EdgeRelease>, Option<RequestStamps>)> {
        let item = self.next_event();
        if item.is_none() {
            if self.held_count > 0 {
                self.send_all_held();
            }
            self.flush();
        }
        item
    }

    fn next_event(&mut self) -> Option<PolledEvent<A>> {
        loop {
            let (event, released, generation) = match self.rx.pop() {
                Some(item) => item,
                None => {
                    if !self.me.has_spilled.load(Ordering::SeqCst) {
                        return None;
                    }
                    let mut spilled = self
                        .me
                        .spilled
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let item = spilled.pop_front();
                    if spilled.is_empty() {
                        self.me.has_spilled.store(false, Ordering::SeqCst);
                    }
                    item?
                }
            };
            #[cfg(feature = "latency-breakdown")]
            let stamps = if event.is_answer()
                && let EdgeEvent::Outcome { conn, request, .. } = &event
            {
                self.me
                    .stamps
                    .take_dequeue_edge(generation, *conn, *request, stamp_now())
            } else {
                None
            };
            if event.is_answer() {
                self.outstanding = self.outstanding.saturating_sub(1);
                let blob = !matches!(event, EdgeEvent::Outcome { .. });
                self.places.answered(event.target(), blob);
            }
            // A subscription made under a tenant forgets it once it has ended.
            if !self.subscribed.is_empty()
                && let EdgeEvent::Outcome {
                    conn,
                    request,
                    outcome,
                } = &event
            {
                self.subscription_answered((generation, *conn, *request), outcome);
            }
            if generation != self.generation {
                // Stale event from an earlier lending of this reusable resident
                // port: drop it after updating port accounting, and send a
                // targeted `Request::Drop` for any stale subscription push so
                // orphaned subscriptions from the retiring resident are cleaned
                // up without affecting the current generation.
                if let EdgeEvent::Outcome {
                    conn,
                    request,
                    outcome: Outcome::Push { key, .. },
                } = event
                {
                    let _ = self.drop_subscription_gen(generation, conn, request, key);
                }
                continue;
            }
            #[cfg(feature = "latency-breakdown")]
            return Some((event, released, stamps));
            #[cfg(not(feature = "latency-breakdown"))]
            return Some((event, released));
        }
    }

    /// Notes what `outcome` says of the subscription made under a tenant
    /// with the ids `ids`, if there is one: that the partition has taken
    /// it, or that it has ended (see the port's `subscribed`).
    fn subscription_answered(&mut self, ids: (u16, u64, u64), outcome: &Outcome<A>) {
        match outcome {
            Outcome::Subscribed { .. } => {
                if let Some((_, taken)) = self.subscribed.get_mut(&ids) {
                    *taken = true;
                }
            }
            Outcome::Refused(_) => {
                if self.subscribed.get(&ids).is_some_and(|(_, taken)| !taken) {
                    self.subscribed.remove(&ids);
                }
            }
            Outcome::Unsubscribed | Outcome::Lagged { .. } | Outcome::Ended { .. } => {
                self.subscribed.remove(&ids);
            }
            _ => {}
        }
    }

    /// Says that the edge is about to sleep in its poller, after flushing
    /// the port.
    ///
    /// Returns false if something arrived in the meantime, in which case the
    /// edge must not sleep. After a `true`, a partition that queues
    /// something calls the port's [`Notify`]. Call [`EdgePort::awake`] after
    /// the sleep.
    pub fn sleep(&mut self) -> bool {
        self.flush();
        self.me.sleeping.store(true, Ordering::SeqCst);
        // Pairs with the fence in `EdgeShared::wake`.
        fence(Ordering::SeqCst);
        if !self.rx.is_empty() || self.me.has_spilled.load(Ordering::SeqCst) {
            self.me.sleeping.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Says that the edge is running again.
    pub fn awake(&self) {
        self.me.sleeping.store(false, Ordering::SeqCst);
    }
}

impl<A: App> Drop for EdgePort<A> {
    fn drop(&mut self) {
        if self.in_pool {
            self.me.closed.store(true, Ordering::SeqCst);
            return;
        }
        // What was sent last is carried out, though nobody takes the answer.
        self.flush_inner(true);
        self.me.closed.store(true, Ordering::SeqCst);
        self.shared.port_gone();
        if let Some(partition) = self.resident_partition {
            self.shared.parts[partition as usize].mark_resident_port_lost();
        }
    }
}

pub(crate) fn no_blobs() -> Refusal {
    Refusal::new(RefusalCode::Unsupported, "no blob store is configured")
}

/// The share of each partition's queue that each source of requests, a port
/// or the embedding program, is given once the runtime has made `ports`
/// ports: `fixed`, the share set in the configuration, if one is, and
/// otherwise the default for at most `max_ports` ports. A share above the
/// queue, of `queue` places, counts as the queue.
pub(crate) fn share_for(queue: usize, max_ports: usize, fixed: Option<usize>, ports: u32) -> usize {
    match fixed {
        Some(share) => share.min(queue),
        None => default_share(queue, (ports as usize).min(max_ports)),
    }
}

/// How a port's places in the blob queue are bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoneBlob {
    /// Only live port, no tenant seen, and the embedding program has never
    /// used the blob queue: the full queue alone refuses jobs.
    Queue,
    /// Only live port, no tenant seen, and the embedding program has used the
    /// blob queue before with none waiting now: queue less its reserve.
    Reserved,
    /// Standard per-port share (another port is alive, a tenant has been
    /// seen, or a blob job of the embedding program's is waiting).
    Share,
}

/// The places of a blob queue of `queue` places available to a lone port
/// carrying no tenants after the embedding program has used the queue and
/// while none of its blob jobs is waiting: the queue less a reserve of an
/// eighth (at least one place), so the embedding program's next job enters.
/// A queue of one place cannot hold a reserve and still admit a port job.
fn lone_blob_share(queue: usize) -> usize {
    if queue < 2 {
        usize::MAX
    } else {
        queue - (queue / 8).max(1)
    }
}

/// The share of each partition's queue that one port is given when none is
/// set: an even part of the queue after an eighth of it is kept back, with
/// the embedding program's own calls counted as one more port, and at least
/// one.
fn default_share(queue: usize, ports: usize) -> usize {
    let reserve = queue / 8;
    ((queue - reserve) / (ports + 1)).max(1)
}

/// The most places a queue may have whose marks a port keeps: a partition's
/// queue or the blob queue. A queue holds at most this many (its size
/// rounded up to a power of two), so a mark that is [`OUT_BEHIND`] or more
/// behind a newer mark of the same queue is out of it, and the marks kept
/// are counted in 32 bits ([`Marks`]).
pub(crate) const MAX_QUEUE: usize = 1 << 30;

/// How far behind a newer mark of its queue a mark is out of it, whatever
/// has been read of the queue's count: twice the most a queue holds.
const OUT_BEHIND: u64 = 2 * MAX_QUEUE as u64;

/// What keeps the drops and unsubscribes that wait at a port for a
/// partition from going.
enum Blocked {
    /// They would take the port past its share of the partition's queue,
    /// or their tenant past what it may hold there.
    At(Bound),
    /// The partition's queue is full.
    Full,
}

/// The tenants of the requests that wait for their answers under one
/// connection and request id.
enum Waiting {
    /// One, as is usual.
    One(SmallBytes),
    /// More than one: the connection sent another request under the id
    /// before the first was answered. While they were all counted under one
    /// tenant, an answer gives back one; once one differs, they are given
    /// back when the last of them is answered.
    Many {
        /// The tenant each was counted under.
        tenants: Vec<SmallBytes>,
        /// How many of them have been answered, once they differ.
        answered: usize,
    },
}

/// One of a port's requests that may still be in a partition's queue, in
/// eight bytes.
#[derive(Clone, Copy)]
struct TenantMark {
    /// How many requests the queue had been given just after this one went
    /// in, counted from the base of the port's marks there
    /// ([`Marks::base`]): it is out of the queue once the partition has
    /// taken as many.
    at: u32,
    /// The slot of the tenant it is counted under in that partition
    /// ([`Slots`]): [`NO_TENANT`] for one counted under none.
    slot: u32,
}

/// A port's marks in one queue, oldest first, and how many of them are
/// counted under a tenant's slot. A queue's counts are its 64-bit positions
/// on every target ([`mpsc::Sender::pushed`]),
/// compared by their wrapping difference; a mark keeps its count less the
/// base, in 32 bits, and a count the
/// queue has reached is compared with it by its difference from the base,
/// so that a mark left far behind, by a port that has sent nothing for a
/// long while, is still seen to be out.
struct Marks {
    /// The count the marks' counts are taken from. It moves up only when a
    /// mark comes whose count from it would not fit in 32 bits
    /// ([`Places::rebase`]).
    base: u64,
    /// The marks, their counts never going down from one to the next.
    marks: VecDeque<TenantMark>,
    /// How many of them are counted under a tenant's slot: the others are
    /// [`NO_TENANT`]'s, whose count is kept so and nowhere else.
    named: usize,
}

impl Marks {
    fn new() -> Marks {
        Marks {
            base: 0,
            marks: VecDeque::new(),
            named: 0,
        }
    }

    /// How many marks are kept.
    fn len(&self) -> usize {
        self.marks.len()
    }

    /// The count, from the base, up to which the marks are out of the
    /// queue once it has had `taken` taken from it: `None` if none is,
    /// with `taken` before the base, and `u32::MAX` if all are.
    fn out_to(&self, taken: u64) -> Option<u32> {
        let from_base = taken.wrapping_sub(self.base);
        if (from_base as i64) < 0 {
            return None;
        }
        Some(u32::try_from(from_base).unwrap_or(u32::MAX))
    }

    /// How many of the oldest marks are out of the queue up to `out`
    /// ([`Marks::out_to`]).
    fn out(&self, out: Option<u32>) -> usize {
        out.map_or(0, |out| self.marks.partition_point(|mark| mark.at <= out))
    }
}

/// The slot of the requests counted under no tenant, in every partition.
/// It is never given to a tenant.
const NO_TENANT: u32 = 0;

/// No slot: what [`Slots::last`] holds when it knows none.
const NO_SLOT: u32 = u32::MAX;

/// The bound a request would pass in a partition's queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// The port's share.
    Share,
    /// What its tenant may hold.
    Tenant,
}

/// What a bound in a queue counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Measure {
    /// Places: one for each request or blob job.
    Places,
    /// The bytes of the blobs that wait in the blob queue.
    Bytes,
}

/// The rule that holds a port's jobs in a queue, in places and in the bytes
/// of the blobs that wait alike. A job that counts for `weight` (one place,
/// or its bytes) passes the port's share if the port's `total` and it would
/// be more than `share`. With `part` the most one tenant may hold (`None` if
/// the share alone bounds a tenant), it passes what its tenant may hold if
/// the tenant's `mine` and it would be more than the part, or if the tenant
/// would then hold more than half of what the port's other jobs leave of
/// the share: 2 (mine + weight) > share - (total - mine), that is
/// mine + total + 2 weight > share. The callers keep the sums within a
/// `usize`.
fn over(
    total: usize,
    mine: usize,
    weight: usize,
    share: usize,
    part: Option<usize>,
) -> Option<Bound> {
    if total + weight > share {
        return Some(Bound::Share);
    }
    let part = part?;
    (mine + weight > part || mine + total + 2 * weight > share).then_some(Bound::Tenant)
}

/// A blob job as the bytes of the blob queue count it ([`BlobBytes`]).
#[derive(Debug, Clone, Copy)]
struct Weight {
    /// The bytes it counts for: its own, or the most one tenant may hold if
    /// it has more, so that a blob of any size up to the largest can be
    /// taken while nothing else of the port's waits.
    bytes: usize,
    /// The port's share of the bytes that may wait in the blob queue.
    share: usize,
    /// The most of them one tenant may hold: half the share, which one
    /// tenant alone may hold under the rule ([`over`]), or `None` with a
    /// share below two bytes.
    part: Option<usize>,
}

/// Where and how a blob job that [`Places::admit_blob`] lets in is counted
/// once it is queued.
#[derive(Debug, Clone, Copy)]
struct BlobPlace {
    /// Where the blob queue is counted, after the partitions.
    at: PartitionId,
    /// The slot it is counted under.
    slot: u32,
    /// The bytes it counts for ([`Weight::bytes`]): none for a load.
    bytes: usize,
}

/// The bytes of a port's blob jobs that may still wait in the blob queue,
/// counted beside the port's marks there, by mark and by slot, so that
/// they are held by the rule that holds the places ([`over`]).
struct BlobBytes {
    /// The most bytes that may wait in the blob queue, from every port: a
    /// blob of the largest size for each worker.
    bound: usize,
    /// For each of the port's marks in the blob queue, oldest first, the
    /// slot it is counted under and the bytes it counts for.
    marks: VecDeque<(u32, usize)>,
    /// The bytes all of them count for.
    total: usize,
    /// The bytes counted under each slot of the blob queue.
    by_slot: Vec<usize>,
}

impl BlobBytes {
    /// With `bound` the most bytes that may wait. A bound past a quarter of
    /// what a `usize` holds counts as that quarter, so that the rule's sums
    /// cannot overflow: a share is at most the bound, a port's count at
    /// most a share it had, and a weight at most half a share.
    fn new(bound: u64) -> BlobBytes {
        BlobBytes {
            bound: usize::try_from(bound)
                .unwrap_or(usize::MAX)
                .min(usize::MAX / 4),
            marks: VecDeque::new(),
            total: 0,
            by_slot: Vec::new(),
        }
    }

    /// How a blob job that keeps `bytes` in memory while it waits counts
    /// when the runtime has made `ports` ports, at most `max_ports`: the
    /// port's share is worked out from the bound as its share of a
    /// partition's queue is by default.
    fn weigh(&self, bytes: usize, ports: u32, max_ports: usize) -> Weight {
        let share = share_for(self.bound, max_ports, None, ports);
        let part = (share >= 2).then_some(share / 2);
        Weight {
            bytes: bytes.min(part.unwrap_or(share)),
            share,
            part,
        }
    }

    /// The bytes counted under `slot`: none for no slot.
    fn of(&self, slot: Option<u32>) -> usize {
        slot.and_then(|slot| self.by_slot.get(slot as usize))
            .copied()
            .unwrap_or(0)
    }

    /// Counts `bytes` under `slot` for a mark just put in the queue.
    fn queued(&mut self, slot: u32, bytes: usize) {
        self.marks.push_back((slot, bytes));
        self.total += bytes;
        let at = slot as usize;
        if self.by_slot.len() <= at {
            self.by_slot.resize(at + 1, 0);
        }
        self.by_slot[at] += bytes;
    }

    /// Lets go of the bytes of the oldest `marks` marks, which the port has
    /// just let go.
    fn let_go(&mut self, marks: usize) {
        debug_assert!(marks <= self.marks.len());
        let marks = marks.min(self.marks.len());
        for (slot, bytes) in self.marks.drain(..marks) {
            self.total -= bytes;
            self.by_slot[slot as usize] -= bytes;
        }
    }
}

/// One tenant as a port counts its requests in one partition's queue.
struct Counted {
    /// The tenant, kept from when it took the slot until another tenant
    /// takes it, idle ([`Slots`]).
    tenant: SmallBytes,
    /// How many of the port's marks in the queue are this tenant's: none
    /// kept here for [`NO_TENANT`], whose marks are those not counted under
    /// a tenant ([`Marks::named`]).
    in_queue: usize,
    /// How many of the tenant's drops and unsubscribes wait at the port for
    /// the partition, or are on their way to its queue.
    held: usize,
    /// Whether the slot is on the list of those to be given again
    /// ([`Slots::free`]), so that it is put there once.
    listed: bool,
}

impl Counted {
    /// Whether nothing is counted under the slot: its tenant, whose name it
    /// keeps, has no mark in the queue and nothing held at the port.
    fn idle(&self) -> bool {
        self.in_queue == 0 && self.held == 0
    }
}

/// The tenants a port counts in one partition's queue, each in a slot of
/// its own, so that a mark keeps the slot's number and not the tenant, and
/// gives its place back by that number. A tenant takes a slot when its first
/// request is counted, which is the only time its name is copied. When it
/// has no mark left in the queue and nothing held at the port, its slot is
/// idle: it keeps the tenant and is listed to be given again, and the
/// tenant's next request finds it as it is, with no copy of its name and
/// nothing taken off or put in the map of slots by tenant. Only a tenant
/// with no slot takes an idle one from another, so there are never more
/// slots than the most tenants counted at once.
struct Slots {
    /// The slots, the first of them [`NO_TENANT`]'s.
    counted: Vec<Counted>,
    /// The idle slots, to be given again, each listed once: one whose
    /// tenant has since counted under it again is passed over when it comes
    /// off the list, and listed again when it is idle again.
    free: Vec<u32>,
    /// The slot last found for a tenant, or [`NO_SLOT`]: the next request
    /// is most often the same tenant's, and is found by comparing its name
    /// with the slot's, with no hash.
    last: u32,
}

impl Slots {
    fn new() -> Slots {
        Slots {
            counted: vec![Counted {
                tenant: SmallBytes::new(),
                in_queue: 0,
                held: 0,
                listed: false,
            }],
            free: Vec::new(),
            last: NO_SLOT,
        }
    }
}

/// What a port counts of its requests (see the module's documentation).
struct Places {
    /// The size of a partition's queue.
    queue: usize,
    /// The most ports the runtime can make.
    max_ports: usize,
    /// The share set in the configuration, if one is.
    fixed: Option<usize>,
    /// The share as last worked out, and the number of ports it was worked
    /// out for.
    share: usize,
    share_ports: u32,
    /// A tenant's part of the share as last worked out ([`Places::part`]),
    /// worked out with it, so that a request reads it with no arithmetic.
    part: Option<usize>,
    /// For each partition, a mark for each of this port's requests that may
    /// still be in its queue, oldest first, with the slot of the tenant it
    /// is counted under.
    in_queue: Box<[Marks]>,
    /// The bound on one tenant's requests in a partition's queue set in the
    /// configuration, if one is.
    tenant_share: Option<usize>,
    /// Whether the port has let a request in under a tenant, from when on
    /// the requests that name none are held as a tenant is. Until then a
    /// port whose requests name no tenant has its whole share for them.
    carries_tenants: bool,
    /// For each partition, the tenants counted in its queue, by slot.
    slots: Box<[Slots]>,
    /// For each partition, the slot of each tenant that has one there, idle
    /// or not ([`Slots`]). A tenant is taken off when another takes its idle
    /// slot, so there are never more tenants here than slots.
    in_queue_by_tenant: Box<[HashMap<SmallBytes, u32>]>,
    /// Where the blob queue is counted, after the partitions, and its size,
    /// when the runtime has one.
    blob_queue: Option<(PartitionId, usize)>,
    /// The bytes of the port's blob jobs that may still wait in the blob
    /// queue.
    blob_bytes: BlobBytes,
    /// The most requests of one tenant that may wait for their answers, if
    /// tenants are counted.
    tenant_limit: Option<usize>,
    /// For each tenant with requests waiting, how many.
    tenants: HashMap<SmallBytes, usize>,
    /// The tenant each request sent to a partition was counted under, kept
    /// only while tenants are counted and until its answer comes. Request
    /// ids are the client's choice, so the map hashes them with a random
    /// key.
    waiting: HashMap<(u64, u64), Waiting>,
    /// The same for blob jobs, kept apart since their answers come as a
    /// different event.
    blobs: HashMap<(u64, u64), Waiting>,
    share_refused: u64,
    tenant_refused: u64,
}

impl Places {
    fn new(
        partitions: usize,
        queue: usize,
        max_ports: usize,
        fixed: Option<usize>,
        tenant_limit: Option<usize>,
    ) -> Places {
        assert!(
            queue <= MAX_QUEUE,
            "a queue of more than 2^30 places, whose marks would not be counted right"
        );
        Places {
            queue,
            max_ports,
            // A share above the queue could never be reached, so the marks
            // of requests taken would never be let go.
            fixed: fixed.map(|share| share.min(queue)),
            share: default_share(queue, 1),
            share_ports: 1,
            part: None,
            in_queue: (0..partitions).map(|_| Marks::new()).collect(),
            tenant_share: None,
            carries_tenants: false,
            slots: (0..partitions).map(|_| Slots::new()).collect(),
            in_queue_by_tenant: (0..partitions).map(|_| HashMap::new()).collect(),
            blob_queue: None,
            blob_bytes: BlobBytes::new(0),
            tenant_limit,
            tenants: HashMap::new(),
            waiting: HashMap::new(),
            blobs: HashMap::new(),
            share_refused: 0,
            tenant_refused: 0,
        }
        .with_tenant_share(None)
    }

    /// The same, with `tenant_share` as the bound set on one tenant's
    /// requests in a partition's queue, if one is (see [`Places::part`]).
    fn with_tenant_share(mut self, tenant_share: Option<usize>) -> Places {
        self.tenant_share = tenant_share;
        self.part = self.part(self.last_share());
        self
    }

    /// The same, with a blob queue of `size` jobs and `bytes` bytes counted
    /// after the partitions, if the runtime has one.
    fn with_blob_queue(mut self, queue: Option<(usize, u64)>) -> Places {
        let Some((size, bytes)) = queue else {
            return self;
        };
        assert!(
            size <= MAX_QUEUE,
            "a queue of more than 2^30 places, whose marks would not be counted right"
        );
        let at = self.in_queue.len();
        fn grown<T>(queues: Box<[T]>, more: T) -> Box<[T]> {
            let mut queues = queues.into_vec();
            queues.push(more);
            queues.into_boxed_slice()
        }
        self.in_queue = grown(std::mem::take(&mut self.in_queue), Marks::new());
        self.slots = grown(std::mem::take(&mut self.slots), Slots::new());
        self.in_queue_by_tenant =
            grown(std::mem::take(&mut self.in_queue_by_tenant), HashMap::new());
        self.blob_queue = Some((at as PartitionId, size));
        self.blob_bytes = BlobBytes::new(bytes);
        self
    }

    /// The share of each partition's queue when the runtime has made
    /// `ports` ports.
    fn share_for(&self, ports: u32) -> usize {
        share_for(self.queue, self.max_ports, self.fixed, ports)
    }

    /// The share and a tenant's part of it ([`Places::part`]), both worked
    /// out again only when the number of ports has changed.
    #[inline]
    fn share_and_part(&mut self, ports: u32) -> (usize, Option<usize>) {
        if self.fixed.is_none() && ports != self.share_ports {
            self.share_ports = ports;
            self.share = self.share_for(ports);
            self.part = self.part(self.share);
        }
        (self.last_share(), self.part)
    }

    /// The share as last worked out.
    fn last_share(&self) -> usize {
        self.fixed.unwrap_or(self.share)
    }

    /// The most of one tenant's requests that the port may have in a
    /// partition's queue, with `share` its share: half the share, which one
    /// tenant alone may hold under the rule that it holds at most half of
    /// what the others leave, or the part set if that is less. `None` if
    /// the share alone bounds a tenant: with a part set at or above the
    /// share, or a share below two, where the rule would leave a tenant no
    /// place.
    fn part(&self, share: usize) -> Option<usize> {
        if share < 2 {
            return None;
        }
        match self.tenant_share {
            Some(part) if part >= share => None,
            Some(part) => Some(part.min(share / 2)),
            None => Some(share / 2),
        }
    }

    /// Whether the port counts the tenants of its requests: in the queue,
    /// while a tenant's part is less than the share as last worked out, or
    /// while they wait for their answers.
    #[cfg(test)]
    fn counts_tenants(&self) -> bool {
        self.tenant_limit.is_some() || self.part(self.last_share()).is_some()
    }

    /// How many of the marks in `partition`'s queue are `tenant`'s.
    #[cfg(test)]
    fn in_queue_of(&self, partition: PartitionId, tenant: &SmallBytes) -> usize {
        match self.in_queue_by_tenant[partition as usize].get(tenant.as_slice()) {
            Some(&slot) => self.slots[partition as usize].counted[slot as usize].in_queue,
            None => 0,
        }
    }

    /// The slot of `tenant` in `partition`, if it has one: the one last
    /// found if the names match, with no hash, and otherwise the one the
    /// map holds, which is then the one last found.
    fn slot_of(&mut self, partition: PartitionId, tenant: &SmallBytes) -> Option<u32> {
        let slots = &mut self.slots[partition as usize];
        if slots.last != NO_SLOT && slots.counted[slots.last as usize].tenant == *tenant {
            return Some(slots.last);
        }
        let slot = *self.in_queue_by_tenant[partition as usize].get(tenant.as_slice())?;
        slots.last = slot;
        Some(slot)
    }

    /// The slot to count a request of `tenant` for `partition` under:
    /// [`NO_TENANT`] if it names none or tenants are not counted in the
    /// queue under `part`, and otherwise the tenant's, which it takes if it
    /// has none yet.
    #[cfg(test)]
    fn slot_for(
        &mut self,
        partition: PartitionId,
        tenant: &SmallBytes,
        part: Option<usize>,
    ) -> u32 {
        if tenant.is_empty() || part.is_none() {
            return NO_TENANT;
        }
        match self.slot_of(partition, tenant) {
            Some(slot) => slot,
            None => self.take_slot(partition, tenant),
        }
    }

    /// Gives `tenant`, which has none, a slot in `partition`: the idle one
    /// listed last, taken from its tenant, or a new one. Its name is copied
    /// here only, for the slot and for the map that finds it.
    fn take_slot(&mut self, partition: PartitionId, tenant: &SmallBytes) -> u32 {
        let at = partition as usize;
        let slots = &mut self.slots[at];
        let by_tenant = &mut self.in_queue_by_tenant[at];
        let mut slot = None;
        while let Some(listed) = slots.free.pop() {
            let counted = &mut slots.counted[listed as usize];
            counted.listed = false;
            if counted.idle() {
                let before = std::mem::replace(&mut counted.tenant, tenant.clone());
                by_tenant.remove(before.as_slice());
                slot = Some(listed);
                break;
            }
        }
        let slot = slot.unwrap_or_else(|| {
            slots.counted.push(Counted {
                tenant: tenant.clone(),
                in_queue: 0,
                held: 0,
                listed: false,
            });
            (slots.counted.len() - 1) as u32
        });
        slots.last = slot;
        by_tenant.insert(tenant.clone(), slot);
        slot
    }

    /// Lists `slot` of `partition` to be given again if it is idle, as a
    /// slot that was taken for a request that did not go in is. It keeps
    /// its tenant, which finds it as it is until another tenant takes it.
    fn unused(&mut self, partition: PartitionId, slot: u32) {
        let slots = &mut self.slots[partition as usize];
        let counted = &mut slots.counted[slot as usize];
        if slot == NO_TENANT || !counted.idle() || counted.listed {
            return;
        }
        counted.listed = true;
        slots.free.push(slot);
    }

    /// The slot the requests of `tenant` for `partition` are counted under,
    /// if it has one: [`NO_TENANT`] for requests that name none, or while
    /// the share alone bounds a tenant, and otherwise the tenant's own once
    /// it has taken one.
    fn counted_under(
        &mut self,
        partition: PartitionId,
        tenant: &SmallBytes,
        ports: u32,
    ) -> Option<u32> {
        let (_, part) = self.share_and_part(ports);
        if tenant.is_empty() || part.is_none() {
            return Some(NO_TENANT);
        }
        self.slot_of(partition, tenant)
    }

    /// The slot to count a drop or an unsubscribe of `tenant` for
    /// `partition` under, taken for the tenant if it has none, since those
    /// are never refused.
    fn slot_to_hold(&mut self, partition: PartitionId, tenant: &SmallBytes, ports: u32) -> u32 {
        match self.counted_under(partition, tenant, ports) {
            Some(slot) => slot,
            None => self.take_slot(partition, tenant),
        }
    }

    /// Keeps `slot` of `partition` for its tenant while a drop or an
    /// unsubscribe counted under it waits at the port or is on its way.
    fn pin(&mut self, partition: PartitionId, slot: u32) {
        self.slots[partition as usize].counted[slot as usize].held += 1;
    }

    /// Undoes one [`Places::pin`], and gives the slot up if nothing is left
    /// under it.
    fn unpin(&mut self, partition: PartitionId, slot: u32) {
        self.slots[partition as usize].counted[slot as usize].held -= 1;
        self.unused(partition, slot);
    }

    /// Whether a request counted under `tenant` may be sent; refused as
    /// overloaded if the tenant has its most waiting, with `retry_after_ms`
    /// as its hint.
    fn admit_tenant(&mut self, tenant: &SmallBytes, retry_after_ms: u32) -> Result<(), Refusal> {
        if let Some(limit) = self.tenant_limit
            && !tenant.is_empty()
            && self
                .tenants
                .get(tenant.as_slice())
                .is_some_and(|waiting| *waiting >= limit)
        {
            self.tenant_refused += 1;
            let mut refusal = Refusal::overloaded(retry_after_ms);
            refusal.detail = format!(
                "the tenant has {limit} requests waiting on this edge, the most one edge takes for one tenant"
            );
            return Err(refusal);
        }
        Ok(())
    }

    /// Whether a request for `partition` counted under `tenant` may be
    /// sent: refused as overloaded if the tenant has its most waiting, or
    /// at the port's share or the tenant's part of it ([`Places::place`]).
    /// If it may, gives the slot to count it under once it is queued, taken
    /// for the tenant if it had none: see [`Places::unused`] for one that is
    /// not queued after all.
    fn admit(
        &mut self,
        partition: PartitionId,
        tenant: &SmallBytes,
        ports: u32,
        retry_after_ms: u32,
        taken: impl FnOnce() -> u64,
    ) -> Result<u32, Refusal> {
        let (share, part) = self.share_and_part(ports);
        if tenant.is_empty() && !self.carries_tenants {
            // A request that names no tenant, on a port that has carried
            // none: the share alone holds it, as it held every request
            // before tenants were counted, and nothing else is looked at.
            if self.in_queue[partition as usize].len() >= share {
                self.let_go(partition, taken());
                if self.in_queue[partition as usize].len() >= share {
                    return Err(self.refuse_share(retry_after_ms));
                }
            }
            return Ok(NO_TENANT);
        }
        self.admit_tenant(tenant, retry_after_ms)?;
        self.place(partition, tenant, share, part, None, taken)
            .map_err(|(bound, _)| match bound {
                Bound::Share => self.refuse_share(retry_after_ms),
                Bound::Tenant => self.refuse_part(!tenant.is_empty(), retry_after_ms),
            })
    }

    /// Whether a request or a blob job counted under `tenant` may enter the
    /// queue counted at `partition`, a partition's or the blob queue counted
    /// after them, of which the port has `share`: refused at the share, or
    /// if the tenant's places there and two more would not fit in the
    /// places the port has free, or would take it past `part`, the most a
    /// tenant may hold (`None` if the share alone bounds it); and a blob
    /// job that counts as `weight` by the same rule in bytes, where its
    /// tenant is held by a part (not on a port that has carried no tenant,
    /// for a job that names none). If it may,
    /// gives the slot to count it under once it is queued, taken for the
    /// tenant if it had none; if not, the bound and what it counts.
    /// `taken` reads how many the queue's receiver has taken.
    fn place(
        &mut self,
        partition: PartitionId,
        tenant: &SmallBytes,
        share: usize,
        part: Option<usize>,
        weight: Option<Weight>,
        taken: impl FnOnce() -> u64,
    ) -> Result<u32, (Bound, Measure)> {
        // Requests that name no tenant are held as a tenant is, under a slot
        // of their own, once the port has carried a tenant's request.
        let named = !tenant.is_empty();
        let part = part.filter(|_| named || self.carries_tenants);
        // The bytes are counted by the places' slots: a blob job is held in
        // bytes while its tenant is held in places. Until then, on a port
        // that has carried no tenant, the port's blobs are held by the
        // bytes that may wait alone, as the embedding program's are.
        let weight = weight.filter(|_| part.is_some());
        let slot = match part {
            Some(_) if named => self.slot_of(partition, tenant),
            _ => Some(NO_TENANT),
        };
        // A tenant's places are some of the port's, and its bound is at most
        // half the share, so while the port holds fewer places than the
        // bound no request can be refused in places, and none is looked at.
        // A blob job's bytes, where they are held, are always looked at.
        if (weight.is_some() || self.in_queue[partition as usize].len() >= part.unwrap_or(share))
            && self.past(partition, share, part, weight, slot).is_some()
        {
            // The counts may be too high: let go of the marks the partition
            // has passed, and look again. The tenant's slot, if it has one,
            // is still its own: a slot is given to another tenant only when
            // that tenant takes one.
            self.let_go(partition, taken());
            debug_assert!(slot.is_none_or(|slot| {
                self.slots[partition as usize].counted[slot as usize].tenant == *tenant
                    || slot == NO_TENANT
            }));
            if let Some(past) = self.past(partition, share, part, weight, slot) {
                return Err(past);
            }
        }
        if named && part.is_some() {
            self.carries_tenants = true;
        }
        Ok(match slot {
            Some(slot) => slot,
            None => self.take_slot(partition, tenant),
        })
    }

    /// The bound a job counted under `slot` would pass in `partition`, if
    /// any, and what it counts: in places ([`Places::bound`]), or, for a
    /// blob job that counts as `weight`, in bytes ([`Places::weighs`]).
    fn past(
        &self,
        partition: PartitionId,
        share: usize,
        part: Option<usize>,
        weight: Option<Weight>,
        slot: Option<u32>,
    ) -> Option<(Bound, Measure)> {
        if let Some(bound) = self.bound(partition, share, part, slot) {
            return Some((bound, Measure::Places));
        }
        Some((self.weighs(weight?, slot)?, Measure::Bytes))
    }

    /// The bound a request counted under `slot` (`None` for a tenant with
    /// no slot, so with nothing in the queue) would pass in `partition`, if
    /// any, with `share` the port's share and `part` the tenant's bound
    /// ([`Places::part`], `None` if the share alone bounds it): the rule
    /// ([`over`]) with each request one place.
    fn bound(
        &self,
        partition: PartitionId,
        share: usize,
        part: Option<usize>,
        slot: Option<u32>,
    ) -> Option<Bound> {
        let total = self.in_queue[partition as usize].len();
        let mine = slot.map_or(0, |slot| self.in_queue_under(partition, slot));
        over(total, mine, 1, share, part)
    }

    /// How many of the port's marks in `partition`'s queue are counted
    /// under `slot`.
    fn in_queue_under(&self, partition: PartitionId, slot: u32) -> usize {
        let at = partition as usize;
        if slot == NO_TENANT {
            let marks = &self.in_queue[at];
            marks.len() - marks.named
        } else {
            self.slots[at].counted[slot as usize].in_queue
        }
    }

    /// The bound a blob job that counts as `weight`, counted under `slot` as
    /// for [`Places::bound`], would pass in the bytes of the blob queue, if
    /// any: the same rule ([`over`]) in bytes.
    fn weighs(&self, weight: Weight, slot: Option<u32>) -> Option<Bound> {
        let bytes = &self.blob_bytes;
        over(
            bytes.total,
            bytes.of(slot),
            weight.bytes,
            weight.share,
            weight.part,
        )
    }

    /// Whether a drop or an unsubscribe counted under `slot`, which keeps
    /// the slot pinned ([`Places::pin`]), has room in `partition`'s queue:
    /// `None` if it has, and otherwise the bound it would pass, the port's
    /// share or what the slot's tenant may hold, by the same rule as
    /// [`Places::admit`]. `taken` reads how many requests the partition has
    /// taken from its queue, a count its thread writes as it takes them, so
    /// it is read only once the port's own count has reached a bound; the
    /// marks it has passed are let go then.
    fn room_for(
        &mut self,
        partition: PartitionId,
        slot: u32,
        ports: u32,
        taken: impl FnOnce() -> u64,
    ) -> Option<Bound> {
        let (share, part) = self.share_and_part(ports);
        let part = part.filter(|_| slot != NO_TENANT || self.carries_tenants);
        if self.in_queue[partition as usize].len() < part.unwrap_or(share) {
            return None;
        }
        self.bound(partition, share, part, Some(slot))?;
        self.let_go(partition, taken());
        self.bound(partition, share, part, Some(slot))
    }

    /// Lets go of the marks of requests that are out of `partition`'s queue
    /// once the partition has taken `taken` requests from it, and takes
    /// them off their tenants' counts by slot; a tenant left with none gives
    /// its slot up. In the blob queue the bytes of the marks go with them.
    fn let_go(&mut self, partition: PartitionId, taken: u64) {
        let at = partition as usize;
        let marks = &mut self.in_queue[at];
        let Some(out) = marks.out_to(taken) else {
            return;
        };
        let gone = if marks.named == 0 {
            // Every mark is NO_TENANT's, whose count is the marks left: the
            // marks go, and nothing else changes.
            let gone = marks.out(Some(out));
            marks.marks.drain(..gone);
            gone
        } else {
            let mut gone = 0;
            while let Some(&TenantMark { at: mark, slot }) = self.in_queue[at].marks.front() {
                if mark > out {
                    break;
                }
                self.in_queue[at].marks.pop_front();
                gone += 1;
                if slot != NO_TENANT {
                    self.in_queue[at].named -= 1;
                    let counted = &mut self.slots[at].counted[slot as usize];
                    counted.in_queue -= 1;
                    if counted.in_queue == 0 {
                        self.unused(partition, slot);
                    }
                }
            }
            gone
        };
        if gone > 0 && self.blob_queue.is_some_and(|(blobs, _)| blobs == partition) {
            self.blob_bytes.let_go(gone);
        }
    }

    /// Counts a refusal at the share, and makes it.
    fn refuse_share(&mut self, retry_after_ms: u32) -> Refusal {
        self.share_refused += 1;
        let mut refusal = Refusal::overloaded(retry_after_ms);
        refusal.detail = "this edge has its whole share of the partition's queue in use".into();
        refusal
    }

    /// Counts a refusal at what a tenant may hold of the share, and makes
    /// it: of a tenant if `named`, and otherwise of the requests that name
    /// none.
    fn refuse_part(&mut self, named: bool, retry_after_ms: u32) -> Refusal {
        self.tenant_refused += 1;
        let mut refusal = Refusal::overloaded(retry_after_ms);
        refusal.detail = if named {
            "the tenant has its whole part of this edge's share of the partition's queue in use"
        } else {
            "the requests that name no tenant have their whole part of this edge's share of the partition's queue in use"
        }
        .into();
        refusal
    }

    /// Whether a blob job of `tenant` that keeps `bytes` in memory while it
    /// waits may be queued: by the rule and the arithmetic of a partition's
    /// queue ([`Places::place`]), with the port's share of the blob queue
    /// worked out as its share of a partition's queue is by default, for
    /// the number of ports made so far, and a tenant's part half that
    /// share, or according to `lone` while the port is the only one alive
    /// with no tenant seen ([`LoneBlob::Queue`] for the full queue alone,
    /// [`LoneBlob::Reserved`] for the queue less an eighth kept in reserve
    /// once the embedding program has used the queue with none waiting, or
    /// [`LoneBlob::Share`] for the normal share); and by the same rule
    /// in bytes, with the port's share of the
    /// bytes worked out alike ([`BlobBytes::weigh`]). A job with no bytes,
    /// a load, is held in places only, and so is one that names no tenant
    /// on a port that has carried none, whose bytes are still counted, so
    /// that they weigh once the port carries tenants. `taken` reads how many jobs the
    /// workers have taken. If it may, gives where and how to count the job
    /// once it is queued, if the runtime has a blob queue: see
    /// [`Places::unused`] for one that is not queued after all.
    fn admit_blob(
        &mut self,
        tenant: &SmallBytes,
        bytes: usize,
        ports: u32,
        lone: LoneBlob,
        retry_after_ms: u32,
        taken: impl FnOnce() -> u64,
    ) -> Result<Option<BlobPlace>, Refusal> {
        let Some((at, queue)) = self.blob_queue else {
            return Ok(None);
        };
        // The share set for a partition's queue, and the part set for a
        // tenant there, are counts of requests: the blob queue takes the
        // default of each. A port alone before any embedded blob job has a
        // share it cannot reach, so that the full queue is what refuses it,
        // as in 0.2.0, while its marks are still counted for when its share
        // holds; once the embedding program has used the queue and none of
        // its jobs waits, the port may hold up to the queue less its reserve.
        let share = match lone {
            LoneBlob::Queue => usize::MAX,
            LoneBlob::Reserved => lone_blob_share(queue),
            LoneBlob::Share => share_for(queue, self.max_ports, None, ports),
        };
        let part = (share >= 2).then_some(share / 2);
        let weight = (bytes > 0).then(|| self.blob_bytes.weigh(bytes, ports, self.max_ports));
        let slot = self
            .place(at, tenant, share, part, weight, taken)
            .map_err(|(bound, measure)| {
                let of = match measure {
                    Measure::Places => "the blob queue",
                    Measure::Bytes => "the blob queue's bytes",
                };
                let mut refusal = Refusal::overloaded(retry_after_ms);
                refusal.detail = match bound {
                    Bound::Share => {
                        self.share_refused += 1;
                        format!("this edge has its whole share of {of} in use")
                    }
                    Bound::Tenant if tenant.is_empty() => {
                        self.tenant_refused += 1;
                        format!(
                            "the requests that name no tenant have their whole part of this edge's share of {of} in use"
                        )
                    }
                    Bound::Tenant => {
                        self.tenant_refused += 1;
                        format!("the tenant has its whole part of this edge's share of {of} in use")
                    }
                };
                refusal
            })?;
        Ok(Some(BlobPlace {
            at,
            slot,
            bytes: weight.map_or(0, |weight| weight.bytes),
        }))
    }

    /// Notes a request that names no tenant just put in `partition`'s queue,
    /// which had then been given `mark` requests.
    #[cfg(test)]
    fn queued(&mut self, partition: PartitionId, mark: u64) {
        self.queued_in(partition, mark, NO_TENANT);
    }

    /// Notes a request of `tenant` just put in `partition`'s queue, which
    /// had then been given `mark` requests, and counts it under the tenant
    /// while a tenant's part is less than the share.
    #[cfg(test)]
    fn queued_for(&mut self, partition: PartitionId, mark: u64, tenant: SmallBytes) {
        let part = self.part(self.last_share());
        let slot = self.slot_for(partition, &tenant, part);
        self.queued_in(partition, mark, slot);
    }

    /// Notes a request just put in `partition`'s queue, which had then been
    /// given `mark` requests, counted under `slot`, as
    /// [`Places::admit`] gave it.
    fn queued_in(&mut self, partition: PartitionId, mark: u64, slot: u32) {
        let at = partition as usize;
        // The mark is counted under its slot first, so that a move of the
        // base, which lets go of the marks it leaves behind, cannot leave
        // idle, for another tenant to take, the slot this one is counted
        // under ([`Places::unused`]).
        if slot != NO_TENANT {
            self.slots[at].counted[slot as usize].in_queue += 1;
        }
        let count = match u32::try_from(mark.wrapping_sub(self.in_queue[at].base)) {
            Ok(count) => count,
            Err(_) => self.rebase(partition, mark),
        };
        let marks = &mut self.in_queue[at];
        marks.marks.push_back(TenantMark { at: count, slot });
        if slot != NO_TENANT {
            marks.named += 1;
        }
    }

    /// Makes room to count `mark` in `partition`'s queue when its count
    /// from the base of the port's marks there does not fit in 32 bits, and
    /// gives its count from the new base. The marks [`OUT_BEHIND`] or more
    /// behind it are out of the queue, which holds at most [`MAX_QUEUE`],
    /// and are let go; the base moves up to the oldest mark left, or to
    /// `mark` if none is, so that every count kept is less than
    /// [`OUT_BEHIND`].
    #[cold]
    fn rebase(&mut self, partition: PartitionId, mark: u64) -> u32 {
        self.let_go(partition, mark.wrapping_sub(OUT_BEHIND));
        let marks = &mut self.in_queue[partition as usize];
        match marks.marks.front().map(|oldest| oldest.at) {
            Some(up) => {
                marks.base = marks.base.wrapping_add(u64::from(up));
                for kept in &mut marks.marks {
                    kept.at -= up;
                }
            }
            None => marks.base = mark,
        }
        let count = mark.wrapping_sub(marks.base);
        assert!(
            count < OUT_BEHIND,
            "a mark {count} past the oldest one kept of its queue, which holds at most 2^30"
        );
        count as u32
    }

    /// Notes a blob job just put in the blob queue, which had then been
    /// given `mark` jobs, counted as `place` says, as
    /// [`Places::admit_blob`] gave it: every mark there has its bytes.
    fn blob_queued(&mut self, place: BlobPlace, mark: u64) {
        self.queued_in(place.at, mark, place.slot);
        self.blob_bytes.queued(place.slot, place.bytes);
    }

    /// How many of the port's requests may still be in `partition`'s queue
    /// once the partition has taken `taken` requests from it.
    fn in_queue(&self, partition: PartitionId, taken: u64) -> usize {
        let marks = &self.in_queue[partition as usize];
        marks.len() - marks.out(marks.out_to(taken))
    }

    /// Counts, under its tenant, a request sent under `id` that waits for
    /// its answer: a blob job if `blob`, and otherwise a request sent to a
    /// partition. Nothing is kept for a request that names no tenant, nor
    /// while tenants are not counted so.
    fn sent(&mut self, id: (u64, u64), blob: bool, tenant: SmallBytes) {
        if tenant.is_empty() || self.tenant_limit.is_none() {
            return;
        }
        match self.tenants.get_mut(tenant.as_slice()) {
            Some(waiting) => *waiting += 1,
            None => {
                self.tenants.insert(tenant.clone(), 1);
            }
        }
        let map = if blob {
            &mut self.blobs
        } else {
            &mut self.waiting
        };
        match map.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(Waiting::One(tenant));
            }
            Entry::Occupied(mut entry) => match entry.get_mut() {
                Waiting::One(first) => {
                    let first = first.clone();
                    entry.insert(Waiting::Many {
                        tenants: vec![first, tenant],
                        answered: 0,
                    });
                }
                Waiting::Many { tenants, .. } => tenants.push(tenant),
            },
        }
    }

    /// Gives back the tenant's count of a request answered under `id`: of a
    /// blob job if `blob`, and of a request sent to a partition if not.
    fn answered(&mut self, id: (u64, u64), blob: bool) {
        if self.tenant_limit.is_none() {
            // Nothing is kept by request.
            return;
        }
        let Places {
            waiting,
            blobs,
            tenants,
            ..
        } = self;
        let map = if blob { blobs } else { waiting };
        let Entry::Occupied(mut entry) = map.entry(id) else {
            return;
        };
        match entry.get_mut() {
            Waiting::One(_) => {
                if let Waiting::One(tenant) = entry.remove() {
                    give_back(tenants, &tenant);
                }
            }
            Waiting::Many {
                tenants: counted,
                answered,
            } => {
                if counted.iter().all(|tenant| *tenant == counted[0]) {
                    // They were all counted alike, so it does not matter
                    // which of them this answers.
                    if let Some(tenant) = counted.pop() {
                        give_back(tenants, &tenant);
                    }
                    if counted.len() == 1
                        && let Some(last) = counted.pop()
                    {
                        entry.insert(Waiting::One(last));
                    }
                } else {
                    *answered += 1;
                    if *answered >= counted.len()
                        && let Waiting::Many {
                            tenants: counted, ..
                        } = entry.remove()
                    {
                        for tenant in &counted {
                            give_back(tenants, tenant);
                        }
                    }
                }
            }
        }
    }
}

/// Takes one request counted under `tenant` off the counts.
fn give_back(tenants: &mut HashMap<SmallBytes, usize>, tenant: &SmallBytes) {
    if let Some(waiting) = tenants.get_mut(tenant.as_slice()) {
        *waiting = waiting.saturating_sub(1);
        if *waiting == 0 {
            tenants.remove(tenant.as_slice());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use std::num::NonZeroUsize;
    use std::ops::RangeInclusive;

    use bytes::Bytes;
    use zr_base::SmallBytes;
    use zr_core::{
        App, ApplyCtx, BlobRef, CodecError, DecideCtx, Log, PartitionId, QueryCtx, Refusal,
        RefusalCode, SnapshotStore, StoreError,
    };
    use zr_engine::Outcome;
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_testkit::MemLog;

    use super::{
        Counted, EdgeEvent, EdgePort, LoneBlob, NO_TENANT, Origin, Places, TenantMark,
        default_share, lone_blob_share,
    };
    use crate::{DirStorage, Runtime, RuntimeConfig, RuntimeError, Storage};

    /// Far longer than anything here takes when it works.
    const LONG: Duration = Duration::from_secs(20);

    /// The command [`Held`] waits with until its gate is opened.
    const WAIT: u64 = 99;

    /// Holds up whoever waits at it until it is opened, and counts them.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        waiting: AtomicUsize,
    }

    impl Gate {
        fn wait(&self) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + LONG;
            let mut open = self.open.lock().unwrap();
            while !*open && Instant::now() < deadline {
                open = self.opened.wait_timeout(open, LONG).unwrap().0;
            }
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// An application that adds up what it is sent, and holds its
    /// partition's thread on the command [`WAIT`] until its gate opens.
    struct Held {
        gate: Arc<Gate>,
    }

    impl App for Held {
        type Command = u64;
        type Query = ();
        type Fact = u64;
        type Reply = u64;
        type Answer = u64;
        type Rejection = ();
        type State = u64;

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            state: &u64,
            command: &u64,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<u64, ()> {
            if *command == WAIT {
                self.gate.wait();
            }
            facts.push(*command);
            Ok(state + command)
        }

        fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
            *state += fact;
        }

        fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, _ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<u64>, CodecError> {
            bytes
                .try_into()
                .map(|b| zr_core::DecodeOutcome::Value(u64::from_le_bytes(b)))
                .map_err(|_| CodecError::new("not eight bytes"))
        }

        fn encode_reply(&self, reply: &u64, _ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<u64>, CodecError> {
            self.decode_fact(bytes, ctx)
        }
    }

    /// A runtime of one partition on a disk in memory whose writes take no
    /// time, that takes one request a turn, so that what is sent while its
    /// thread is held up stays in its queue.
    fn held(gate: &Arc<Gate>) -> Runtime<Held> {
        held_with(gate, 1, |_| {})
    }

    /// The same with `partitions` partitions and the configuration changed
    /// by `tune`.
    fn held_with(
        gate: &Arc<Gate>,
        partitions: u32,
        tune: impl FnOnce(&mut RuntimeConfig),
    ) -> Runtime<Held> {
        let disk = SimDisk::new(1, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        Runtime::builder(Held { gate: gate.clone() })
            .partitions(partitions)
            .configure(|cfg| {
                cfg.intake_burst = 1;
                tune(cfg);
            })
            .storage(DirStorage::new(disk.dir("data")))
            .start()
            .unwrap()
    }

    /// Storage in memory for one partition, whose log holds its appends in
    /// flight while it is held.
    struct HeldLog(MemLog);

    impl Storage for HeldLog {
        fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
            Ok(())
        }

        fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
            Ok(Box::new(self.0.reopen()))
        }

        fn snapshots(
            &mut self,
            _partition: PartitionId,
        ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
            Ok(None)
        }

        /// Nothing to guard: its logs are this storage's own memory, which no
        /// other runtime opens.
        fn lock(&mut self) -> Result<Option<crate::DirLock>, crate::RuntimeError> {
            Ok(None)
        }

        fn runs(
            &mut self,
            _build: &mut dyn FnMut(&crate::RunBook) -> crate::RunEntry,
        ) -> Result<Option<crate::RunBook>, StoreError> {
            Ok(None)
        }
    }

    /// A key that `port` sends to `partition`.
    fn key_in(port: &EdgePort<Held>, partition: PartitionId) -> String {
        (0..)
            .map(|n| format!("k{n}"))
            .find(|key| port.partition_of(key.as_bytes()) == partition)
            .unwrap()
    }

    /// An origin of `tenant` for the key `key`.
    fn of(tenant: &str, key: &str) -> Origin {
        Origin {
            key: key.into(),
            principal: SmallBytes::new(),
            tenant: tenant.into(),
            admission: None,
        }
    }

    /// Sends one command and holds up its partition's thread in it, until
    /// `gate` opens.
    fn hold_up(port: &mut EdgePort<Held>, gate: &Gate, key: &str) {
        port.command(0, 0, Origin::key(key), None, WAIT).unwrap();
        port.flush();
        wait_for("the partition to take the first command", || {
            gate.waiting.load(Ordering::SeqCst) == 1
        });
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + LONG;
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Polls `port` until it has nothing outstanding, and returns how many
    /// answers came.
    fn drain(port: &mut EdgePort<Held>) -> usize {
        let mut answers = 0;
        let deadline = Instant::now() + LONG;
        while port.outstanding() > 0 {
            match port.poll() {
                Some(event @ EdgeEvent::Outcome { .. }) => {
                    answers += usize::from(event.is_answer())
                }
                Some(_) => panic!("no blob was asked for"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "{} requests were never answered",
                        port.outstanding()
                    );
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
        answers
    }

    /// Sends commands on `port` for connection `conn` from request `from`
    /// on, until one is refused, and then as many again nine times over:
    /// ten times what the partition took. Returns how many were taken and
    /// how many refused, and checks that every refusal is `Overloaded`.
    fn flood(port: &mut EdgePort<Held>, conn: u64, from: u64) -> (usize, usize) {
        let (mut taken, mut refused) = (0, 0);
        let mut request = from;
        loop {
            match port.command(conn, request, Origin::key("a"), None, 1) {
                Ok(()) => taken += 1,
                Err(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                    refused += 1;
                    break;
                }
            }
            request += 1;
        }
        for _ in 0..9 * taken.max(1) {
            request += 1;
            match port.command(conn, request, Origin::key("a"), None, 1) {
                Ok(()) => taken += 1,
                Err(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                    refused += 1;
                }
            }
        }
        (taken, refused)
    }

    #[test]
    fn a_second_edge_still_gets_into_a_partition_that_a_first_edge_floods() {
        let gate = Arc::new(Gate::default());
        let runtime = held(&gate);
        let mut first = runtime.edge(|| {}).unwrap();
        let mut second = runtime.edge(|| {}).unwrap();
        // The partition's thread is held up in its first command, so what
        // follows stays in its queue.
        first.command(1, 0, Origin::key("a"), None, WAIT).unwrap();
        first.flush();
        wait_for("the partition to take the first command", || {
            gate.waiting.load(Ordering::SeqCst) == 1
        });
        let (taken, refused) = flood(&mut first, 1, 1);
        assert!(
            refused > 9 * taken / 10,
            "the first edge was not refused: {taken} taken, {refused} refused"
        );

        // The second edge sends what an edge that keeps to its share sends.
        let mut overloaded = 0;
        for request in 0..1_000 {
            if let Err(refusal) = second.command(2, request, Origin::key("a"), None, 1) {
                assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                overloaded += 1;
            }
        }
        second.flush();
        assert_eq!(
            overloaded, 0,
            "the first edge took {taken} places in the partition's queue, and 1000 commands of a second edge were refused {overloaded} times"
        );

        gate.open();
        assert_eq!(drain(&mut first), taken + 1);
        assert_eq!(drain(&mut second), 1_000);
    }

    /// Subscribes connections `conns` of `port` to `key` under request 1,
    /// a few at a time so that they keep within the port's share, and reads
    /// their answers.
    fn subscribe_all(port: &mut EdgePort<Held>, conns: RangeInclusive<u64>, key: &str) {
        let conns: Vec<u64> = conns.collect();
        for some in conns.chunks(port.share().min(8)) {
            for conn in some {
                port.subscribe(*conn, 1, key).unwrap();
            }
            assert_eq!(drain(port), some.len());
        }
    }

    #[test]
    fn drops_and_unsubscribes_past_the_share_wait_at_their_port_and_keep_no_other_port_out() {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.request_queue = 64);
        let handle = runtime.handle();
        let mut first = runtime.edge(|| {}).unwrap();
        let mut second = runtime.edge(|| {}).unwrap();
        let share = first.share();
        assert_eq!((share, second.share()), (18, 18));
        // The second port's connections hold more subscriptions than the
        // partition's queue has places.
        subscribe_all(&mut second, 1..=84, "k");
        assert_eq!(handle.stats(0).wait().unwrap().subscriptions, 84);
        hold_up(&mut first, &gate, "k");
        // Eighty of them go at once, and the second port drops their
        // subscriptions.
        for conn in 1..=80 {
            second.drop_subscription(conn, 1, "k");
        }
        // The first port still has its whole share of the queue.
        let refused: Vec<Refusal> = (1..=share as u64)
            .filter_map(|request| first.command(1, request, Origin::key("k"), None, 1).err())
            .collect();
        assert!(
            refused.is_empty(),
            "the second port's drops kept the first out of its share: {refused:?}"
        );
        // An unsubscribe is not refused either. What is past the second
        // port's share waits at the port, in order.
        for conn in 81..=84 {
            second.unsubscribe(conn, 1, "k").unwrap();
        }
        assert_eq!(second.waiting_in(0), share);
        assert_eq!(second.undropped(), 84 - share);
        assert_eq!(second.outstanding(), 4);
        // Nothing else the port sends the partition passes them.
        let refusal = second
            .command(90, 1, Origin::key("k"), None, 1)
            .unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.detail,
            "this edge has its whole share of the partition's queue in use"
        );

        // None is lost: once the partition goes on, they all reach it.
        gate.open();
        assert_eq!(drain(&mut first), share + 1);
        let mut unsubscribed = 0;
        wait_for("the second port's drops and unsubscribes", || {
            while let Some(event) = second.poll() {
                if let EdgeEvent::Outcome {
                    outcome: Outcome::Unsubscribed,
                    ..
                } = event
                {
                    unsubscribed += 1;
                }
            }
            second.undropped() == 0 && second.outstanding() == 0
        });
        assert_eq!(unsubscribed, 4);
        wait_for("the subscriptions to end", || {
            handle.stats(0).wait().unwrap().subscriptions == 0
        });
    }

    #[test]
    fn an_unsubscribe_that_waits_at_its_port_when_the_partition_closes_is_answered_by_the_port() {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.edge_share = NonZeroUsize::new(2));
        let mut port = runtime.edge(|| {}).unwrap();
        subscribe_all(&mut port, 1..=4, "k");
        hold_up(&mut port, &gate, "k");
        // Two drops take the port's share, and two unsubscribes wait at the
        // port.
        port.drop_subscription(1, 1, "k");
        port.drop_subscription(2, 1, "k");
        port.unsubscribe(3, 1, "k").unwrap();
        port.unsubscribe(4, 1, "k").unwrap();
        assert_eq!((port.undropped(), port.outstanding()), (2, 3));

        // The runtime shuts down before the port sends them, and the port
        // answers each with what the partition's closed queue says.
        gate.open();
        runtime.shutdown();
        // The partition ends every subscription as it closes, with a notice
        // that is no answer; only the answers are looked at.
        let mut answers = Vec::new();
        wait_for("an answer to each unsubscribe", || {
            while let Some(event) = port.poll() {
                if let EdgeEvent::Outcome { conn, outcome, .. } = event
                    && conn != 0
                    && outcome.is_answer()
                {
                    answers.push((conn, outcome));
                }
            }
            port.outstanding() == 0
        });
        assert_eq!(port.undropped(), 0);
        let codes: Vec<(u64, Option<RefusalCode>)> = answers
            .iter()
            .map(|(conn, outcome)| match outcome {
                Outcome::Refused(refusal) => (*conn, Some(refusal.code)),
                _ => (*conn, None),
            })
            .collect();
        assert_eq!(
            codes,
            [
                (3, Some(RefusalCode::ShuttingDown)),
                (4, Some(RefusalCode::ShuttingDown))
            ],
            "{answers:?}"
        );
    }

    #[test]
    fn the_default_share_is_an_even_part_of_the_queue_after_an_eighth_is_kept_back() {
        // An eighth is kept back, and the embedding program's own calls
        // count as one more port.
        assert_eq!(default_share(16_384, 1), 7_168);
        assert_eq!(default_share(16_384, 2), 4_778);
        assert_eq!(default_share(16_384, 3), 3_584);
        assert_eq!(default_share(16_384, 64), 220);
        assert_eq!(default_share(8, 1), 3);
        assert_eq!(default_share(2, 64), 1, "never nothing");

        // A port's share follows the number of ports made so far, up to the
        // most there can be.
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.max_edges = 3);
        let first = runtime.edge(|| {}).unwrap();
        assert_eq!(first.share(), 7_168);
        let second = runtime.edge(|| {}).unwrap();
        assert_eq!((first.share(), second.share()), (4_778, 4_778));
        let third = runtime.edge(|| {}).unwrap();
        assert!(runtime.edge(|| {}).is_err(), "three ports at most");
        assert_eq!(
            (first.share(), third.share()),
            (3_584, 3_584),
            "a port that could not be made is not counted"
        );

        // A share that is set is every port's, however many there are.
        let set = held_with(&gate, 1, |cfg| cfg.edge_share = NonZeroUsize::new(5));
        let port = set.edge(|| {}).unwrap();
        let _other = set.edge(|| {}).unwrap();
        assert_eq!(port.share(), 5);
    }

    #[test]
    fn a_port_that_is_dropped_keeps_its_part_of_the_queue_and_calls_past_the_most_ports_take_none()
    {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.max_edges = 3);
        let first = runtime.edge(|| {}).unwrap();
        let second = runtime.edge(|| {}).unwrap();
        assert_eq!(first.share(), 4_778);
        // A port is not given out again once dropped, and what it sent may
        // still be in the queue: the others' share does not grow.
        drop(second);
        assert_eq!(first.share(), 4_778);
        // A call past the most ports is refused and not counted, and the
        // share is worked out for at most the most there can be, so the
        // refused calls take nothing from it.
        let third = runtime.edge(|| {}).unwrap();
        for _ in 0..10 {
            assert!(runtime.edge(|| {}).is_err());
        }
        assert_eq!((first.share(), third.share()), (3_584, 3_584));
        let made = runtime.shared.next_edge.load(Ordering::SeqCst);
        // However high the count of ports were to stand, as after 2^32
        // refused calls, no number is given out twice.
        runtime.shared.next_edge.store(u32::MAX, Ordering::SeqCst);
        for _ in 0..2 {
            if let Ok(port) = runtime.edge(|| {}) {
                panic!("port {} was given out again", port.id());
            }
        }
        assert_eq!(made, 3);
    }

    #[test]
    fn a_port_whose_place_is_taken_already_is_refused_rather_than_given_out_unseen() {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.max_edges = 3);
        let _first = runtime.edge(|| {}).unwrap();
        // The place of the next port is filled already, as a second port
        // with its number would find it: answers for that number would go
        // to the other port.
        let (_other, me) = EdgePort::new(1, runtime.shared.clone(), Box::new(|| {}));
        assert!(runtime.shared.edges[1].set(me).is_ok());
        match runtime.edge(|| {}) {
            Ok(port) => panic!("port {} was given out with no place of its own", port.id()),
            Err(error) => assert!(matches!(error, RuntimeError::Config(_)), "{error:?}"),
        }
    }

    #[test]
    fn a_place_comes_back_when_the_partition_takes_the_request_and_another_partition_does_not_count()
     {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 2, |cfg| cfg.edge_share = NonZeroUsize::new(3));
        let handle = runtime.handle();
        let mut port = runtime.edge(|| {}).unwrap();
        let (held_key, free_key) = (key_in(&port, 0), key_in(&port, 1));
        let (held_key, free_key) = (held_key.as_str(), free_key.as_str());
        // The held partition's thread is in the first command, which it has
        // taken from its queue, so that its place is back already.
        hold_up(&mut port, &gate, held_key);
        assert_eq!(port.waiting_in(0), 0);
        for request in 1..4 {
            port.command(1, request, Origin::key(held_key), None, 1)
                .unwrap();
        }
        assert_eq!(port.waiting_in(0), 3);
        let refusal = port
            .command(1, 4, Origin::key(held_key), None, 1)
            .unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.retry_after_ms,
            runtime.config().engine.retry_after_ms
        );
        assert_eq!(
            refusal.detail,
            "this edge has its whole share of the partition's queue in use"
        );
        assert_eq!(port.share_refused(), 1);
        // An unsubscribe is taken past the share, since it can only reduce
        // work, and waits at the port: it takes no place in the queue past
        // the share, and counts among the requests that wait for answers.
        port.unsubscribe(1, 5, held_key).unwrap();
        assert_eq!(port.waiting_in(0), 3);
        assert_eq!((port.undropped(), port.outstanding()), (1, 5));

        // The other partition takes what the port sends it, and each place
        // comes back as it is taken, before its answer is read.
        for request in 10..13 {
            port.command(2, request, Origin::key(free_key), None, 1)
                .unwrap();
        }
        assert!(port.waiting_in(1) <= 3);
        port.flush();
        wait_for("the other partition to take them", || handle.queued(1) == 0);
        assert_eq!(port.waiting_in(1), 0);
        for request in 13..16 {
            port.command(2, request, Origin::key(free_key), None, 1)
                .unwrap();
        }
        assert_eq!(port.share_refused(), 1);

        // Once the held partition goes on, its places come back too.
        gate.open();
        drain(&mut port);
        assert_eq!((port.waiting_in(0), port.waiting_in(1)), (0, 0));
        port.command(1, 20, Origin::key(held_key), None, 1).unwrap();
        assert_eq!(drain(&mut port), 1);
    }

    #[test]
    fn a_request_the_partition_has_taken_gives_its_place_back_while_it_waits_for_the_disk() {
        let log = MemLog::new();
        let gate = Arc::new(Gate::default());
        let runtime = Runtime::builder(Held { gate })
            .configure(|cfg| cfg.edge_share = NonZeroUsize::new(4))
            .storage(HeldLog(log.clone()))
            .start()
            .unwrap();
        let handle = runtime.handle();
        let mut port = runtime.edge(|| {}).unwrap();
        // The log holds every append in flight: the partition takes each
        // command from its queue, and the answer waits for the disk.
        log.hold(true);
        for round in 0..3 {
            let refused: Vec<Refusal> = (0..4)
                .filter_map(|n| {
                    port.command(1, round * 4 + n, Origin::key("k"), None, 1)
                        .err()
                })
                .collect();
            assert!(
                refused.is_empty(),
                "round {round}: the partition's queue was empty, and a share of 4 refused {refused:?}"
            );
            port.flush();
            wait_for("the partition to take the round", || handle.queued(0) == 0);
        }
        assert!(port.poll().is_none(), "the answers wait for the disk");
        assert_eq!(port.outstanding(), 12);
        assert_eq!((port.waiting_in(0), port.share_refused()), (0, 0));

        log.hold(false);
        assert_eq!(drain(&mut port), 12);
    }

    #[test]
    fn the_embedding_programs_count_follows_its_requests_and_a_drop_past_its_share_waits() {
        let log = MemLog::new();
        let gate = Arc::new(Gate::default());
        let runtime = Runtime::builder(Held { gate })
            .configure(|cfg| {
                cfg.edge_share = NonZeroUsize::new(3);
                cfg.engine.max_waiting = 1;
            })
            .storage(HeldLog(log.clone()))
            .start()
            .unwrap();
        let handle = runtime.handle();
        let embedded = &runtime.shared.parts[0].embedded;
        let mut subscription = handle.subscribe("s");
        assert!(matches!(
            subscription.recv_timeout(LONG).unwrap(),
            Some(Outcome::Subscribed { .. })
        ));
        wait_for("the subscription's place to come back", || {
            embedded.counts() == (0, 0)
        });
        // The log holds the first command in flight, so that the engine,
        // which takes one at a time, takes nothing more.
        log.hold(true);
        let mut calls = vec![handle.command("k", 1)];
        wait_for("the engine to take the first command", || {
            handle.stats_snapshot(0).unwrap().engine.waiting == 1
        });
        // The engine's count alone does not show that the partition has
        // taken this command from the queue: the queue's length does. Sent
        // with no port, it took no place.
        wait_for("the partition to take the first command", || {
            handle.queued(0) == 0
        });
        // Before any port is made the queue alone bounds the embedding
        // program, and its calls go in uncounted.
        calls.extend((0..2).map(|_| handle.command("k", 1)));
        assert_eq!(embedded.counts(), (0, 0));
        let port = runtime.edge(|| {}).unwrap();
        assert_eq!(handle.share(), Some(3));
        // The two queued before the port was made stand outside the share
        // until the partition takes them.
        calls.extend((0..3).map(|_| handle.command("k", 1)));
        let refused = handle.command("k", 1);
        assert!(
            calls.iter().all(|call| !call.is_ready()) && refused.is_ready(),
            "the share counts what was sent once the port was made"
        );
        assert_eq!(embedded.counts(), (0, 3));
        assert_eq!(handle.share_refused(), 1);
        // A drop past the share waits, outside the count, and is not
        // refused.
        drop(subscription);
        assert_eq!(embedded.counts(), (1, 3));
        assert_eq!(handle.share_refused(), 1);
        log.hold(false);
        wait_for("the drop to go and every place to come back", || {
            embedded.counts() == (0, 0)
        });
        wait_for("the subscription to end", || {
            handle.stats_snapshot(0).unwrap().engine.subscriptions == 0
        });
        for call in calls {
            assert!(matches!(call.wait(), Outcome::Accepted { .. }));
        }
        drop(port);
    }

    #[test]
    fn one_tenant_at_its_count_does_not_keep_another_tenant_out() {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| {
            cfg.tenant_in_flight = NonZeroUsize::new(2);
        });
        let mut port = runtime.edge(|| {}).unwrap();
        // A request that names no tenant is not counted.
        hold_up(&mut port, &gate, "k");
        port.command(1, 1, of("a", "k"), None, 1).unwrap();
        port.query(1, 2, of("a", "k"), None, ()).unwrap();
        let refusal = port.command(1, 3, of("a", "k"), None, 1).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.retry_after_ms,
            runtime.config().engine.retry_after_ms
        );
        assert_eq!(
            refusal.detail,
            "the tenant has 2 requests waiting on this edge, the most one edge takes for one tenant"
        );
        // Every kind of request that can name a tenant is counted.
        let code = |result: Result<(), Refusal>| result.unwrap_err().code;
        assert_eq!(
            code(port.signal_for(1, 4, "a", "k", Bytes::new())),
            RefusalCode::Overloaded
        );
        assert_eq!(
            code(port.subscribe_for(1, 5, "a", "k", None)),
            RefusalCode::Overloaded
        );
        assert_eq!(
            code(port.store_blob_for(1, 6, Bytes::from_static(b"a"), Bytes::new())),
            RefusalCode::Overloaded
        );
        assert_eq!(port.tenant_refused(), 4);

        // Another tenant, and requests that name none, still enter.
        port.command(2, 1, of("b", "k"), None, 1).unwrap();
        port.signal_for(2, 2, "b", "k", Bytes::new()).unwrap();
        port.command(3, 1, Origin::key("k"), None, 1).unwrap();
        port.command(3, 2, Origin::key("k"), None, 1).unwrap();
        assert_eq!((port.tenant_refused(), port.share_refused()), (4, 0));

        // Once its requests are answered, the first tenant may send again.
        gate.open();
        drain(&mut port);
        port.command(1, 10, of("a", "k"), None, 1).unwrap();
        port.command(1, 11, of("a", "k"), None, 1).unwrap();
        assert_eq!(drain(&mut port), 2);
    }

    #[test]
    fn a_tenant_at_its_part_of_the_share_keeps_out_neither_another_tenant_nor_requests_that_name_none()
     {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| {
            cfg.edge_share = NonZeroUsize::new(8);
            cfg.tenant_share = NonZeroUsize::new(3);
        });
        let handle = runtime.handle();
        let mut port = runtime.edge(|| {}).unwrap();
        assert_eq!((port.share(), port.tenant_share()), (8, Some(3)));
        hold_up(&mut port, &gate, "k");
        // Every kind of request that can name a tenant takes a place of the
        // tenant's part, and is refused past it.
        port.command(1, 1, of("a", "k"), None, 1).unwrap();
        port.query(1, 2, of("a", "k"), None, ()).unwrap();
        port.signal_for(1, 3, "a", "k", Bytes::new()).unwrap();
        let refusal = port.subscribe_for(1, 4, "a", "k", None).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.retry_after_ms,
            runtime.config().engine.retry_after_ms
        );
        assert_eq!(
            refusal.detail,
            "the tenant has its whole part of this edge's share of the partition's queue in use"
        );
        let code = |result: Result<(), Refusal>| result.unwrap_err().code;
        assert_eq!(
            code(port.command(1, 5, of("a", "k"), None, 1)),
            RefusalCode::Overloaded
        );
        assert_eq!((port.tenant_refused(), port.share_refused()), (2, 0));

        // Another tenant, the requests that name none and a third tenant
        // still enter, each while what it holds and two more fit in the
        // places left: of the 5 left, 2 and then 1 of the 3 left, and with 2
        // left, 1 for a tenant that holds nothing.
        port.command(2, 1, of("b", "k"), None, 1).unwrap();
        port.signal_for(2, 2, "b", "k", Bytes::new()).unwrap();
        port.command(3, 1, Origin::key("k"), None, 1).unwrap();
        let refusal = port.query(3, 2, Origin::key("k"), None, ()).unwrap_err();
        assert_eq!(
            refusal.detail,
            "the requests that name no tenant have their whole part of this edge's share of the partition's queue in use"
        );
        port.command(4, 1, of("c", "k"), None, 1).unwrap();
        assert_eq!((port.waiting_in(0), handle.queued(0)), (7, 7));
        let refusal = port.command(5, 1, of("d", "k"), None, 1).unwrap_err();
        assert_eq!(
            refusal.detail,
            "the tenant has its whole part of this edge's share of the partition's queue in use"
        );
        assert_eq!((port.tenant_refused(), port.share_refused()), (4, 0));

        // Once the partition has taken them, the tenant's places come back.
        gate.open();
        assert_eq!(drain(&mut port), 8);
        for request in 10..13 {
            port.command(1, request, of("a", "k"), None, 1).unwrap();
        }
        assert_eq!(drain(&mut port), 3);
    }

    #[test]
    fn a_refusal_for_a_taken_subscriptions_ids_leaves_its_tenant_and_one_before_it_was_taken_ends_it()
     {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.request_queue = 64);
        let mut port = runtime.edge(|| {}).unwrap();
        let a = SmallBytes::from("a");
        port.subscribe_for(1, 7, "a", "k", None).unwrap();
        assert_eq!(drain(&mut port), 1);
        assert_eq!(port.subscribed.get(&(0, 1, 7)), Some(&(a.clone(), true)));
        // A refusal for the same ids once the partition has taken the
        // subscription is of another request, and leaves it.
        let refused = |conn, request| EdgeEvent::Outcome {
            conn,
            request,
            outcome: Outcome::Refused(Refusal::overloaded(1)),
        };
        port.me.answer(refused(1, 7));
        assert!(port.poll().is_some_and(|event| event.target() == (1, 7)));
        assert!(port.subscribed.contains_key(&(0, 1, 7)));
        // One before is the subscribe's own, and ends it.
        port.subscribed.insert((0, 1, 8), (a.clone(), false));
        port.me.answer(refused(1, 8));
        assert!(port.poll().is_some_and(|event| event.target() == (1, 8)));
        assert!(!port.subscribed.contains_key(&(0, 1, 8)));
        // The answer to its unsubscribe ends the one taken.
        port.unsubscribe_for(1, 7, "a", "k").unwrap();
        assert_eq!(drain(&mut port), 1);
        assert!(port.subscribed.is_empty());
        drop(port);
        runtime.shutdown();
    }

    #[test]
    fn an_unsubscribe_waits_under_the_tenant_the_checks_gave_it_and_holds_up_that_tenant_only() {
        let gate = Arc::new(Gate::default());
        let runtime = held_with(&gate, 1, |cfg| cfg.edge_share = NonZeroUsize::new(8));
        let mut port = runtime.edge(|| {}).unwrap();
        hold_up(&mut port, &gate, "k");
        // The tenant holds what it may of the share, half of it.
        for request in 1..=4 {
            port.command(1, request, of("a", "k"), None, 1).unwrap();
        }
        assert!(port.command(1, 5, of("a", "k"), None, 1).is_err());

        // Its unsubscribes wait at the port, and hold up its own requests
        // only.
        port.unsubscribe_for(1, 10, "a", "k").unwrap();
        port.unsubscribe_for(1, 11, "a", "k").unwrap();
        assert_eq!(port.undropped(), 2);
        port.command(2, 1, of("b", "k"), None, 1).unwrap();
        let refusal = port.command(1, 6, of("a", "k"), None, 1).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.detail,
            "the tenant has its whole part of this edge's share of the partition's queue in use"
        );
        assert_eq!((port.tenant_refused(), port.share_refused()), (2, 0));

        // Once the partition takes its queue, the unsubscribes go and are
        // answered, and the tenant's slot is idle.
        gate.open();
        assert_eq!(drain(&mut port), 1 + 4 + 1 + 2);
        assert_eq!(port.undropped(), 0);
        port.places.let_go(0, port.shared.parts[0].tx.taken());
        assert!(no_tenant_counted(&port.places, 0));
    }

    #[test]
    fn with_no_port_the_embedding_programs_calls_leave_its_count_alone() {
        let gate = Arc::new(Gate::default());
        let runtime = held(&gate);
        let handle = runtime.handle();
        let embedded = &runtime.shared.parts[0].embedded;
        // The first call holds the partition's thread at the gate, and the
        // others wait in its queue: with no port, none of them is counted.
        let mut calls = vec![handle.command("k", WAIT)];
        wait_for("the partition to take the first call", || {
            gate.waiting.load(Ordering::SeqCst) == 1
        });
        calls.extend((0..4).map(|_| handle.command("k", 1)));
        assert_eq!(handle.queued(0), 4);
        assert_eq!(embedded.places(), 0, "a call with no port was counted");
        // Once a port is made the calls are counted, and those queued before
        // it stand outside the share until the partition takes them.
        let port = runtime.edge(|| {}).unwrap();
        calls.extend((0..2).map(|_| handle.command("k", 1)));
        assert_eq!(embedded.places(), 2);
        // The partition gives back the places of those counted, and only
        // theirs.
        gate.open();
        for call in calls {
            let Ok(outcome) = call.wait_timeout(LONG) else {
                panic!("a call was never answered");
            };
            assert!(matches!(outcome, Outcome::Accepted { .. }));
        }
        wait_for("the places to be given back", || embedded.places() == 0);
        drop(port);
        runtime.shutdown();
    }

    #[test]
    fn the_mark_of_a_counted_call_leaves_a_token_three_words_long() {
        assert_eq!(std::mem::size_of::<crate::request::Token<Held>>(), 24);
    }

    #[test]
    fn a_tenants_count_in_the_queue_goes_with_its_marks_and_leaves_no_tenant_behind() {
        let (a, b, none) = (
            SmallBytes::from("a"),
            SmallBytes::from("b"),
            SmallBytes::new(),
        );
        let mut places = Places::new(1, 16, 1, Some(8), None).with_tenant_share(Some(2));
        assert_eq!(places.part(8), Some(2));
        for (mark, tenant) in [(1u64, &a), (2, &a), (3, &none), (4, &b)] {
            places.admit(0, tenant, 1, 1, || 0).unwrap();
            places.queued_for(0, mark, tenant.clone());
        }
        assert_eq!(
            (places.in_queue_of(0, &a), places.in_queue_of(0, &b)),
            (2, 1)
        );
        // At its part a tenant's count is looked at again against what the
        // partition has taken: with none taken it is refused, and another
        // tenant is not.
        assert!(places.admit(0, &a, 1, 1, || 0).is_err());
        assert!(places.admit(0, &b, 1, 1, || 0).is_ok());
        assert_eq!((places.tenant_refused, places.share_refused), (1, 0));
        // Once the partition has taken the first request, one of the
        // tenant's places is back.
        assert!(places.admit(0, &a, 1, 1, || 1).is_ok());
        assert_eq!(places.in_queue_of(0, &a), 1);
        // Once it has taken them all, no tenant is left counted.
        places.let_go(0, 4);
        assert!(no_tenant_counted(&places, 0));
        assert_eq!(places.in_queue(0, 4), 0);

        // A part that is the whole share counts no tenant, and the share
        // alone bounds one.
        let mut whole = Places::new(1, 16, 1, Some(2), None).with_tenant_share(Some(2));
        assert_eq!(whole.part(2), None);
        assert!(!whole.counts_tenants());
        for mark in 1..=2 {
            whole.admit(0, &a, 1, 1, || 0).unwrap();
            whole.queued_for(0, mark, a.clone());
        }
        assert!(whole.in_queue_by_tenant[0].is_empty() && whole.slots[0].counted.len() == 1);
        let refusal = whole.admit(0, &a, 1, 1, || 0).unwrap_err();
        assert_eq!(
            refusal.detail,
            "this edge has its whole share of the partition's queue in use"
        );

        // By default a tenant's part is half the share, and at least one.
        let default = Places::new(1, 64, 1, None, None);
        assert!(default.counts_tenants());
        assert_eq!(
            (default.part(28), default.part(3), default.part(1)),
            (Some(14), Some(1), None)
        );
    }

    #[test]
    fn the_bytes_of_blob_jobs_go_with_their_marks_and_a_slot_given_again_starts_with_none() {
        let (a, b) = (SmallBytes::from("a"), SmallBytes::from("b"));
        // One partition, then a blob queue of 64 jobs and 4,096 bytes: one
        // port has (4,096 - 512) / 2 = 1,792 of the bytes, and a tenant
        // alone 896.
        let mut places = Places::new(1, 16, 1, None, None).with_blob_queue(Some((64, 4_096)));
        let blob = places
            .admit_blob(&a, 1_024, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        // A blob larger than a tenant's part counts as the part.
        assert_eq!((blob.at, blob.bytes), (1, 896));
        places.blob_queued(blob, 1);
        // A load counts no bytes, and a job let in but not queued counts
        // nothing.
        let load = places
            .admit_blob(&b, 0, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        places.blob_queued(load, 2);
        let unqueued = places
            .admit_blob(&b, 100, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        places.unused(unqueued.at, unqueued.slot);
        let bytes = &places.blob_bytes;
        assert_eq!(bytes.marks.len(), places.in_queue[1].len());
        assert_eq!(
            (
                bytes.total,
                bytes.of(Some(blob.slot)),
                bytes.of(Some(load.slot))
            ),
            (896, 896, 0)
        );
        let refusal = places
            .admit_blob(&a, 1, 1, LoneBlob::Share, 1, || 0)
            .unwrap_err();
        assert_eq!(
            refusal.detail,
            "the tenant has its whole part of this edge's share of the blob queue's bytes in use"
        );

        // Once the workers have taken both, their bytes go with their
        // marks, and the tenants' slots are idle: b finds its own again,
        // and a's, given to another tenant, starts with no bytes.
        places.let_go(1, 2);
        let bytes = &places.blob_bytes;
        assert_eq!((bytes.total, bytes.marks.len()), (0, 0));
        assert!(no_tenant_counted(&places, 1));
        let again = places
            .admit_blob(&b, 10, 1, LoneBlob::Share, 1, || 2)
            .unwrap()
            .unwrap();
        assert_eq!(again.slot, load.slot);
        places.blob_queued(again, 3);
        let c = SmallBytes::from("c");
        let other = places
            .admit_blob(&c, 10, 1, LoneBlob::Share, 1, || 2)
            .unwrap()
            .unwrap();
        assert_eq!(other.slot, blob.slot);
        assert_eq!(places.blob_bytes.of(Some(other.slot)), 0);
        assert_eq!(places.in_queue_by_tenant[1].get(a.as_slice()), None);
        places.blob_queued(other, 4);
        the_slots_add_up(&places, 1);

        // With too few places to count tenants by, the bytes are not
        // counted by tenant either: a queue of 2 jobs leaves one port 1.
        let mut few = Places::new(1, 16, 1, None, None).with_blob_queue(Some((2, 4_096)));
        let blob = few
            .admit_blob(&a, 1_024, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        assert_eq!((blob.slot, blob.bytes), (NO_TENANT, 896));

        // A bound past what the sums may hold counts as a quarter of a
        // usize, and the rule's sums stay within one.
        let mut huge = Places::new(1, 16, 1, None, None).with_blob_queue(Some((64, u64::MAX)));
        let blob = huge
            .admit_blob(&a, usize::MAX, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        huge.blob_queued(blob, 1);
        assert!(
            huge.admit_blob(&a, usize::MAX, 1, LoneBlob::Share, 1, || 0)
                .is_err()
        );
        assert!(
            huge.admit_blob(&b, usize::MAX, 1, LoneBlob::Share, 1, || 0)
                .is_err()
        );
        assert!(huge.admit_blob(&b, 1, 1, LoneBlob::Share, 1, || 0).is_ok());
    }

    #[test]
    fn lone_blob_share_keeps_at_least_one_place_from_two_up() {
        assert_eq!(lone_blob_share(1), usize::MAX);
        assert_eq!(lone_blob_share(2), 1);
        assert_eq!(lone_blob_share(4), 3);
        assert_eq!(lone_blob_share(8), 7);
        assert_eq!(lone_blob_share(16), 14);
        assert_eq!(lone_blob_share(64), 56);
        assert_eq!(lone_blob_share(1_024), 896);
    }

    #[test]
    fn a_mark_keeps_its_count_and_its_tenants_slot_in_eight_bytes() {
        assert_eq!(std::mem::size_of::<TenantMark>(), 8);
    }

    #[test]
    fn what_counting_tenants_places_in_the_queue_costs_a_request() {
        let rounds: u64 = 200_000;
        let window: u64 = 4_096;
        for tenants in [1u64, 64] {
            let mut places = Places::new(8, 16_384, 1, None, None);
            let names: Vec<SmallBytes> = (0..tenants)
                .map(|n| SmallBytes::from(format!("tenant-{n}").as_str()))
                .collect();
            let started = Instant::now();
            for request in 0..rounds {
                let partition = (request % 8) as PartitionId;
                // The partitions take each request `window` requests later.
                let taken = request.saturating_sub(window);
                let tenant = &names[(request % tenants) as usize];
                // Counted under the slot admit gives, as a port does.
                let slot = places.admit(partition, tenant, 1, 1, || taken).unwrap();
                places.queued_in(partition, request + 1, slot);
            }
            let took = started.elapsed();
            for partition in 0..8 {
                places.let_go(partition, rounds);
                assert!(no_tenant_counted(&places, partition as usize));
            }
            println!(
                "MEASURE edge places, 8 partitions, {tenants} tenants counted in the queue: {} ns a request to admit and count, with {window} waiting",
                took.as_nanos() / u128::from(rounds)
            );
        }
    }

    #[test]
    fn what_counting_tenants_with_long_names_whose_slots_come_and_go_costs_a_request() {
        let rounds: u64 = 200_000;
        // Names of 36 bytes, as the text of a UUID is.
        let named =
            |n: u64| SmallBytes::from(format!("{n:08x}-0000-4000-8000-000000000000").as_str());
        for (partitions, queue, tenants, window, label) in [
            (
                8,
                16_384,
                1,
                4_096,
                "8 partitions, 1 tenant counted in the queue, 4096 waiting",
            ),
            (
                1,
                16,
                1,
                0,
                "1 partition, 1 tenant, its marks let go each time the port is at its part",
            ),
            (
                1,
                16,
                64,
                0,
                "1 partition, 64 tenants in turn, their marks let go each time the port nears its share",
            ),
        ] {
            let mut places = Places::new(partitions, queue, 1, None, None);
            let names: Vec<SmallBytes> = (0..tenants).map(named).collect();
            assert!(names.iter().all(|name| name.len() == 36));
            let started = Instant::now();
            for request in 0..rounds {
                let partition = (request % partitions as u64) as PartitionId;
                // The partitions take each request `window` requests later:
                // with none, everything sent before is taken, and its marks
                // go the next time the port looks.
                let taken = request.saturating_sub(window);
                let tenant = &names[(request % tenants) as usize];
                let slot = places.admit(partition, tenant, 1, 1, || taken).unwrap();
                places.queued_in(partition, request + 1, slot);
            }
            let took = started.elapsed();
            for partition in 0..partitions {
                places.let_go(partition as PartitionId, rounds);
                the_slots_add_up(&places, partition);
                assert_eq!(places.in_queue(partition as PartitionId, rounds), 0);
            }
            println!(
                "MEASURE edge places, 36-byte names, {label}: {} ns a request to admit and count",
                took.as_nanos() / u128::from(rounds)
            );
        }
    }

    #[test]
    fn a_request_id_used_again_keeps_its_tenants_counts_until_the_last_answer_when_they_differ() {
        let mut places = Places::new(2, 16, 1, Some(4), Some(4));
        let count = |places: &Places, tenant: &str| {
            places.tenants.get(tenant.as_bytes()).copied().unwrap_or(0)
        };
        // Two requests under one id, counted alike: each answer gives one
        // back.
        places.sent((1, 7), false, "t".into());
        places.sent((1, 7), false, "t".into());
        assert_eq!(count(&places, "t"), 2);
        places.answered((1, 7), false);
        assert_eq!(count(&places, "t"), 1);
        places.answered((1, 7), false);
        assert_eq!(count(&places, "t"), 0);
        assert!(places.tenants.is_empty());
        assert!(places.waiting.is_empty());

        // Under one id for two tenants, an answer cannot tell which of them
        // it is for, so both counts stay until both are answered: the counts
        // are too high for a while, and never too low.
        places.sent((1, 8), false, "t".into());
        places.sent((1, 8), false, "u".into());
        places.answered((1, 8), false);
        assert_eq!((count(&places, "t"), count(&places, "u")), (1, 1));
        places.answered((1, 8), false);
        assert!(places.tenants.is_empty());
        assert!(places.waiting.is_empty());

        // An answer under an id with nothing waiting changes nothing.
        places.sent((1, 9), false, "t".into());
        places.answered((9, 9), false);
        assert_eq!(count(&places, "t"), 1);
        // A request's place in the queue is not its tenant's count: an
        // answer gives back none, and the partition's taking it gives back
        // no count.
        places.queued(0, 1);
        places.answered((1, 9), false);
        assert_eq!((places.in_queue(0, 0), count(&places, "t")), (1, 0));
        places.sent((1, 10), false, "t".into());
        assert_eq!((places.in_queue(0, 1), count(&places, "t")), (0, 1));
    }

    #[test]
    fn a_blob_job_counts_only_for_its_tenant_and_only_its_own_answer_gives_it_back() {
        let mut places = Places::new(1, 16, 1, Some(4), Some(2));
        let tenant = SmallBytes::from("t");
        places.sent((1, 1), true, tenant.clone());
        places.queued(0, 1);
        places.sent((1, 2), false, tenant.clone());
        assert_eq!(
            places.in_queue(0, 0),
            1,
            "the blob job is in no partition's queue"
        );
        assert!(places.admit_tenant(&tenant, 1).is_err());
        assert!(places.admit(0, &tenant, 1, 1, || 0).is_err());
        assert!(places.admit(0, &SmallBytes::from("u"), 1, 1, || 0).is_ok());
        // An answer from a partition under the blob job's id is not the
        // blob job's.
        places.answered((1, 1), false);
        assert_eq!(places.tenants.get(b"t".as_slice()), Some(&2));
        places.answered((1, 1), true);
        assert_eq!(places.tenants.get(b"t".as_slice()), Some(&1));
        assert!(places.admit_tenant(&tenant, 1).is_ok());
        assert_eq!(places.tenant_refused, 2);
        // A blob job counted under no tenant is not kept at all.
        places.sent((1, 3), true, SmallBytes::new());
        assert!(places.blobs.is_empty());
    }

    #[test]
    fn with_no_tenants_counted_nothing_is_kept_by_request_and_only_the_partition_gives_places_back()
    {
        let mut places = Places::new(2, 16, 1, Some(2), None);
        let none = SmallBytes::new();
        places.queued(0, 1);
        places.sent((1, 7), false, none.clone());
        places.queued(0, 2);
        places.sent((1, 7), false, none.clone());
        places.sent((1, 8), true, none.clone());
        assert!(places.waiting.is_empty() && places.blobs.is_empty());
        assert!(places.admit(0, &none, 1, 1, || 0).is_err());
        assert!(
            places.admit(1, &none, 1, 1, || 0).is_ok(),
            "another partition does not count"
        );
        // Answers give back no place, a blob job's or a partition's.
        places.answered((1, 8), true);
        places.answered((1, 7), false);
        places.answered((1, 7), false);
        assert_eq!(places.in_queue(0, 0), 2);
        assert!(places.admit(0, &none, 1, 1, || 0).is_err());
        // Once the partition has taken the first, its place is back.
        assert!(places.admit(0, &none, 1, 1, || 1).is_ok());
        assert_eq!((places.in_queue(0, 1), places.in_queue(0, 2)), (1, 0));
        assert_eq!(places.share_refused, 2);
    }

    #[test]
    fn the_partitions_count_is_read_only_at_the_share_and_counts_wrap() {
        let mut places = Places::new(1, 16, 1, Some(2), None);
        let none = SmallBytes::new();
        // Counts wrap at the top of a `u64`, and are compared by their
        // difference.
        places.queued(0, u64::MAX);
        places.queued(0, 0);
        assert!(places.admit(0, &none, 1, 1, || u64::MAX - 1).is_err());
        assert!(places.admit(0, &none, 1, 1, || u64::MAX).is_ok());
        assert_eq!(places.in_queue(0, u64::MAX), 1);
        assert_eq!(places.in_queue(0, 0), 0);
        // Below the share, the partition's count is not read.
        let mut read = false;
        assert!(
            places
                .admit(0, &none, 1, 1, || {
                    read = true;
                    0
                })
                .is_ok()
        );
        assert!(!read);
    }

    #[test]
    fn counts_are_compared_across_the_top_of_32_bits() {
        let none = SmallBytes::new();
        let top = 1u64 << 32;
        // Marks on both sides of 2^32.
        let mut places = Places::new(1, 16, 1, Some(3), None);
        places.queued(0, top - 1);
        places.queued(0, top);
        places.queued(0, top + 1);
        assert_eq!(
            [top - 2, top - 1, top, top + 1].map(|taken| places.in_queue(0, taken)),
            [3, 2, 1, 0]
        );
        assert!(places.admit(0, &none, 1, 1, || top - 2).is_err());
        assert!(places.admit(0, &none, 1, 1, || top - 1).is_ok());
        assert_eq!(places.in_queue(0, top - 1), 2);

        // A mark more than 2^32 after the oldest one kept. A queue holds far
        // fewer than 2^31, so the partition has taken every request 2^31 or
        // more before it; the others are counted as they were.
        let mut places = Places::new(1, 16, 1, Some(2), None);
        places.queued(0, 7);
        places.queued(0, top - 3);
        places.queued(0, top + 9);
        assert_eq!(
            [top - 4, top - 3, top + 8, top + 9].map(|taken| places.in_queue(0, taken)),
            [2, 1, 1, 0]
        );
        assert!(places.admit(0, &none, 1, 1, || top + 8).is_ok());
    }

    #[test]
    fn a_mark_the_partition_took_long_ago_is_out_however_far_behind_it_is() {
        let none = SmallBytes::new();
        // A port sent one request and then none while the partition took
        // 2^31 or more from other ports: the request is out, and the port
        // has its whole share again.
        for behind in [
            1u64 << 31,
            (1 << 31) + 1,
            (1 << 32) - 1,
            1 << 32,
            (1 << 32) + 1,
            3 << 32,
        ] {
            let mut places = Places::new(1, 16, 1, Some(1), None);
            places.queued(0, 5);
            assert_eq!(places.in_queue(0, 5 + behind), 0, "{behind} behind");
            assert!(
                places.admit(0, &none, 1, 1, || 5 + behind).is_ok(),
                "{behind} behind"
            );
        }
    }

    /// Checks that the slots of the queue counted at `at` add up: no slot
    /// is free twice, no two tenants share a slot, each tenant's slot holds
    /// its name, and each slot counts as many marks as the queue keeps under
    /// it, and as many bytes in the blob queue, so that no count has
    /// wrapped; a slot with marks is its tenant's.
    fn the_slots_add_up(places: &Places, at: usize) {
        let slots = &places.slots[at];
        let mut free = slots.free.clone();
        free.sort_unstable();
        free.dedup();
        assert_eq!(free.len(), slots.free.len(), "a slot is free twice");
        let by_tenant = &places.in_queue_by_tenant[at];
        let mut held: Vec<u32> = by_tenant.values().copied().collect();
        held.sort_unstable();
        held.dedup();
        assert_eq!(held.len(), by_tenant.len(), "two tenants share a slot");
        for (tenant, &slot) in by_tenant {
            assert_eq!(slots.counted[slot as usize].tenant, *tenant);
        }
        let marks = &places.in_queue[at];
        let blobs = places
            .blob_queue
            .is_some_and(|(blobs, _)| blobs as usize == at);
        for (slot, counted) in slots.counted.iter().enumerate().skip(1) {
            // An idle slot is listed to be given again, once; a listed slot
            // may have been counted under again since.
            assert_eq!(
                counted.listed,
                free.contains(&(slot as u32)),
                "slot {slot}'s listing"
            );
            assert!(
                !counted.idle() || counted.listed,
                "slot {slot} is idle and not listed"
            );
            let kept = marks.marks.iter().filter(|mark| mark.slot as usize == slot);
            assert_eq!(counted.in_queue, kept.count(), "slot {slot}'s count");
            if counted.in_queue > 0 {
                assert_eq!(
                    by_tenant.get(counted.tenant.as_slice()),
                    Some(&(slot as u32)),
                    "slot {slot} has marks and is not its tenant's"
                );
            }
            if blobs {
                let bytes = places.blob_bytes.marks.iter();
                let bytes = bytes.filter(|(of, _)| *of as usize == slot).map(|(_, b)| b);
                assert_eq!(places.blob_bytes.of(Some(slot as u32)), bytes.sum());
            }
        }
        let named = marks.marks.iter().filter(|mark| mark.slot != NO_TENANT);
        assert_eq!(marks.named, named.count());
    }

    /// Whether no tenant is counted in the queue at `at`: every slot is
    /// idle, whatever tenant it keeps.
    fn no_tenant_counted(places: &Places, at: usize) -> bool {
        let slots = &places.slots[at].counted;
        let idle = slots.iter().skip(1).all(Counted::idle);
        idle && places.in_queue_by_tenant[at].len() < slots.len()
    }

    /// A count from the base of the marks that does not fit in 32 bits:
    /// the oldest mark is at 1, and the next is 2^32 + 1 after it.
    const FAR: u64 = 1 + (1 << 32) + 1;

    #[test]
    fn a_mark_that_moves_the_base_keeps_its_tenants_slot_which_is_given_up_once() {
        let t = SmallBytes::from("t");
        let mut places = Places::new(1, 16, 1, Some(8), None);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, 1, slot);
        // Queuing the next moves the base past the first, which goes; the
        // tenant keeps its slot for the mark being counted.
        assert_eq!(places.admit(0, &t, 1, 1, || 0).unwrap(), slot);
        places.queued_in(0, FAR, slot);
        the_slots_add_up(&places, 0);
        assert_eq!(places.in_queue_of(0, &t), 1);
        assert!(!places.slots[0].free.contains(&slot));
        // Once it goes too, the slot is idle, and listed once.
        places.let_go(0, FAR);
        the_slots_add_up(&places, 0);
        assert_eq!(places.in_queue_of(0, &t), 0);
        assert_eq!(places.slots[0].free, [slot]);
    }

    #[test]
    fn a_tenant_finds_its_idle_slot_as_it_was_and_slots_stay_as_few_as_the_tenants_counted_at_once()
    {
        let tenant =
            |n: u64| SmallBytes::from(format!("{n:08x}-0000-4000-8000-000000000000").as_str());
        let mut places = Places::new(1, 16, 1, Some(8), None);
        let t = tenant(0);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, 1, slot);
        places.let_go(0, 1);
        the_slots_add_up(&places, 0);
        assert!(places.slots[0].counted[slot as usize].idle());
        // Its next request finds the slot it left, still its own, and
        // counts under it again, the slot still listed.
        assert_eq!(places.admit(0, &t, 1, 1, || 1).unwrap(), slot);
        places.queued_in(0, 2, slot);
        assert_eq!(places.in_queue_by_tenant[0].get(t.as_slice()), Some(&slot));
        the_slots_add_up(&places, 0);
        // A tenant with no slot passes over it, counted, and takes a new one.
        let u = tenant(1);
        let other = places.admit(0, &u, 1, 1, || 1).unwrap();
        assert_ne!(other, slot);
        places.queued_in(0, 3, other);
        the_slots_add_up(&places, 0);

        // A thousand tenants in turn. The port counts at most its share of
        // 8 at once, so at most 8 tenants are counted at once: each new one
        // takes an idle slot from another, and no more than 9 slots are
        // ever made, the first of them the slot of no tenant's.
        let mut mark = 3;
        for n in 2..1_002 {
            let next = tenant(n);
            let slot = places.admit(0, &next, 1, 1, || mark - 2).unwrap();
            mark += 1;
            places.queued_in(0, mark, slot);
            the_slots_add_up(&places, 0);
        }
        places.let_go(0, mark);
        the_slots_add_up(&places, 0);
        assert!(no_tenant_counted(&places, 0));
        assert!(
            places.slots[0].counted.len() <= 9,
            "{} slots",
            places.slots[0].counted.len()
        );
        assert!(places.in_queue_by_tenant[0].len() < places.slots[0].counted.len());
    }

    #[test]
    fn letting_go_after_a_mark_that_moved_the_base_takes_no_count_below_none() {
        let (t, u) = (SmallBytes::from("t"), SmallBytes::from("u"));
        let mut places = Places::new(1, 16, 1, Some(8), None);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, 1, slot);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, FAR, slot);
        // Another tenant's request, then all of them taken.
        let other = places.admit(0, &u, 1, 1, || 0).unwrap();
        places.queued_in(0, FAR + 1, other);
        places.let_go(0, FAR + 1);
        let counts = places.slots[0]
            .counted
            .iter()
            .map(|counted| counted.in_queue);
        assert!(counts.into_iter().all(|count| count == 0));
        the_slots_add_up(&places, 0);
    }

    #[test]
    fn a_tenant_after_a_mark_that_moved_the_base_counts_under_a_slot_of_its_own() {
        let (t, u) = (SmallBytes::from("t"), SmallBytes::from("u"));
        let mut places = Places::new(1, 16, 1, Some(8), None);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, 1, slot);
        let slot = places.admit(0, &t, 1, 1, || 0).unwrap();
        places.queued_in(0, FAR, slot);
        let other = places.admit(0, &u, 1, 1, || 0).unwrap();
        assert_ne!(other, slot, "two tenants share a count");
        places.queued_in(0, FAR + 1, other);
        the_slots_add_up(&places, 0);
        assert_eq!(
            (places.in_queue_of(0, &t), places.in_queue_of(0, &u)),
            (1, 1)
        );
    }

    #[test]
    fn a_blob_job_that_moves_the_base_keeps_its_tenants_slot_and_bytes() {
        let (t, u) = (SmallBytes::from("t"), SmallBytes::from("u"));
        let mut places = Places::new(1, 16, 1, None, None).with_blob_queue(Some((64, 4_096)));
        let blob = places
            .admit_blob(&t, 100, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        places.blob_queued(blob, 1);
        let again = places
            .admit_blob(&t, 100, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        assert_eq!(again.slot, blob.slot);
        places.blob_queued(again, FAR);
        the_slots_add_up(&places, 1);
        assert_eq!(places.blob_bytes.of(Some(blob.slot)), 100);
        // Another tenant's job counts under a slot of its own, with its own
        // bytes.
        let other = places
            .admit_blob(&u, 10, 1, LoneBlob::Share, 1, || 0)
            .unwrap()
            .unwrap();
        assert_ne!(other.slot, blob.slot, "two tenants share a count");
        places.blob_queued(other, FAR + 1);
        the_slots_add_up(&places, 1);
        assert_eq!(places.blob_bytes.of(Some(other.slot)), 10);
        // Once the workers have taken them all, nothing is counted, and no
        // count went below none.
        places.let_go(1, FAR + 1);
        the_slots_add_up(&places, 1);
        assert_eq!(places.blob_bytes.total, 0);
        let counts = places.slots[1]
            .counted
            .iter()
            .map(|counted| counted.in_queue);
        assert!(counts.into_iter().all(|count| count == 0));
    }

    #[test]
    fn marks_are_counted_from_the_queues_64_bit_positions_past_2_to_the_32_on_every_target() {
        // A queue's positions are 64 bits wide on every target, and a port's
        // marks are counted from them as they are: across 2^31, 2^32 and
        // 2^33, and far past them, with the base of the marks set just below
        // the first, and with it left at none, so that the first mark moves
        // it.
        let (t, none) = (SmallBytes::from("t"), SmallBytes::new());
        for start in [1u64 << 31, 1 << 32, 1 << 33, 1 << 62].map(|top| top - 2) {
            for base in [start, 0] {
                let mut places = Places::new(1, 16, 1, Some(8), None);
                places.in_queue[0].base = base;
                // The partition takes each request four requests later.
                for request in 0..16u64 {
                    let tenant = if request % 2 == 0 { &t } else { &none };
                    let taken = start + request.saturating_sub(4);
                    let slot = places.admit(0, tenant, 1, 1, || taken).unwrap();
                    places.queued_in(0, start + request + 1, slot);
                    the_slots_add_up(&places, 0);
                    assert!(
                        places.in_queue(0, taken) <= 5,
                        "from {start}, base {base}, request {request}"
                    );
                }
                assert_eq!(places.in_queue(0, start + 12), 4);
                places.let_go(0, start + 16);
                assert_eq!(places.in_queue(0, start + 16), 0);
                the_slots_add_up(&places, 0);
            }
        }
    }

    #[test]
    #[should_panic(expected = "a queue of more than 2^30 places")]
    fn a_queue_of_more_places_than_marks_can_count_is_refused() {
        Places::new(1, (1 << 30) + 1, 1, None, None);
    }

    #[test]
    #[should_panic(expected = "a queue of more than 2^30 places")]
    fn a_blob_queue_of_more_places_than_marks_can_count_is_refused() {
        Places::new(1, 16, 1, None, None).with_blob_queue(Some(((1 << 30) + 1, 0)));
    }

    #[test]
    fn what_counting_places_costs_a_request() {
        let rounds: u64 = 200_000;
        let window: u64 = 4_096;
        for (partitions, limit, label) in [
            (8, None, "8 partitions, no tenants"),
            (8, Some(1 << 20), "8 partitions, one tenant counted"),
            (1, None, "1 partition, no tenants"),
        ] {
            let mut places = Places::new(partitions, 16_384, 1, None, limit);
            let tenant = match limit {
                Some(_) => SmallBytes::from("tenant-a"),
                None => SmallBytes::new(),
            };
            let started = Instant::now();
            for request in 0..rounds {
                let partition = (request % partitions as u64) as PartitionId;
                // The partitions take each request `window` requests later.
                let taken = request.saturating_sub(window);
                places.admit(partition, &tenant, 1, 1, || taken).unwrap();
                places.queued(partition, request + 1);
                places.sent((1, request), false, tenant.clone());
                if request >= window {
                    places.answered((1, request - window), false);
                }
            }
            let took = started.elapsed();
            for request in rounds - window..rounds {
                places.answered((1, request), false);
            }
            for partition in 0..partitions {
                assert_eq!(places.in_queue(partition as PartitionId, rounds), 0);
            }
            assert!(places.waiting.is_empty() && places.tenants.is_empty());
            println!(
                "MEASURE edge places, {label}: {} ns a request to admit, count and give back, with {window} waiting",
                took.as_nanos() / u128::from(rounds)
            );
        }
    }

    #[test]
    fn a_share_set_above_the_queue_counts_as_the_queue_and_keeps_no_more_marks_than_it() {
        let queue = 8;
        let mut places = Places::new(1, queue, 1, Some(usize::MAX), None);
        assert_eq!(places.share_and_part(1).0, queue);
        let tenant = SmallBytes::new();
        // The partition takes each request four requests later, and the
        // port sends many more than the queue holds.
        for request in 0..10_000u64 {
            let taken = request.saturating_sub(4);
            places.admit(0, &tenant, 1, 1, || taken).unwrap();
            places.queued(0, request + 1);
            assert!(
                places.in_queue[0].len() <= queue,
                "{} marks kept after {request} requests",
                places.in_queue[0].len()
            );
        }
        assert_eq!(places.in_queue(0, 10_000), 0);
    }

    /// Stores `data` for `tenant` through `port` and waits for the answer.
    fn store_for(
        port: &mut EdgePort<Held>,
        request: u64,
        tenant: &'static [u8],
        data: Vec<u8>,
    ) -> Result<BlobRef, Refusal> {
        port.store_blob_for(1, request, Bytes::from_static(tenant), Bytes::from(data))
            .unwrap();
        let deadline = Instant::now() + LONG;
        loop {
            match port.poll() {
                Some(EdgeEvent::BlobStored {
                    request: answered,
                    result,
                    ..
                }) if answered == request => return result,
                Some(_) => panic!("no other answer was asked for"),
                None => {
                    assert!(Instant::now() < deadline, "the blob was never stored");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    #[test]
    fn a_tenant_past_the_bytes_it_may_add_is_told_its_limit_and_not_to_try_again() {
        let config = zr_blob::BlobConfig {
            scope: zr_blob::BlobScope::TenantKeyed {
                secret: zr_blob::BlobSecret::new([3u8; 32]),
            },
            max_added_bytes_per_tenant: Some(100),
            ..zr_blob::BlobConfig::default()
        };
        let runtime = Runtime::builder(Held {
            gate: Arc::new(Gate::default()),
        })
        .memory()
        .blobs(zr_blob::MemBlobStore::with_config(config).unwrap())
        .start()
        .unwrap();
        let mut port = runtime.edge(|| {}).unwrap();
        store_for(&mut port, 1, b"a", vec![1; 60]).expect("within the limit");
        let refusal = store_for(&mut port, 2, b"a", vec![2; 60]).unwrap_err();
        // The count starts again only when the store is opened again, so
        // trying again would be refused again.
        assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
        assert_eq!(refusal.retry_after_ms, 0, "{refusal:?}");
        assert!(refusal.detail.contains("may add 100"), "{refusal:?}");
        // A smaller blob still fits, and another tenant's bytes are its own.
        store_for(&mut port, 3, b"a", vec![3; 40]).expect("up to the limit");
        store_for(&mut port, 4, b"b", vec![4; 60]).expect("another tenant");
    }

    #[test]
    fn subscribe_with_rejects_after_incarnation_without_after() {
        let runtime = Runtime::builder(Held {
            gate: Arc::new(Gate::default()),
        })
        .memory()
        .start()
        .unwrap();
        let mut port = runtime.edge(|| {}).unwrap();
        let err = port
            .subscribe_with(1, 1, "", "topic", None, Some(0), None)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::BadMessage, "{err:?}");
        runtime.shutdown();
    }

    #[test]
    fn edge_shared_enforces_item_limit_and_preserves_answer_room() {
        use std::collections::VecDeque;
        use std::sync::atomic::AtomicBool;
        use zr_base::mpsc;

        let (tx, mut rx) = mpsc::channel(8);
        let shared = super::EdgeShared::<Held> {
            tx,
            spilled: Mutex::new(VecDeque::new()),
            has_spilled: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            notify: Box::new(|| {}),
            item_limit: 4,
            resident_partition: None,
            path_counts: super::AtomicPathCounts::default(),
            #[cfg(feature = "latency-breakdown")]
            stamps: crate::breakdown::InFlightStamps::new(),
        };
        let event = |req| EdgeEvent::Outcome {
            conn: 1,
            request: req,
            outcome: Outcome::Unsubscribed,
        };

        // Catch-up items fill up to half of `item_limit`, then defer.
        assert!(shared.early_item_released(event(1), None).is_ok());
        assert!(shared.early_item_released(event(2), None).is_ok());
        assert!(shared.early_item_released(event(3), None).is_err());

        // Live items still fit up to `item_limit`, then hand back.
        assert!(shared.item_released(event(3), None).is_ok());
        assert!(shared.item_released(event(4), None).is_ok());
        assert!(shared.item_released(event(5), None).is_err());
        assert_eq!(shared.tx.len(), 4);

        // Notices at `item_limit` spill instead of consuming answer room, while
        // answers still push directly into the reserved half of the queue.
        shared.notice_released(event(6), None);
        assert!(shared.has_spilled.load(Ordering::SeqCst));
        assert_eq!(shared.spilled.lock().unwrap().len(), 1);
        assert_eq!(shared.tx.len(), 4);
        for req in 7..=10 {
            shared.answer_released(
                EdgeEvent::Outcome {
                    conn: 1,
                    request: req,
                    outcome: Outcome::Refused(Refusal::overloaded(1)),
                },
                None,
            );
        }
        assert_eq!(shared.tx.len(), 8);
        assert_eq!(shared.spilled.lock().unwrap().len(), 1);

        // Once the queue drains below `item_limit`, live items are admitted
        // again, while catch-up still waits until the spilled list clears.
        for _ in 0..7 {
            assert!(rx.pop().is_some());
        }
        assert_eq!(shared.tx.len(), 1);
        assert!(shared.early_item_released(event(11), None).is_err());
        assert!(shared.item_released(event(11), None).is_ok());
    }
}
