//! The blob workers: a few threads that do blob store work for everyone, so
//! that no core that must not wait ever touches a file. Each takes the next
//! job when it is free, so a large blob being stored holds up only the
//! worker storing it. Jobs may finish in any order.
//!
//! The queue is bounded in jobs and, for the blobs that wait to be stored,
//! in bytes: no more may wait than one blob of the largest size for each
//! worker. A blob past either bound is refused at once as overloaded. A
//! blob counts until a worker takes it (DX11657).
//!
//! The bytes of the edge ports' blobs that wait are also counted by tenant,
//! over every port. The bytes that wait under no tenant's name, those of the
//! embedding program's blobs among them, count as one more tenant of their
//! own. Once a port has sent, or tried to send, a blob job of a
//! tenant's, or from a port that carries tenants, a port's blob is held by
//! the rule that holds a tenant in a partition's queue: its tenant may hold
//! at most half of what the others leave of the bytes that may wait, so that
//! one tenant, through one port or many, cannot keep another's blobs out.
//! From then on at least three blobs of the largest size may wait, whatever
//! the number of workers, so that a tenant can have one wait and leave
//! another tenant room for one of its own beside it. Until
//! then, with no tenant in sight, a port's blobs are held by the bound alone,
//! as the embedding program's always are.
//!
//! When uploads are staged, an upload is stored with an expiry, and the
//! first worker also sweeps: every `sweep_every` it removes the staged
//! blobs that expired before the pin followers' horizon, a bounded number
//! at a time (see `zr_engine::BlobPins`).
//!
//! A worker's calls into the blob store are guarded. If the store panics,
//! the caller is told so, and the worker does not use its handle onto the
//! store again: what the panic left of it cannot be trusted. The other
//! workers go on with theirs. Once none is left, the workers refuse every
//! job, so that no caller waits (DX11214).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::Thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_base::mpsc;
use zr_cluster::{
    AddressUse, BlobCopier, BlobDone, BlobMessage, BlobName, BlobOp, BlobOpId, BlobOutput,
    BlobRead, BlobStart, BlobStat as ClusterBlobStat, BlobWholeQuestion, Body, GroupArea,
    GroupRecord, MAX_REPLICAS, MemberRole, Members, Message, Role, Versions, retired_blob_notice,
};
use zr_core::{
    App, BlobRef, BlobStore, Lsn, Nanos, PartitionId, Refusal, RefusalCode, RefusalRoute,
    ScrubDamage, StoreError, Timestamp,
};
use zr_engine::{BlobPins, Wanted};

use crate::edge::EdgeEvent;
use crate::events::{EventKind, EventLevel, EventSink, OperationalEvent};
use crate::links::PeerLinks;
use crate::partition::panic_text;
use crate::scrub::{Paced, ScrubCounts};
use crate::shared::Shared;
use crate::slot::SlotTx;

// Built with `--cfg loom`, the bytes that wait, the mark that the ports carry
// tenants and the lock of the bytes by tenant are loom's, so that the model at
// the end of this file runs their code as it is.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicBool as MarkCell, AtomicU64 as ByteCell};
#[cfg(not(all(test, loom)))]
use std::sync::{Mutex as TenantLock, MutexGuard as TenantGuard};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool as MarkCell, AtomicU64 as ByteCell};
#[cfg(all(test, loom))]
use loom::sync::{Mutex as TenantLock, MutexGuard as TenantGuard};

pub(crate) enum StoreTo {
    Slot(SlotTx<Result<BlobRef, Refusal>>),
    Edge {
        edge: u32,
        generation: u16,
        conn: u64,
        request: u64,
    },
}

pub(crate) enum LoadTo {
    Slot(SlotTx<Result<Bytes, Refusal>>),
    Edge {
        edge: u32,
        generation: u16,
        conn: u64,
        request: u64,
    },
}

/// A job for the workers. The tenant is the one the gateway's checks gave
/// the request, or empty.
pub(crate) enum BlobJob {
    Store {
        to: StoreTo,
        tenant: Bytes,
        data: Bytes,
        partition: Option<PartitionId>,
    },
    Load {
        to: LoadTo,
        tenant: Bytes,
        blob: BlobRef,
        partition: Option<PartitionId>,
    },
}

impl BlobJob {
    /// The bytes the job keeps in memory while it waits in the queue: a
    /// blob to be stored. A load waits with a reference only.
    pub(crate) fn waits(&self) -> u64 {
        match self {
            BlobJob::Store { data, .. } => data.len() as u64,
            BlobJob::Load { .. } => 0,
        }
    }

    /// The size of the blob it stores or loads.
    pub(crate) fn blob_len(&self) -> u64 {
        match self {
            BlobJob::Store { data, .. } => data.len() as u64,
            BlobJob::Load { blob, .. } => blob.len,
        }
    }

    /// The tenant it is for.
    pub(crate) fn tenant(&self) -> &Bytes {
        match self {
            BlobJob::Store { tenant, .. } | BlobJob::Load { tenant, .. } => tenant,
        }
    }
}

/// The refusal of a blob larger than [`RuntimeConfig::max_blob`]: it is
/// made before any bound is looked at, since a job that can never be done
/// must not be told to try again.
///
/// [`RuntimeConfig::max_blob`]: crate::RuntimeConfig::max_blob
pub(crate) fn too_large() -> Refusal {
    Refusal::new(RefusalCode::TooLarge, "the blob is larger than the limit")
}

/// The high bit of [`BlobShared::embedded`]: set once the embedding program
/// has sent, or tried to send, a blob job on this runtime. The remaining bits
/// hold how many of its blob jobs are currently queued (at most
/// `blob_queue <= 2^30`, which fits even on 32-bit targets).
const EMBEDDED_SEEN: usize = 1 << (usize::BITS - 1);

/// Whether the embedding program uses the blob queue, and whether any of its
/// blob jobs is waiting in it right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EmbeddedBlobs {
    /// It has not sent, or tried to send, a blob job on this runtime.
    Never,
    /// It has used the queue before, and none of its jobs is waiting now.
    Idle,
    /// At least one of its blob jobs is waiting in the queue right now.
    Waiting,
}

/// Thread name of a group replica's peer blob copier worker.
pub(crate) const COPIER_THREAD: &str = "zr-blob-copy";

/// Thread name of a group replica's dedicated blob listing worker.
pub(crate) const NAMES_THREAD: &str = "zr-blob-list";

/// Highest peer message tag decoded as a [`BlobMessage`] (`64..=72`).
/// Higher tags stay in the unknown-tag path for forward compatibility during
/// rolling upgrades.
pub(crate) const LAST_BLOB_TAG: u8 = BlobMessage::LAST_TAG;

/// Whether skipped pin checkpoints persist `sync-<partition>.lsn` and trigger
/// wholeness sync. Enabled whenever blob replication is configured — even in a
/// single-member group — so growing from one member to two starts with
/// complete sync tracking.
pub(crate) const fn tracks_sync(replicates_blobs: bool) -> bool {
    replicates_blobs
}

/// Control event pushed by partition threads or `GroupControl` into the
/// node-wide `zr-blob-copy` thread's [`PartitionBlobHub`].
pub(crate) enum BlobControlEvent {
    AddPartition {
        partition: PartitionId,
        copier: Box<BlobCopier>,
        record_bytes: Bytes,
        first_view: u64,
        initial_sync: Option<Lsn>,
    },
    Members {
        partition: PartitionId,
        record: GroupRecord,
        record_bytes: Bytes,
        role: MemberRole,
        stint: u64,
        view: u64,
    },
    Proposed {
        partition: PartitionId,
        epoch: u32,
        proposed: Option<Members>,
    },
    Role {
        partition: PartitionId,
        role: Role,
        fence_view: u64,
        loading_open_entry: bool,
    },
    WholeQuestion {
        partition: PartitionId,
        question: Option<BlobWholeQuestion>,
    },
    Retired {
        partition: PartitionId,
        area: GroupArea,
    },
    DropPartition {
        partition: PartitionId,
    },
    Corrupt {
        partition: Option<PartitionId>,
        blob: BlobRef,
        expires: u64,
        quarantine_gen: u64,
    },
}

/// Maximum incoming peer blob frames drained per copier turn so local store
/// operations and timers are never starved.
const COPIER_PEER_BURST: usize = 64;

/// Maximum store operations executed per copier turn before checking for new
/// peer frames, shutdown, or timers.
const COPIER_OP_BURST: usize = 16;

/// Shortest tick interval for the peer blob copier thread (1 ms).
const MIN_COPIER_TICK: Nanos = 1_000_000;

/// Longest tick interval for the peer blob copier thread (10 ms).
const MAX_COPIER_TICK: Nanos = 10_000_000;

/// The most staged blobs one sweep removes. A sweep that removes this many
/// is run again at once, between jobs.
const SWEEP_BATCH: usize = 1024;

struct PendingOffer {
    id: u64,
    partition: Option<PartitionId>,
    blob: BlobRef,
    sha256: [u8; 32],
    expires: u64,
}

struct PendingLoad {
    id: u64,
    partition: Option<PartitionId>,
    blob: BlobRef,
}

struct GroupBlobState {
    next_offer_id: u64,
    next_load_id: u64,
    pending_offers: VecDeque<PendingOffer>,
    offer_waiters: HashMap<u64, StoreTo>,
    pending_loads: VecDeque<PendingLoad>,
    load_waiters: HashMap<u64, (LoadTo, Bytes, BlobRef)>,
    control: VecDeque<BlobControlEvent>,
    closed: bool,
    stop_refusal: Option<Refusal>,
}

impl Default for GroupBlobState {
    fn default() -> GroupBlobState {
        GroupBlobState {
            next_offer_id: 1,
            next_load_id: 1,
            pending_offers: VecDeque::new(),
            offer_waiters: HashMap::new(),
            pending_loads: VecDeque::new(),
            load_waiters: HashMap::new(),
            control: VecDeque::new(),
            closed: false,
            stop_refusal: None,
        }
    }
}

#[derive(Default)]
struct BlobPeerQueue {
    messages: VecDeque<(BlobMessage, usize)>,
    bytes: usize,
    delivered: u64,
    dropped: u64,
}

struct NamesJob {
    partition: PartitionId,
    op_id: BlobOpId,
    after: Option<BlobRef>,
    max: usize,
}

struct NamesDone {
    partition: PartitionId,
    op_id: BlobOpId,
    done: BlobDone,
    fatal: Option<(Refusal, String)>,
}

/// Shared bounded queues and status between blob worker threads, pin
/// followers, peer link inbound routing, and the `zr-blob-copy` thread.
pub(crate) struct GroupBlobs {
    offers_cap: usize,
    loads_cap: usize,
    inbox_cap: usize,
    inbox_bytes_cap: usize,
    max_blob: u64,
    retry_after_ms: u32,
    state: Mutex<GroupBlobState>,
    inbox: Mutex<BlobPeerQueue>,
    counters: Mutex<PartitionBlobCounters>,
    names_jobs: Mutex<VecDeque<NamesJob>>,
    names_done: Mutex<VecDeque<NamesDone>>,
    names_worker: Sleeper,
    names_enabled: AtomicBool,
    has_work: AtomicBool,
    sleeping: AtomicBool,
    thread: OnceLock<Thread>,
    left: AtomicBool,
    stopped: AtomicBool,
    reported_stop: AtomicBool,
    whole: AtomicBool,
    quarantine_gen: AtomicU64,
    swept: AtomicU64,
    wanted: Option<Arc<Wanted>>,
    sync_io: Arc<Mutex<()>>,
}

/// Startup bounds and handles used to build [`GroupBlobs`].
pub(crate) struct GroupBlobsInit {
    pub(crate) offers_cap: usize,
    pub(crate) loads_cap: usize,
    pub(crate) inbox_cap: usize,
    pub(crate) inbox_bytes_cap: usize,
    pub(crate) max_blob: u64,
    pub(crate) retry_after_ms: u32,
    pub(crate) initially_whole: bool,
    pub(crate) swept: Timestamp,
    pub(crate) wanted: Option<Arc<Wanted>>,
    pub(crate) sync_io: Arc<Mutex<()>>,
}

impl GroupBlobs {
    pub(crate) fn new(init: GroupBlobsInit) -> GroupBlobs {
        GroupBlobs {
            offers_cap: init.offers_cap.max(1),
            loads_cap: init.loads_cap.max(1),
            inbox_cap: init.inbox_cap.max(1),
            inbox_bytes_cap: init.inbox_bytes_cap.max(1),
            max_blob: init.max_blob,
            retry_after_ms: init.retry_after_ms,
            state: Mutex::new(GroupBlobState::default()),
            inbox: Mutex::new(BlobPeerQueue::default()),
            counters: Mutex::new(PartitionBlobCounters::default()),
            names_jobs: Mutex::new(VecDeque::new()),
            names_done: Mutex::new(VecDeque::new()),
            names_worker: Sleeper::default(),
            names_enabled: AtomicBool::new(false),
            has_work: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            thread: OnceLock::new(),
            left: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            reported_stop: AtomicBool::new(false),
            whole: AtomicBool::new(init.initially_whole),
            quarantine_gen: AtomicU64::new(0),
            swept: AtomicU64::new(init.swept.0),
            wanted: init.wanted,
            sync_io: init.sync_io,
        }
    }

    /// Marks the dedicated `zr-blob-list` worker as active so `run_copier`
    /// offloads `BlobOp::Names` calls instead of running them inline.
    pub(crate) fn enable_names(&self) {
        self.names_enabled.store(true, Ordering::Release);
    }

    fn enqueue_names(&self, job: NamesJob) {
        self.names_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(job);
        self.wake_names();
    }

    fn take_names_done(&self, out: &mut Vec<NamesDone>) {
        let mut done = self.names_done.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(done.drain(..));
    }

    fn has_names_done(&self) -> bool {
        !self
            .names_done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    fn wake_names(&self) {
        fence(Ordering::SeqCst);
        if self.names_worker.sleeping.load(Ordering::Relaxed)
            && self.names_worker.sleeping.swap(false, Ordering::SeqCst)
            && let Some(thread) = self.names_worker.thread.get()
        {
            thread.unpark();
        }
    }

    /// Snapshot of per-partition peer blob routing counters.
    pub(crate) fn hub_counters(&self) -> PartitionBlobCounters {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn publish_counters(&self, counters: &PartitionBlobCounters) {
        let mut slot = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        if *slot != *counters {
            *slot = counters.clone();
        }
    }

    /// Queues one membership/role/lifecycle control event for `zr-blob-copy`
    /// and wakes it without blocking the caller.
    pub(crate) fn push_control(&self, event: BlobControlEvent) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            state.control.push_back(event);
        }
        self.has_work.store(true, Ordering::Release);
        self.wake();
    }

    fn take_control(&self, out: &mut Vec<BlobControlEvent>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(state.control.drain(..));
    }

    /// Highest sweep horizon observed on this replica's blob store.
    fn swept(&self) -> Timestamp {
        Timestamp(self.swept.load(Ordering::Acquire))
    }

    /// Raises the cached sweep floor after a successful sweep at `horizon`.
    fn note_swept(&self, horizon: Timestamp) {
        self.swept.fetch_max(horizon.0, Ordering::AcqRel);
    }

    /// Whether this replica's blob store is currently whole.
    pub(crate) fn is_whole(&self) -> bool {
        self.whole.load(Ordering::Acquire)
    }

    fn quarantine_gen(&self) -> u64 {
        self.quarantine_gen.load(Ordering::Acquire)
    }

    fn bump_quarantine_gen(&self) -> u64 {
        self.quarantine_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Distinct missing blobs currently awaited by pin followers.
    pub(crate) fn wanted_count(&self) -> usize {
        self.wanted.as_ref().map_or(0, |w| w.len())
    }

    /// Whether the copier or store has stopped after a storage failure.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Whether pin followers added new wanted blobs or sync targets for the copier.
    pub(crate) fn has_follower_news(&self) -> bool {
        self.wanted.as_ref().is_some_and(|w| w.has_news())
    }

    fn stop_refusal(&self) -> Option<Refusal> {
        if !self.is_stopped() {
            return None;
        }
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop_refusal
            .clone()
            .or_else(|| {
                Some(Refusal::new(
                    RefusalCode::Unavailable,
                    "the blob store stopped after a storage failure",
                ))
            })
    }

    /// Stops the copier permanently without retrying failed writes/syncs and
    /// records the failure once in `Health::blob_workers`.
    fn trip_stop(&self, refusal: Refusal, reason: String, pool: &BlobShared) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stop_refusal.is_none() {
                state.stop_refusal = Some(refusal);
            }
        }
        self.stopped.store(true, Ordering::SeqCst);
        if !self.reported_stop.swap(true, Ordering::SeqCst) {
            pool.copier_failed(reason);
        }
        self.has_work.store(true, Ordering::Release);
        self.wake();
    }

    /// Pushes a decoded peer blob frame onto the bounded blob inbox, dropping
    /// and counting cleanly when full so consensus messages are never blocked.
    pub(crate) fn push_peer(&self, message: BlobMessage, len: usize) -> bool {
        if self.is_stopped() {
            return false;
        }
        let accepted = {
            let mut q = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            let fits_count = q.messages.len() < self.inbox_cap;
            let fits_bytes =
                q.messages.is_empty() || q.bytes.saturating_add(len) <= self.inbox_bytes_cap;
            if fits_count && fits_bytes {
                q.messages.push_back((message, len));
                q.bytes = q.bytes.saturating_add(len);
                q.delivered = q.delivered.saturating_add(1);
                true
            } else {
                q.dropped = q.dropped.saturating_add(1);
                false
            }
        };
        if accepted {
            self.has_work.store(true, Ordering::Release);
            self.wake();
        }
        accepted
    }

    /// Number of peer blob frames admitted and dropped because the blob inbox was full.
    #[allow(
        dead_code,
        reason = "counted for blob inbox drop diagnostics and tests"
    )]
    pub(crate) fn inbox_counts(&self) -> (u64, u64) {
        let q = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        (q.delivered, q.dropped)
    }

    fn take_peers(&self, out: &mut Vec<BlobMessage>, max: usize) -> bool {
        let mut q = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        while count < max {
            let Some((msg, len)) = q.messages.pop_front() else {
                break;
            };
            q.bytes = q.bytes.saturating_sub(len);
            out.push(msg);
            count += 1;
        }
        !q.messages.is_empty()
    }

    fn submit_offer(
        &self,
        to: StoreTo,
        partition: Option<PartitionId>,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
    ) -> Result<(), (StoreTo, Refusal)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err((
                to,
                Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down"),
            ));
        }
        if let Some(refusal) = &state.stop_refusal {
            return Err((to, refusal.clone()));
        }
        if state.offer_waiters.len() >= self.offers_cap {
            return Err((to, Refusal::overloaded(self.retry_after_ms)));
        }
        let id = state.next_offer_id;
        state.next_offer_id = state.next_offer_id.wrapping_add(1).max(1);
        state.offer_waiters.insert(id, to);
        state.pending_offers.push_back(PendingOffer {
            id,
            partition,
            blob,
            sha256,
            expires,
        });
        drop(state);
        self.has_work.store(true, Ordering::Release);
        self.wake();
        Ok(())
    }

    fn submit_load(
        &self,
        to: LoadTo,
        partition: Option<PartitionId>,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), (LoadTo, Refusal)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err((
                to,
                Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down"),
            ));
        }
        if let Some(refusal) = &state.stop_refusal {
            return Err((to, refusal.clone()));
        }
        if state.load_waiters.len() >= self.loads_cap {
            return Err((to, Refusal::overloaded(self.retry_after_ms)));
        }
        let id = state.next_load_id;
        state.next_load_id = state.next_load_id.wrapping_add(1).max(1);
        state.load_waiters.insert(id, (to, tenant, blob));
        state.pending_loads.push_back(PendingLoad {
            id,
            partition,
            blob,
        });
        drop(state);
        self.has_work.store(true, Ordering::Release);
        self.wake();
        Ok(())
    }

    fn take_requests(&self, offers: &mut Vec<PendingOffer>, loads: &mut Vec<PendingLoad>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        offers.extend(state.pending_offers.drain(..));
        loads.extend(state.pending_loads.drain(..));
    }

    fn take_offer_waiter(&self, id: u64) -> Option<StoreTo> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .offer_waiters
            .remove(&id)
    }

    fn take_load_waiter(&self, id: u64) -> Option<(LoadTo, Bytes, BlobRef)> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .load_waiters
            .remove(&id)
    }

    fn drain_all<A: App>(&self, shared: &Shared<A>, close: bool, refusal: &Refusal) {
        let (offers, loads) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if close {
                state.closed = true;
            }
            state.pending_offers.clear();
            state.pending_loads.clear();
            let offers: Vec<StoreTo> = state.offer_waiters.drain().map(|(_, to)| to).collect();
            let loads: Vec<(LoadTo, BlobRef)> = state
                .load_waiters
                .drain()
                .map(|(_, (to, _, blob))| (to, blob))
                .collect();
            (offers, loads)
        };
        {
            let mut q = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            q.messages.clear();
            q.bytes = 0;
        }
        {
            self.names_jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.names_done
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        self.wake_names();
        for to in offers {
            answer_store(shared, to, Err(refusal.clone()));
        }
        for (to, blob) in loads {
            answer_load(shared, to, blob, Err(refusal.clone()));
        }
    }

    /// Wakes the copier thread if it is currently sleeping.
    pub(crate) fn wake(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed)
            && self.sleeping.swap(false, Ordering::SeqCst)
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
    }
}

/// Where one worker sleeps.
#[derive(Default)]
struct Sleeper {
    sleeping: AtomicBool,
    thread: OnceLock<Thread>,
    /// A shutdown left the worker running: once the call it is held in
    /// returns, it answers the job it was doing and takes no other.
    left: AtomicBool,
}

/// What callers need to reach the workers.
pub(crate) struct BlobShared {
    pub(crate) tx: mpsc::Sender<BlobJob>,
    /// The workers take the jobs from here in turn.
    rx: Mutex<mpsc::Receiver<BlobJob>>,
    workers: Box<[Sleeper]>,
    /// How many workers still use their handle onto the store.
    working: AtomicUsize,
    /// The workers whose store panicked, and what the panic said.
    failures: Mutex<Vec<(usize, String)>>,
    pub(crate) max_blob: u64,
    /// The bytes of the blobs that wait in the queue to be stored, the
    /// embedding program's and the edge ports' alike. A blob counts from
    /// before it is queued until a worker takes it. Those of them that name
    /// no tenant are counted here alone: what they hold is these less the
    /// bytes counted by tenant ([`Tenanted`]).
    waiting: ByteCell,
    /// The most bytes that may wait so while the ports carry no tenant: one
    /// blob of the largest size for each worker (DX11657).
    may_wait: u64,
    /// The most once they do: one blob of the largest size for each worker,
    /// and for at least three, so that a tenant's blob of the largest size
    /// that waits leaves another tenant, which may hold half of what the
    /// others leave, room for one of its own.
    may_wait_tenants: u64,
    /// Whether an edge port has sent, or tried to send, a blob job of a
    /// tenant's or from a port that carries tenants. It is never unset, and
    /// set only under the lock of `by_tenant` ([`BlobShared::mark`]).
    carries_tenants: MarkCell,
    /// Whether the embedding program has used the blob queue ([`EMBEDDED_SEEN`])
    /// and how many of its blob jobs are waiting in the queue now (low bits).
    /// While one port alone is alive with no tenant seen, it is held by the
    /// queue alone before the first job, by the queue less an eighth kept in
    /// reserve when none is waiting, and by its share while any is waiting.
    embedded: AtomicUsize,
    /// The bytes of the edge ports' blobs that name a tenant and wait.
    /// Locked only once the ports carry tenants.
    by_tenant: TenantLock<Tenanted>,
    /// How many times `by_tenant` has been locked.
    #[cfg(test)]
    locks: AtomicUsize,
    /// What the scrub of the store has done and found. The first worker
    /// writes it.
    pub(crate) scrub: ScrubCounts,
    /// Present for a group replica whose store replicates bodies over peer
    /// links (`!store.shared_by_group()`).
    pub(crate) group: Option<Arc<GroupBlobs>>,
    /// Optional structured event sink metadata (`(node_id, sink)`), set once
    /// when a sink is attached.
    event_sink: OnceLock<(Option<u64>, Arc<dyn EventSink>)>,
}

/// The bytes of the edge ports' blobs that name a tenant and wait, by
/// tenant, and in all. Each is counted here as it is counted in the bytes
/// that wait, under the lock, and taken off under it as the bytes that wait
/// are, so that under the lock `total` is never more than they are.
#[derive(Default)]
struct Tenanted {
    /// A tenant with none is taken off.
    by_tenant: HashMap<Bytes, u64>,
    /// The sum of `by_tenant`.
    total: u64,
}

/// Why a blob job of an edge port's was not let into the queue.
pub(crate) enum PastBytes {
    /// The bytes that may wait.
    Bound,
    /// Its tenant's part of them, over every port.
    Tenant,
}

/// Whether a blob of `bytes` passes a tenant's part of the bytes that may
/// wait, `bound`, with `mine` of them its tenant's and `total` waiting in
/// all: it does if the tenant would then hold more than half of what the
/// others leave, 2 (mine + bytes) > bound - (total - mine).
fn past_part(total: u64, mine: u64, bytes: u64, bound: u64) -> bool {
    u128::from(mine) + u128::from(total) + 2 * u128::from(bytes) > u128::from(bound)
}

impl BlobShared {
    /// The queue's two ends, for `workers` workers.
    pub(crate) fn new(
        (tx, rx): (mpsc::Sender<BlobJob>, mpsc::Receiver<BlobJob>),
        workers: usize,
        max_blob: u64,
    ) -> BlobShared {
        BlobShared {
            tx,
            rx: Mutex::new(rx),
            workers: (0..workers).map(|_| Sleeper::default()).collect(),
            working: AtomicUsize::new(workers),
            failures: Mutex::new(Vec::new()),
            max_blob,
            waiting: ByteCell::new(0),
            may_wait: max_blob.saturating_mul(workers.max(1) as u64),
            may_wait_tenants: max_blob.saturating_mul(workers.max(3) as u64),
            carries_tenants: MarkCell::new(false),
            embedded: AtomicUsize::new(0),
            by_tenant: TenantLock::new(Tenanted::default()),
            #[cfg(test)]
            locks: AtomicUsize::new(0),
            scrub: ScrubCounts::default(),
            group: None,
            event_sink: OnceLock::new(),
        }
    }

    /// Binds an operational event sink to this blob worker pool and its scrub
    /// counter.
    pub(crate) fn set_event_sink(&self, node_id: Option<u64>, sink: Arc<dyn EventSink>) {
        let _ = self.event_sink.set((node_id, sink.clone()));
        self.scrub.set_event_sink(node_id, None, "blob", sink);
    }

    /// Attaches peer blob replication queues for a replication group node.
    pub(crate) fn with_group(mut self, group: Arc<GroupBlobs>) -> BlobShared {
        self.group = Some(group);
        self
    }

    /// Whether the node's blob store is whole (`true` outside peer replication).
    pub(crate) fn blobs_whole(&self) -> bool {
        self.group.as_ref().is_none_or(|g| g.is_whole())
    }

    /// Distinct missing blobs currently awaited by pin followers.
    pub(crate) fn blobs_wanted(&self) -> usize {
        self.group.as_ref().map_or(0, |g| g.wanted_count())
    }

    /// Records a copier failure once under index `self.workers.len()`.
    pub(crate) fn copier_failed(&self, text: String) {
        let index = self.workers.len();
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((index, format!("blob copier stopped: {text}")));
    }

    /// The bytes that wait by tenant, locked.
    fn lock_by_tenant(&self) -> TenantGuard<'_, Tenanted> {
        #[cfg(test)]
        self.locks.fetch_add(1, Ordering::SeqCst);
        self.by_tenant.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The most bytes of blobs that may wait in the queue once the ports
    /// carry tenants, which a port's share of them is worked out from.
    pub(crate) fn may_wait_tenants(&self) -> u64 {
        self.may_wait_tenants
    }

    /// Whether an edge port has sent, or tried to send, a blob job of a
    /// tenant's or from a port that carries tenants.
    pub(crate) fn carries_tenants(&self) -> bool {
        self.carries_tenants.load(Ordering::Relaxed)
    }

    /// Whether the embedding program has used the blob queue and whether any
    /// of its blob jobs is waiting in it right now.
    pub(crate) fn embedded_state(&self) -> EmbeddedBlobs {
        let raw = self.embedded.load(Ordering::Relaxed);
        if raw == 0 {
            EmbeddedBlobs::Never
        } else if raw == EMBEDDED_SEEN {
            EmbeddedBlobs::Idle
        } else {
            EmbeddedBlobs::Waiting
        }
    }

    /// Marks that the embedding program tried to send a blob job, without
    /// adding to the waiting count (used when a job is refused before
    /// queueing). Takes a read-modify-write only on the first call.
    pub(crate) fn embedded_seen(&self) {
        if self.embedded.load(Ordering::Relaxed) & EMBEDDED_SEEN == 0 {
            self.embedded.fetch_or(EMBEDDED_SEEN, Ordering::Relaxed);
        }
    }

    /// Counts a blob job of the embedding program's as waiting in the queue,
    /// marking [`EMBEDDED_SEEN`] on the first call. Paired with
    /// [`BlobShared::taken`].
    pub(crate) fn embedded_enter(&self) {
        self.embedded_seen();
        self.embedded.fetch_add(1, Ordering::Relaxed);
    }

    /// Takes a blob job of the embedding program's off the waiting count,
    /// leaving [`EMBEDDED_SEEN`] set.
    fn embedded_leave(&self) {
        let prev = self.embedded.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(
            prev & EMBEDDED_SEEN != 0 && prev & !EMBEDDED_SEEN > 0,
            "embedded blob job left without matching enter: {prev:#x}"
        );
    }

    /// The most bytes of blobs that may wait in the queue now.
    fn bound(&self) -> u64 {
        if self.carries_tenants.load(Ordering::SeqCst) {
            self.may_wait_tenants
        } else {
            self.may_wait
        }
    }

    /// Counts `bytes` as waiting in the queue, for a blob of the embedding
    /// program's about to be queued. Returns `false`, and counts nothing, if
    /// more bytes would wait than may.
    pub(crate) fn admit(&self, bytes: u64) -> bool {
        self.admit_within(bytes, self.bound())
    }

    /// The same, with `bound` the most that may wait.
    fn admit_within(&self, bytes: u64, bound: u64) -> bool {
        let within = |waiting: u64| waiting.checked_add(bytes).filter(|total| *total <= bound);
        self.waiting
            .try_update(Ordering::SeqCst, Ordering::SeqCst, within)
            .is_ok()
    }

    /// Counts `bytes` as waiting in the queue, and as `tenant`'s, for a
    /// blob of an edge port's about to be queued, `tenants` if the port
    /// carries tenants; or says why it may not wait, counting nothing. Once
    /// a port has carried a tenant, or this job names one, a blob that
    /// would take its tenant past its part of the bytes that may wait is
    /// refused ([`past_part`]).
    ///
    /// Until then the bound alone holds the ports' blobs, and one is let in
    /// with no lock, as the embedding program's is: the compare-and-swap on
    /// the bytes that wait, and a load of the mark after it. The mark is set
    /// only under the lock, by [`BlobShared::mark`], which then reads the
    /// bytes that wait by a read-modify-write. The blob's compare-and-swap
    /// and that read change one atomic, so one of them comes first: if the
    /// blob's, the read counts its bytes; if the read, the blob's
    /// compare-and-swap comes after it, and so after the mark was stored, and
    /// its load sees the mark, so it takes its bytes back and is let in as a
    /// tenant's is, under the lock. Every later holder of the lock comes
    /// after that read, and sees every blob let in without the mark. A blob
    /// that does not fit the bound looks at the mark once more, since it may
    /// have been set meanwhile and with it the bound that holds. The load of
    /// the mark before all this only spares a server that carries tenants
    /// the compare-and-swap. A load counts no bytes, and takes no lock.
    pub(crate) fn admit_from_port(
        &self,
        tenant: &Bytes,
        bytes: u64,
        tenants: bool,
    ) -> Result<(), PastBytes> {
        let named = tenants || !tenant.is_empty();
        if !named && !self.carries_tenants.load(Ordering::SeqCst) {
            if bytes == 0 {
                return Ok(());
            }
            if self.admit_within(bytes, self.may_wait) {
                if !self.carries_tenants.load(Ordering::SeqCst) {
                    return Ok(());
                }
                self.release(bytes);
            } else if !self.carries_tenants.load(Ordering::SeqCst) {
                return Err(PastBytes::Bound);
            }
        } else if bytes == 0 {
            if named && !self.carries_tenants.load(Ordering::SeqCst) {
                let by_tenant = self.lock_by_tenant();
                if !self.carries_tenants.load(Ordering::SeqCst) {
                    self.mark(&by_tenant);
                }
            }
            return Ok(());
        }
        self.admit_by_tenant(tenant, bytes, named)
    }

    /// Marks the ports as carrying tenants, under the lock (`_by_tenant`),
    /// and reads the bytes that wait by a read-modify-write, which
    /// [`BlobShared::admit_from_port`] needs of the one that sets the mark.
    /// In the one order of every `SeqCst` step a plain load would do; but
    /// the blob and the one that sets the mark each change one atomic and
    /// then load the other, and loom, which takes a `SeqCst` load for an
    /// acquire, cannot show that sound. It shows the read-modify-write sound
    /// (the model at the end of this file). It is taken once, by the one
    /// that sets the mark.
    fn mark(&self, _by_tenant: &TenantGuard<'_, Tenanted>) -> u64 {
        self.carries_tenants.store(true, Ordering::SeqCst);
        self.waiting.fetch_add(0, Ordering::SeqCst)
    }

    /// The same, for a blob of `bytes`, not none, once the ports carry
    /// tenants or this job marks them so (`named`): under the lock, so that
    /// what a tenant holds is read and changed by one port at a time. What
    /// the blobs that name no tenant hold is the bytes that wait less those
    /// counted by tenant: while a blob let in with no lock is taking its
    /// bytes back, it may count among them, which holds them to more than
    /// there are, never to less.
    fn admit_by_tenant(&self, tenant: &Bytes, bytes: u64, named: bool) -> Result<(), PastBytes> {
        let mut by_tenant = self.lock_by_tenant();
        let total = if named && !self.carries_tenants.load(Ordering::SeqCst) {
            self.mark(&by_tenant)
        } else {
            self.waiting.load(Ordering::SeqCst)
        };
        let bound = self.may_wait_tenants;
        let mine = if tenant.is_empty() {
            total.saturating_sub(by_tenant.total)
        } else {
            by_tenant.by_tenant.get(tenant).copied().unwrap_or(0)
        };
        if u128::from(total) + u128::from(bytes) > u128::from(bound) {
            return Err(PastBytes::Bound);
        }
        if past_part(total, mine, bytes, bound) {
            return Err(PastBytes::Tenant);
        }
        if !self.admit_within(bytes, bound) {
            return Err(PastBytes::Bound);
        }
        if !tenant.is_empty() {
            *by_tenant.by_tenant.entry(tenant.clone()).or_insert(0) += bytes;
            by_tenant.total += bytes;
        }
        Ok(())
    }

    /// A job has left the queue, or was not queued after all: what it
    /// counted for no longer waits, nor counts as its tenant's. Where its
    /// bytes were counted follows from the job alone: a port's blob that
    /// names a tenant under the lock, and any other in the bytes that wait
    /// alone, with no lock, as every blob was before tenants were counted.
    pub(crate) fn taken(&self, job: &BlobJob) {
        let bytes = job.waits();
        match job {
            BlobJob::Store {
                to: StoreTo::Edge { .. },
                tenant,
                ..
            } => {
                if tenant.is_empty() || bytes == 0 {
                    self.release(bytes);
                    return;
                }
                let mut by_tenant = self.lock_by_tenant();
                self.release(bytes);
                let counts = &mut *by_tenant;
                if let Some(mine) = counts.by_tenant.get_mut(tenant) {
                    let less = bytes.min(*mine);
                    *mine -= less;
                    counts.total -= less;
                    if *mine == 0 {
                        counts.by_tenant.remove(tenant);
                    }
                }
            }
            BlobJob::Load {
                to: LoadTo::Edge { .. },
                ..
            } => {
                self.release(bytes);
            }
            BlobJob::Store {
                to: StoreTo::Slot(_),
                ..
            }
            | BlobJob::Load {
                to: LoadTo::Slot(_),
                ..
            } => {
                self.embedded_leave();
                self.release(bytes);
            }
        }
    }

    /// Takes `bytes` off the count of what waits.
    fn release(&self, bytes: u64) {
        let less = |waiting: u64| Some(waiting.saturating_sub(bytes));
        let _ = self
            .waiting
            .try_update(Ordering::SeqCst, Ordering::SeqCst, less);
    }

    /// The workers whose store panicked, each with what the panic said, for
    /// health.
    pub(crate) fn failures(&self) -> Vec<(usize, String)> {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Worker `index` gives up its handle onto the store.
    fn failed(&self, index: usize, text: String) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((index, text));
        self.working.fetch_sub(1, Ordering::SeqCst);
    }

    /// Worker `index` was left running by a shutdown: health says so,
    /// among the workers out of service, as it does for the other threads
    /// left.
    pub(crate) fn left_running(&self, index: usize) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((
                index,
                "left running at shutdown: it had not ended within the grace and the margin"
                    .to_string(),
            ));
    }

    /// Worker `index`'s scrub of the store panicked: health says so, and
    /// the worker goes on with its jobs.
    fn scrub_failed(&self, index: usize, text: String) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((
                index,
                format!("the scrub panicked: {text}; the store is no longer scrubbed"),
            ));
    }

    /// Wakes a sleeping worker, if there is one, for a job just queued. The
    /// caller claims the worker it wakes, so that jobs queued at the same
    /// time wake different workers.
    pub(crate) fn wake(&self) {
        fence(Ordering::SeqCst);
        for worker in &self.workers {
            if worker.sleeping.load(Ordering::Relaxed)
                && worker.sleeping.swap(false, Ordering::SeqCst)
            {
                if let Some(thread) = worker.thread.get() {
                    thread.unpark();
                }
                return;
            }
        }
    }

    fn receiver(&self) -> MutexGuard<'_, mpsc::Receiver<BlobJob>> {
        self.rx.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes the oldest job, if there is one. The queue is held only while
    /// the job is taken, not while it is done.
    fn pop(&self) -> Option<BlobJob> {
        let job = self.receiver().pop()?;
        self.taken(&job);
        Some(job)
    }
}

/// The answer for a blob that is not there for the caller. It is the same
/// whether the blob was never stored, was swept, or is another tenant's.
fn not_found() -> Refusal {
    Refusal::new(RefusalCode::NotFound, "no such blob")
}

/// What the caller of a blob store call that failed is told. A store with
/// no room for now is overloaded, with `retry_after_ms` as the hint; the
/// store's own text is not passed on, since the counts in it are of every
/// tenant's uploads. A call the store holds invalid in its state is refused
/// as too large, with no hint and with the store's text: among them a blob
/// that would take what its tenant has added past the tenant's limit, which
/// does not come back while the store is open, and whose text names only
/// that tenant's count and limit.
fn refusal(error: StoreError, retry_after_ms: u32) -> Refusal {
    let code = match &error {
        StoreError::NotFound => return not_found(),
        StoreError::Invalid(_) => RefusalCode::TooLarge,
        StoreError::Full(_) => {
            let mut refusal = Refusal::overloaded(retry_after_ms);
            refusal.detail = "no room to stage another upload for now".into();
            return refusal;
        }
        StoreError::Io(_) | StoreError::Corrupt(_) => RefusalCode::Internal,
        StoreError::NotHeld(_) => RefusalCode::Unavailable,
        _ => RefusalCode::Internal,
    };
    Refusal::new(code, error.to_string())
}

/// Stores `data` for `tenant`. Once it is written, `expiry` says until when
/// it is staged, or that it is kept for good. Returns the blob name and the
/// requested staging expiry (if staged).
fn store(
    blobs: &mut dyn BlobStore,
    tenant: &[u8],
    data: &[u8],
    expiry: impl FnOnce() -> Option<Timestamp>,
) -> Result<(BlobRef, Option<Timestamp>), StoreError> {
    let id = blobs.begin_for(tenant)?;
    if let Err(error) = blobs.write(id, data) {
        blobs.abort(id);
        return Err(error);
    }
    match expiry() {
        Some(expires) => blobs.finish_staged(id, expires).map(|r| (r, Some(expires))),
        None => blobs.finish(id).map(|r| (r, None)),
    }
}

/// Refusal reported to group callers when the local blob store hits a fatal
/// storage failure (which stops both the store and the copier) or corruption
/// failure.
fn group_store_refusal(error: &StoreError) -> Refusal {
    match error {
        StoreError::Corrupt(msg) => Refusal::new(RefusalCode::Damaged, msg.clone()),
        _ => Refusal::new(RefusalCode::Unavailable, error.to_string()),
    }
}

fn is_fatal_store_error(error: &StoreError) -> bool {
    matches!(error, StoreError::Io(_))
}

/// Quarantines a corrupt blob found in `blobs` during a group client read or
/// peer copier store op, counts it once in `Health::blob_damage`, and clears
/// the node's joined/whole mark until active partition copiers repair it.
fn quarantine_local_blob(
    pool: &BlobShared,
    group: &GroupBlobs,
    blobs: &mut dyn BlobStore,
    blob: &BlobRef,
    why: String,
) -> Result<(u64, u64), StoreError> {
    let (quarantined, qgen) = {
        let _io = group.sync_io.lock().unwrap_or_else(|e| e.into_inner());
        let quarantined = blobs.quarantine(blob)?;
        let qgen = if quarantined.is_some() {
            group.whole.store(false, Ordering::Release);
            group.bump_quarantine_gen()
        } else {
            group.quarantine_gen()
        };
        (quarantined, qgen)
    };
    let expires = match quarantined {
        Some(Some(exp)) => exp.0.max(1),
        Some(None) | None => 0,
    };
    if quarantined.is_some() {
        let event_reason = pool.event_sink.get().map(|_| why.clone());
        pool.scrub.count_damage(ScrubDamage {
            // D440: keep raw capability digests out of structured event logs;
            // `ScrubCounts::event_sink` omits `unit`.
            unit: blob.to_string(),
            offset: 0,
            why,
            expected: String::new(),
            found: String::new(),
        });
        if let (Some((node_id, sink)), Some(reason)) =
            (pool.event_sink.get(), event_reason.as_deref())
        {
            sink.emit(&OperationalEvent::now(
                EventLevel::Warn,
                *node_id,
                None,
                EventKind::BlobQuarantined {
                    kind: "blob",
                    reason,
                },
            ));
        }
    }
    Ok((expires, qgen))
}

enum LocalLoad {
    Hit(Bytes),
    Missing,
    RejectedTenant,
}

fn load_local_group(
    blobs: &dyn BlobStore,
    tenant: &[u8],
    blob: &BlobRef,
) -> Result<LocalLoad, StoreError> {
    if !blobs.admits_for(tenant, blob) {
        return Ok(LocalLoad::RejectedTenant);
    }
    if !blobs.contains_for(tenant, blob)? {
        return Ok(LocalLoad::Missing);
    }
    let mut data = vec![0u8; blob.len as usize];
    let mut at = 0;
    while at < data.len() {
        match blobs.read_for(tenant, blob, at as u64, &mut data[at..]) {
            Ok(0) => {
                return Err(StoreError::Corrupt(
                    "the blob is shorter than its name".to_string(),
                ));
            }
            Ok(n) => at += n,
            Err(StoreError::NotFound) => return Ok(LocalLoad::Missing),
            Err(e) => return Err(e),
        }
    }
    Ok(LocalLoad::Hit(Bytes::from(data)))
}

type LocalStored = (BlobRef, [u8; 32], Option<Timestamp>);

fn store_local_group(
    blobs: &mut dyn BlobStore,
    tenant: &[u8],
    data: &[u8],
    expiry: impl FnOnce() -> Option<Timestamp>,
) -> Result<Option<LocalStored>, StoreError> {
    let (blob, expires) = store(blobs, tenant, data, expiry)?;
    let Some(stat) = blobs.stat(&blob)? else {
        return Ok(None);
    };
    Ok(Some((blob, stat.sha256, expires)))
}

fn load(
    blobs: &dyn BlobStore,
    tenant: &[u8],
    blob: &BlobRef,
    max: u64,
    retry: u32,
) -> Result<Bytes, Refusal> {
    if blob.len > max {
        return Err(too_large());
    }
    if !blobs
        .contains_for(tenant, blob)
        .map_err(|e| refusal(e, retry))?
    {
        return Err(not_found());
    }
    let mut data = vec![0u8; blob.len as usize];
    let mut at = 0;
    while at < data.len() {
        let n = blobs
            .read_for(tenant, blob, at as u64, &mut data[at..])
            .map_err(|e| refusal(e, retry))?;
        if n == 0 {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the blob is shorter than its name",
            ));
        }
        at += n;
    }
    Ok(Bytes::from(data))
}

fn nanos(duration: Duration) -> Nanos {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// When a staged upload stored now expires: `blob_ttl` after the later of
/// the clock's time and the latest time a partition has published. A
/// partition stamps its records with the later of its own last time and
/// the clock's, so a command decided within `blob_ttl` of the upload is
/// stamped no later than the expiry, even when a partition's time is ahead
/// of the clock.
fn expiry<A: App>(shared: &Shared<A>) -> Option<Timestamp> {
    let pins = shared.pins.as_ref()?;
    let base = shared.clock.wall().max(pins.latest());
    Some(Timestamp(base.0.saturating_add(nanos(shared.cfg.blob_ttl))))
}

/// Expiry for a staged group upload, floored by the local clock, the latest
/// published partition time, and the store's sweep floor so a backward clock
/// jump cannot produce an already-expired upload. Clamped to at least `1`
/// because `0` on the wire marks a blob kept permanently.
fn group_expiry<A: App>(shared: &Shared<A>, group: &GroupBlobs) -> Option<Timestamp> {
    let pins = shared.pins.as_ref()?;
    let base = shared.clock.wall().max(pins.latest()).max(group.swept());
    Some(Timestamp(
        base.0.saturating_add(nanos(shared.cfg.blob_ttl)).max(1),
    ))
}

/// Sweeps the staged blobs that expired before the horizon, if a sweep is
/// due, and says when the next one is.
fn sweep<A: App>(
    shared: &Shared<A>,
    pool: &BlobShared,
    blobs: &mut dyn BlobStore,
    due: &mut Nanos,
) {
    let Some(pins) = &shared.pins else {
        return;
    };
    if pool.group.as_ref().is_some_and(|g| g.is_stopped()) {
        return;
    }
    let now = shared.clock.now();
    if now < *due {
        return;
    }
    let horizon = pins.horizon();
    let result = blobs.sweep(horizon, SWEEP_BATCH);
    if result.is_ok()
        && let Some(group) = &pool.group
    {
        group.note_swept(horizon);
    }
    *due = match &result {
        Ok(removed) if *removed >= SWEEP_BATCH => now,
        _ => now.saturating_add(nanos(shared.cfg.sweep_every)),
    };
    if let Err(err) = &result
        && is_fatal_store_error(err)
        && let Some(group) = &pool.group
    {
        group.trip_stop(group_store_refusal(err), err.to_string(), pool);
    }
    let sweep_err = result.err().map(|e| e.to_string());
    if let Some(reason) = sweep_err.as_deref() {
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "sweep",
                id: None,
                reason,
            },
        );
    }
    *shared
        .sweep_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = sweep_err;
}

/// What the caller of a job is told when the store panicked while the job
/// was done, or before.
fn panicked(text: &str) -> Refusal {
    Refusal::new(
        RefusalCode::Internal,
        format!("the blob store panicked: {text}"),
    )
}

/// Runs `work`, and returns what a panic in it said.
fn guarded<R>(work: impl FnOnce() -> R) -> Result<R, String> {
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| panic_text(&*payload))
}

/// Tells whoever asked for a blob to be stored how it went.
fn answer_store<A: App>(shared: &Shared<A>, to: StoreTo, result: Result<BlobRef, Refusal>) {
    match to {
        StoreTo::Slot(slot) => slot.fill(result),
        StoreTo::Edge {
            edge,
            generation,
            conn,
            request,
        } => {
            if let Some(port) = shared.edge(edge) {
                port.answer_gen(
                    generation,
                    EdgeEvent::BlobStored {
                        conn,
                        request,
                        result,
                    },
                );
                port.wake();
            }
        }
    }
}

/// Tells whoever asked for `blob` what was loaded.
fn answer_load<A: App>(
    shared: &Shared<A>,
    to: LoadTo,
    blob: BlobRef,
    result: Result<Bytes, Refusal>,
) {
    match to {
        LoadTo::Slot(slot) => slot.fill(result),
        LoadTo::Edge {
            edge,
            generation,
            conn,
            request,
        } => {
            if let Some(port) = shared.edge(edge) {
                let result = result.map(|data| (blob, data));
                port.answer_gen(
                    generation,
                    EdgeEvent::Blob {
                        conn,
                        request,
                        result,
                    },
                );
                port.wake();
            }
        }
    }
}

/// Answers a job that is not done.
fn refuse<A: App>(shared: &Shared<A>, job: BlobJob, refusal: Refusal) {
    match job {
        BlobJob::Store { to, .. } => answer_store(shared, to, Err(refusal)),
        BlobJob::Load { to, blob, .. } => answer_load(shared, to, blob, Err(refusal)),
    }
}

/// How a job went, for its caller, who is still to be told.
enum Answer {
    Stored(StoreTo, Result<BlobRef, Refusal>),
    Loaded(LoadTo, BlobRef, Result<Bytes, Refusal>),
}

impl Answer {
    fn give<A: App>(self, shared: &Shared<A>) {
        match self {
            Answer::Stored(to, result) => answer_store(shared, to, result),
            Answer::Loaded(to, blob, result) => answer_load(shared, to, blob, result),
        }
    }
}

/// Does one job with the worker's handle onto the store. Returns an immediate
/// answer when ready (or `None` when handed off asynchronously to the group
/// blob copier) and, if the store panicked, what the panic said.
fn work<A: App>(
    shared: &Shared<A>,
    pool: &BlobShared,
    blobs: &mut dyn BlobStore,
    job: BlobJob,
) -> (Option<Answer>, Option<String>) {
    let retry = shared.cfg.engine.retry_after_ms;
    if let Some(group) = &pool.group {
        return work_group(shared, pool, group, blobs, job, retry);
    }
    match job {
        BlobJob::Store {
            to, tenant, data, ..
        } => {
            if let Err(r) = shared.check_client_write_watermark(data.len() as u64) {
                return (Some(Answer::Stored(to, Err(r))), None);
            }
            let stored = guarded(|| store(&mut *blobs, &tenant, &data, || expiry(shared)));
            let (result, said) = match stored {
                Ok(result) => (result.map(|(r, _)| r).map_err(|e| refusal(e, retry)), None),
                Err(text) => (Err(panicked(&text)), Some(text)),
            };
            (Some(Answer::Stored(to, result)), said)
        }
        BlobJob::Load {
            to, tenant, blob, ..
        } => {
            let loaded = guarded(|| load(&*blobs, &tenant, &blob, pool.max_blob, retry));
            let (result, said) = match loaded {
                Ok(result) => (result, None),
                Err(text) => (Err(panicked(&text)), Some(text)),
            };
            (Some(Answer::Loaded(to, blob, result)), said)
        }
    }
}

fn work_group<A: App>(
    shared: &Shared<A>,
    pool: &BlobShared,
    group: &GroupBlobs,
    blobs: &mut dyn BlobStore,
    job: BlobJob,
    retry: u32,
) -> (Option<Answer>, Option<String>) {
    match job {
        BlobJob::Store {
            to,
            tenant,
            data,
            partition,
        } => {
            if let Some(r) = group.stop_refusal() {
                return (Some(Answer::Stored(to, Err(r))), None);
            }
            if let Err(r) = shared.check_client_write_watermark(data.len() as u64) {
                return (Some(Answer::Stored(to, Err(r))), None);
            }
            match guarded(|| {
                store_local_group(&mut *blobs, &tenant, &data, || group_expiry(shared, group))
            }) {
                Ok(Ok(Some((blob, sha256, expires_opt)))) => {
                    let required = expires_opt.map_or(0, |t| t.0.max(1));
                    match group.submit_offer(to, partition, blob, sha256, required) {
                        Ok(()) => (None, None),
                        Err((to, r)) => (Some(Answer::Stored(to, Err(r))), None),
                    }
                }
                Ok(Ok(None)) => (
                    Some(Answer::Stored(to, Err(Refusal::overloaded(retry)))),
                    None,
                ),
                Ok(Err(e)) if is_fatal_store_error(&e) => {
                    let r = group_store_refusal(&e);
                    group.trip_stop(r.clone(), e.to_string(), pool);
                    (Some(Answer::Stored(to, Err(r))), None)
                }
                Ok(Err(e)) => (Some(Answer::Stored(to, Err(refusal(e, retry)))), None),
                Err(text) => {
                    group.trip_stop(
                        Refusal::new(
                            RefusalCode::Unavailable,
                            format!("the blob store panicked: {text}"),
                        ),
                        text.clone(),
                        pool,
                    );
                    (Some(Answer::Stored(to, Err(panicked(&text)))), Some(text))
                }
            }
        }
        BlobJob::Load {
            to,
            tenant,
            blob,
            partition,
        } => {
            if blob.len > pool.max_blob {
                return (Some(Answer::Loaded(to, blob, Err(too_large()))), None);
            }
            if let Some(r) = group.stop_refusal() {
                return (Some(Answer::Loaded(to, blob, Err(r))), None);
            }
            match guarded(|| load_local_group(&*blobs, &tenant, &blob)) {
                Ok(Ok(LocalLoad::Hit(data))) => (Some(Answer::Loaded(to, blob, Ok(data))), None),
                Ok(Ok(LocalLoad::RejectedTenant)) => {
                    (Some(Answer::Loaded(to, blob, Err(not_found()))), None)
                }
                Ok(Ok(LocalLoad::Missing)) => {
                    match group.submit_load(to, partition, tenant, blob) {
                        Ok(()) => (None, None),
                        Err((to, r)) => (Some(Answer::Loaded(to, blob, Err(r))), None),
                    }
                }
                Ok(Err(StoreError::Corrupt(why))) => {
                    match guarded(|| quarantine_local_blob(pool, group, &mut *blobs, &blob, why)) {
                        Ok(Ok((expires, quarantine_gen))) => {
                            group.push_control(BlobControlEvent::Corrupt {
                                partition,
                                blob,
                                expires,
                                quarantine_gen,
                            });
                            match group.submit_load(to, partition, tenant, blob) {
                                Ok(()) => (None, None),
                                Err((to, r)) => (Some(Answer::Loaded(to, blob, Err(r))), None),
                            }
                        }
                        Ok(Err(e)) if is_fatal_store_error(&e) => {
                            let r = group_store_refusal(&e);
                            group.trip_stop(r.clone(), e.to_string(), pool);
                            (Some(Answer::Loaded(to, blob, Err(r))), None)
                        }
                        Ok(Err(e)) => {
                            (Some(Answer::Loaded(to, blob, Err(refusal(e, retry)))), None)
                        }
                        Err(text) => {
                            group.trip_stop(
                                Refusal::new(
                                    RefusalCode::Unavailable,
                                    format!("the blob store panicked: {text}"),
                                ),
                                text.clone(),
                                pool,
                            );
                            (
                                Some(Answer::Loaded(to, blob, Err(panicked(&text)))),
                                Some(text),
                            )
                        }
                    }
                }
                Ok(Err(e)) if is_fatal_store_error(&e) => {
                    let r = group_store_refusal(&e);
                    group.trip_stop(r.clone(), e.to_string(), pool);
                    (Some(Answer::Loaded(to, blob, Err(r))), None)
                }
                Ok(Err(e)) => (Some(Answer::Loaded(to, blob, Err(refusal(e, retry)))), None),
                Err(text) => {
                    group.trip_stop(
                        Refusal::new(
                            RefusalCode::Unavailable,
                            format!("the blob store panicked: {text}"),
                        ),
                        text.clone(),
                        pool,
                    );
                    (
                        Some(Answer::Loaded(to, blob, Err(panicked(&text)))),
                        Some(text),
                    )
                }
            }
        }
    }
}

/// Tells the group blob copier thread that shutdown left it running and
/// refuses all pending upload offers and remote fetch loads.
pub(crate) fn leave_copier<A: App>(shared: &Shared<A>) {
    let Some(pool) = shared.blobs.as_ref() else {
        return;
    };
    let Some(group) = pool.group.as_ref() else {
        return;
    };
    group.left.store(true, Ordering::SeqCst);
    let shutting_down = Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down");
    group.drain_all(shared, true, &shutting_down);
}

/// Tells the group blob listing worker thread that shutdown left it running.
pub(crate) fn leave_names<A: App>(shared: &Shared<A>) {
    let Some(pool) = shared.blobs.as_ref() else {
        return;
    };
    let Some(group) = pool.group.as_ref() else {
        return;
    };
    group.names_worker.left.store(true, Ordering::SeqCst);
    group
        .names_jobs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    group.wake_names();
}

/// Tells worker `index` that a shutdown has left it running, and refuses
/// the jobs still queued: the workers that ended closed the queue as they
/// did, and one left would take them once its call returns. From then on
/// the worker takes no other job, and neither sweeps nor scrubs.
pub(crate) fn leave<A: App>(shared: &Shared<A>, index: usize) {
    let Some(pool) = shared.blobs.as_ref() else {
        return;
    };
    if let Some(worker) = pool.workers.get(index) {
        worker.left.store(true, Ordering::SeqCst);
    }
    close(shared, pool);
}

/// Closes the queue, and refuses what is still in it: the runtime is
/// shutting down.
fn close<A: App>(shared: &Shared<A>, pool: &BlobShared) {
    let shutting_down = || Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down");
    pool.receiver().close(|job| {
        pool.taken(&job);
        refuse(shared, job, shutting_down())
    });
}

/// The loop of worker `index`, with its own handle onto the store. Ends
/// when the runtime stops its workers. The first worker also sweeps.
pub(crate) fn run<A: App>(shared: Arc<Shared<A>>, index: usize, mut blobs: Box<dyn BlobStore>) {
    let pool = shared
        .blobs
        .as_ref()
        .expect("the workers run only when there is a blob store");
    let me = &pool.workers[index];
    let _ = me.thread.set(std::thread::current());
    let sweeps = index == 0 && shared.pins.is_some();
    let mut due = shared
        .clock
        .now()
        .saturating_add(nanos(shared.cfg.sweep_every));
    // What the store's panic said, once this worker's handle onto the store
    // is no longer used.
    let mut failed: Option<String> = None;
    // The first worker scrubs the store, between jobs and while it has none,
    // at the store's share of the rate.
    let mut scrub = if index == 0 {
        let shares = u64::from(shared.cfg.partitions) + 1;
        blobs
            .scrubber()
            .and_then(|scrub| Paced::new(scrub, &shared.cfg, shares, Instant::now()))
    } else {
        None
    };
    let scrub_step = |scrub: &mut Option<Paced>| {
        if let Some(paced) = scrub.as_mut()
            && let Err(text) = guarded(|| paced.run(Instant::now(), &pool.scrub))
        {
            *scrub = None;
            pool.scrub_failed(index, text);
        }
    };
    let give_up = |failed: &mut Option<String>, text: String| {
        let said = if sweeps {
            format!("{text}; staged blobs are no longer swept")
        } else {
            text.clone()
        };
        pool.failed(index, said);
        *failed = Some(text);
    };
    // A worker a shutdown left running does nothing more once the call it
    // was held in has returned and its job is answered.
    let left = || me.left.load(Ordering::SeqCst);
    loop {
        loop {
            // A worker without a store leaves the jobs to those that have
            // one. With none left it refuses them.
            let serves = failed.is_none() || pool.working.load(Ordering::SeqCst) == 0;
            if !serves || left() {
                break;
            }
            let Some(job) = pool.pop() else { break };
            if let Some(text) = &failed {
                refuse(&shared, job, panicked(text));
                continue;
            }
            let (answer, said) = work(&shared, pool, blobs.as_mut(), job);
            if let Some(text) = said {
                // Written where health reads it before the caller hears of
                // it: whoever looks once it has heard sees why.
                give_up(&mut failed, text);
                if let Some(answer) = answer {
                    answer.give(&shared);
                }
                continue;
            }
            if let Some(answer) = answer {
                answer.give(&shared);
            }
            if left() {
                break;
            }
            if sweeps && let Err(text) = guarded(|| sweep(&shared, pool, blobs.as_mut(), &mut due))
            {
                if let Some(group) = &pool.group {
                    group.trip_stop(
                        Refusal::new(
                            RefusalCode::Unavailable,
                            format!("the blob store panicked: {text}"),
                        ),
                        text.clone(),
                        pool,
                    );
                }
                give_up(&mut failed, text);
            }
            if failed.is_none() {
                scrub_step(&mut scrub);
            }
        }
        if shared.workers_stop.load(Ordering::SeqCst) || left() {
            break;
        }
        if sweeps
            && failed.is_none()
            && let Err(text) = guarded(|| sweep(&shared, pool, blobs.as_mut(), &mut due))
        {
            if let Some(group) = &pool.group {
                group.trip_stop(
                    Refusal::new(
                        RefusalCode::Unavailable,
                        format!("the blob store panicked: {text}"),
                    ),
                    text.clone(),
                    pool,
                );
            }
            give_up(&mut failed, text);
        }
        // A store that panicked is not read again.
        if failed.is_some() {
            scrub = None;
        }
        scrub_step(&mut scrub);
        let serves = failed.is_none() || pool.working.load(Ordering::SeqCst) == 0;
        if serves {
            me.sleeping.store(true, Ordering::SeqCst);
        }
        fence(Ordering::SeqCst);
        // A worker that leaves the jobs to the others is not woken for one:
        // it looks again after its nap, in case it is the others' turn to
        // have none left.
        if (!serves || pool.receiver().is_empty()) && !shared.workers_stop.load(Ordering::SeqCst) {
            let mut nap = Duration::from_millis(100);
            if sweeps && failed.is_none() {
                nap = nap.min(Duration::from_nanos(due.saturating_sub(shared.clock.now())));
            }
            if let Some(paced) = &scrub {
                nap = nap.min(paced.due().saturating_duration_since(Instant::now()));
            }
            std::thread::park_timeout(nap);
        }
        me.sleeping.store(false, Ordering::SeqCst);
    }
    // The first worker to stop closes the queue. Whatever is still queued is
    // answered, not dropped; the other workers finish the job in hand.
    close(&shared, pool);
}

/// Executes one [`BlobOp`] requested by [`BlobCopier`] against the local
/// [`BlobStore`]. Returns the matching [`BlobDone`], any fatal [`StoreError`]
/// when returning [`BlobDone::Failed`], and any updated quarantine generation
/// when a corrupt local copy was moved aside.
fn exec_op(
    pool: &BlobShared,
    group: &GroupBlobs,
    store: &mut dyn BlobStore,
    op: BlobOp,
) -> (BlobDone, Option<StoreError>, Option<u64>) {
    match op {
        BlobOp::Stat { blob } => match store.stat(&blob) {
            Ok(st) => (
                BlobDone::Stat(st.map(|s| ClusterBlobStat {
                    sha256: s.sha256,
                    expires: s.staged.map_or(0, |t| t.0.max(1)),
                })),
                None,
                None,
            ),
            Err(StoreError::Corrupt(why)) => {
                match quarantine_local_blob(pool, group, store, &blob, why) {
                    Ok((expires, qgen)) => (BlobDone::Corrupt { expires }, None, Some(qgen)),
                    Err(e) => (BlobDone::Failed, Some(e), None),
                }
            }
            Err(e) => (BlobDone::Failed, Some(e), None),
        },
        BlobOp::ReadRaw { blob, offset, len } => match store.stat(&blob) {
            Ok(None) => (BlobDone::ReadRaw(None), None, None),
            Ok(Some(st)) => {
                let fallback_exp = st.staged.map_or(0, |t| t.0.max(1));
                let want = blob.len.saturating_sub(offset).min(len as u64) as usize;
                let mut buf = vec![0u8; want];
                let mut at = 0usize;
                while at < want {
                    match store.read_raw(&blob, offset + at as u64, &mut buf[at..]) {
                        Ok(0) => {
                            let why =
                                format!("blob {blob} ended before offset {}", offset + at as u64);
                            return match quarantine_local_blob(pool, group, store, &blob, why) {
                                Ok((expires, qgen)) => (
                                    BlobDone::Corrupt {
                                        expires: if expires != 0 { expires } else { fallback_exp },
                                    },
                                    None,
                                    Some(qgen),
                                ),
                                Err(e) => (BlobDone::Failed, Some(e), None),
                            };
                        }
                        Ok(n) => at += n,
                        Err(StoreError::NotFound) => return (BlobDone::ReadRaw(None), None, None),
                        Err(StoreError::Corrupt(why)) => {
                            return match quarantine_local_blob(pool, group, store, &blob, why) {
                                Ok((expires, qgen)) => (
                                    BlobDone::Corrupt {
                                        expires: if expires != 0 { expires } else { fallback_exp },
                                    },
                                    None,
                                    Some(qgen),
                                ),
                                Err(e) => (BlobDone::Failed, Some(e), None),
                            };
                        }
                        Err(e) => return (BlobDone::Failed, Some(e), None),
                    }
                }
                (
                    BlobDone::ReadRaw(Some(BlobRead {
                        stat: ClusterBlobStat {
                            sha256: st.sha256,
                            expires: fallback_exp,
                        },
                        data: Bytes::from(buf),
                    })),
                    None,
                    None,
                )
            }
            Err(StoreError::Corrupt(why)) => {
                match quarantine_local_blob(pool, group, store, &blob, why) {
                    Ok((expires, qgen)) => (BlobDone::Corrupt { expires }, None, Some(qgen)),
                    Err(e) => (BlobDone::Failed, Some(e), None),
                }
            }
            Err(e) => (BlobDone::Failed, Some(e), None),
        },
        BlobOp::Begin => match store.begin() {
            Ok(id) => (BlobDone::Begun(id), None, None),
            Err(StoreError::Full(_) | StoreError::Invalid(_)) => (BlobDone::Full, None, None),
            Err(e) => (BlobDone::Failed, Some(e), None),
        },
        BlobOp::Write { id, data } => match store.write(id, &data) {
            Ok(()) => (BlobDone::Done, None, None),
            Err(e) => (BlobDone::Failed, Some(e), None),
        },
        BlobOp::FinishCopy {
            id,
            blob,
            sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.finish_copy(id, blob, sha256, exp) {
                Ok(effective) => (
                    BlobDone::Finished {
                        expires: effective.map_or(0, |t| t.0.max(1)),
                    },
                    None,
                    None,
                ),
                Err(StoreError::Invalid(_)) => (BlobDone::Mismatch, None, None),
                Err(StoreError::Full(_)) => (BlobDone::Full, None, None),
                Err(e) => (BlobDone::Failed, Some(e), None),
            }
        }
        BlobOp::Restage {
            blob,
            expected_sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.restage(&blob, expected_sha256, exp) {
                Ok(st) => (
                    BlobDone::Stat(st.map(|s| ClusterBlobStat {
                        sha256: s.sha256,
                        expires: s.staged.map_or(0, |t| t.0.max(1)),
                    })),
                    None,
                    None,
                ),
                Err(StoreError::Invalid(_)) => (BlobDone::Mismatch, None, None),
                Err(StoreError::Full(_)) => (BlobDone::Full, None, None),
                Err(StoreError::Corrupt(why)) => {
                    match quarantine_local_blob(pool, group, store, &blob, why) {
                        Ok((expires, qgen)) => (BlobDone::Corrupt { expires }, None, Some(qgen)),
                        Err(e) => (BlobDone::Failed, Some(e), None),
                    }
                }
                Err(e) => (BlobDone::Failed, Some(e), None),
            }
        }
        BlobOp::Abort { id } => {
            store.abort(id);
            (BlobDone::Done, None, None)
        }
        BlobOp::Names { after, max } => {
            let (done, err) = exec_names(store, after.as_ref(), max);
            (done, err, None)
        }
        _ => (
            BlobDone::Failed,
            Some(StoreError::Invalid("unsupported blob op".to_string())),
            None,
        ),
    }
}

fn exec_names(
    store: &mut dyn BlobStore,
    after: Option<&BlobRef>,
    max: usize,
) -> (BlobDone, Option<StoreError>) {
    let mut listed = Vec::with_capacity(max.min(256));
    match store.names(after, max, &mut listed) {
        Ok(end) => {
            let entries = listed
                .into_iter()
                .map(|(blob, staged)| BlobName {
                    blob,
                    expires: staged.map_or(0, |t| t.0.max(1)),
                })
                .collect();
            (BlobDone::Names { entries, end }, None)
        }
        Err(e) => (BlobDone::Failed, Some(e)),
    }
}

/// Runs the dedicated `zr-blob-list` worker thread so `BlobOp::Names` scans
/// never block `zr-blob-copy` from handling offers, reads, or peer transfers.
pub(crate) fn run_names<A: App>(shared: Arc<Shared<A>>, mut blobs: Box<dyn BlobStore>) {
    let Some(pool) = shared.blobs.as_ref() else {
        return;
    };
    let Some(group) = pool.group.as_ref() else {
        return;
    };
    let _ = group.names_worker.thread.set(std::thread::current());
    let left = || group.names_worker.left.load(Ordering::SeqCst);
    loop {
        if shared.workers_stop.load(Ordering::SeqCst) || left() {
            break;
        }
        let job = group
            .names_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let Some(job) = job else {
            group.names_worker.sleeping.store(true, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            let wake_now = !group
                .names_jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
                || shared.workers_stop.load(Ordering::SeqCst)
                || left();
            if !wake_now {
                std::thread::park_timeout(Duration::from_millis(50));
            }
            group.names_worker.sleeping.store(false, Ordering::SeqCst);
            continue;
        };
        if group.is_stopped() {
            continue;
        }
        let (done, fatal) =
            match guarded(|| exec_names(blobs.as_mut(), job.after.as_ref(), job.max)) {
                Ok((done, err)) => (done, err.map(|e| (group_store_refusal(&e), e.to_string()))),
                Err(text) => (
                    BlobDone::Failed,
                    Some((
                        Refusal::new(
                            RefusalCode::Unavailable,
                            format!("the blob store panicked: {text}"),
                        ),
                        format!("the blob store panicked: {text}"),
                    )),
                ),
            };
        group
            .names_done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(NamesDone {
                partition: job.partition,
                op_id: job.op_id,
                done,
                fatal,
            });
        group.has_work.store(true, Ordering::Release);
        group.wake();
    }
    group
        .names_jobs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

fn wake_followers<A: App>(shared: &Shared<A>) {
    for part in &shared.parts {
        if let Some(thread) = part.catch_up.follower.get() {
            thread.unpark();
        }
    }
}

fn note_scope_mismatch<A: App>(shared: &Shared<A>, peer: u16, scope: u64) {
    const KEPT: usize = 16;
    let why = format!("peer {peer}: blob naming scope check value {scope:#x} differs from local");
    let mut listed = shared
        .peers_refused
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if listed.contains(&why) {
        return;
    }
    if listed.len() == KEPT {
        listed.remove(0);
    }
    listed.push(why);
}

#[allow(
    clippy::too_many_arguments,
    reason = "restores joined/whole marks under sync_io once sync and repairs clear"
)]
fn maybe_restore_joined(
    pool: &BlobShared,
    group: &GroupBlobs,
    blobs: &mut dyn BlobStore,
    hub: &PartitionBlobHub,
    synced_targets: &mut BTreeMap<PartitionId, Lsn>,
    clear_partition: Option<PartitionId>,
    seen_quarantine_gen: u64,
    marked_quarantine_gen: &mut u64,
) {
    if group.is_stopped() || hub.any_active_stopped() {
        return;
    }
    let all_copiers_clean = hub.all_active_whole() && !hub.any_active_repairing();
    if clear_partition.is_none()
        && (!all_copiers_clean || *marked_quarantine_gen >= seen_quarantine_gen)
    {
        return;
    }
    let mark_result = guarded(|| {
        let _io = group.sync_io.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(partition) = clear_partition {
            let clearable: Vec<PartitionId> = match &group.wanted {
                Some(wanted) => wanted.take_clearable_sync(synced_targets),
                None => {
                    if synced_targets.contains_key(&partition) {
                        vec![partition]
                    } else {
                        Vec::new()
                    }
                }
            };
            for p in clearable {
                blobs.clear_sync_mark(p)?;
                synced_targets.remove(&p);
            }
        }
        let no_unseen_quarantine = group.quarantine_gen() == seen_quarantine_gen;
        let all_clear = all_copiers_clean
            && no_unseen_quarantine
            && synced_targets.is_empty()
            && group.wanted.as_ref().is_none_or(|w| !w.has_pending_sync());
        if all_clear {
            blobs.mark_joined()?;
        }
        Ok::<bool, StoreError>(all_clear)
    });
    match mark_result {
        Ok(Ok(true)) => {
            *marked_quarantine_gen = seen_quarantine_gen;
            group.whole.store(true, Ordering::Release);
        }
        Ok(Ok(false)) => {}
        Ok(Err(e)) => {
            let r = group_store_refusal(&e);
            group.trip_stop(r, e.to_string(), pool);
        }
        Err(text) => {
            group.trip_stop(
                Refusal::new(
                    RefusalCode::Unavailable,
                    format!("the blob store panicked: {text}"),
                ),
                text,
                pool,
            );
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "carries out all copier hub outputs using caller-owned reusable buffers"
)]
fn handle_hub_outputs<A: App>(
    shared: &Shared<A>,
    pool: &BlobShared,
    group: &GroupBlobs,
    blobs: &mut dyn BlobStore,
    links: &dyn PeerLinks,
    hub: &PartitionBlobHub,
    out: &mut PartitionBlobOutputs,
    pending_ops: &mut VecDeque<(PartitionId, BlobOpId, BlobOp)>,
    synced_targets: &mut BTreeMap<PartitionId, Lsn>,
    encode_buf: &mut Vec<u8>,
    seen_quarantine_gen: u64,
    marked_quarantine_gen: &mut u64,
    on_whole: &dyn Fn(PartitionWholeReport),
) {
    let mut versions = [0u16; MAX_REPLICAS as usize];
    let mut read_versions = false;
    let mut woke_followers = false;
    for (to, notice) in out.epoch_notices.drain(..) {
        if !read_versions {
            links.versions(&mut versions);
            read_versions = true;
        }
        let version = versions
            .get(usize::from(to))
            .copied()
            .filter(|&v| v != 0)
            .unwrap_or_else(|| Versions::KNOWN.highest());
        encode_buf.clear();
        if notice.encode_at(version, encode_buf).is_ok() {
            let _ = links.send(to, version, Bytes::copy_from_slice(encode_buf));
        }
    }
    for report in out.whole_reports.drain(..) {
        on_whole(report);
    }
    for (partition, item) in out.copier_outputs.drain(..) {
        match item {
            BlobOutput::Send { to, message } => {
                let version = if usize::from(to) < usize::from(MAX_REPLICAS) {
                    if !read_versions {
                        links.versions(&mut versions);
                        read_versions = true;
                    }
                    let v = versions[usize::from(to)];
                    if v != 0 {
                        v
                    } else {
                        Versions::RELEASED.highest()
                    }
                } else {
                    let mut wide = vec![0u16; usize::from(to) + 1];
                    links.versions(&mut wide);
                    let v = wide[usize::from(to)];
                    if v != 0 {
                        v
                    } else {
                        Versions::RELEASED.highest()
                    }
                };
                encode_buf.clear();
                message.encode(encode_buf);
                let _ = links.send(to, version, Bytes::copy_from_slice(encode_buf));
            }
            BlobOutput::Store { id, op } => {
                pending_ops.push_back((partition, id, op));
            }
            BlobOutput::Held { id, blob, .. } => {
                if let Some(to) = group.take_offer_waiter(id) {
                    answer_store(shared, to, Ok(blob));
                }
            }
            BlobOutput::TimedOut { id, refusal, .. } => {
                if let Some(to) = group.take_offer_waiter(id) {
                    answer_store(shared, to, Err(refusal));
                }
            }
            BlobOutput::Fetched { blob, .. } => {
                if let Some(wanted) = &group.wanted {
                    wanted.mark_fetched(&blob);
                    woke_followers = true;
                }
            }
            BlobOutput::Absent { blob } => {
                if let Some(wanted) = &group.wanted {
                    wanted.mark_absent_for(partition, &blob);
                    woke_followers = true;
                }
            }
            BlobOutput::LoadReady { id, blob, .. } => {
                if let Some((to, tenant, expected)) = group.take_load_waiter(id) {
                    let result = if blob.len > group.max_blob {
                        Err(too_large())
                    } else {
                        match guarded(|| load_local_group(blobs, &tenant, &expected)) {
                            Ok(Ok(LocalLoad::Hit(data))) => Ok(data),
                            Ok(Ok(LocalLoad::RejectedTenant)) => Err(not_found()),
                            Ok(Ok(LocalLoad::Missing)) => {
                                // Swept between fetch completion and read; do
                                // not return NotFound on local word alone.
                                Err(Refusal::overloaded(group.retry_after_ms))
                            }
                            Ok(Err(StoreError::Corrupt(why))) => {
                                match guarded(|| {
                                    quarantine_local_blob(pool, group, blobs, &expected, why)
                                }) {
                                    Ok(Ok((expires, quarantine_gen))) => {
                                        group.push_control(BlobControlEvent::Corrupt {
                                            partition: Some(partition),
                                            blob: expected,
                                            expires,
                                            quarantine_gen,
                                        });
                                        Err(Refusal::overloaded(group.retry_after_ms))
                                    }
                                    Ok(Err(e)) if is_fatal_store_error(&e) => {
                                        let r = group_store_refusal(&e);
                                        group.trip_stop(r.clone(), e.to_string(), pool);
                                        Err(r)
                                    }
                                    Ok(Err(e)) => Err(refusal(e, group.retry_after_ms)),
                                    Err(text) => {
                                        group.trip_stop(
                                            Refusal::new(
                                                RefusalCode::Unavailable,
                                                format!("the blob store panicked: {text}"),
                                            ),
                                            text.clone(),
                                            pool,
                                        );
                                        Err(panicked(&text))
                                    }
                                }
                            }
                            Ok(Err(e)) if is_fatal_store_error(&e) => {
                                let r = group_store_refusal(&e);
                                group.trip_stop(r.clone(), e.to_string(), pool);
                                Err(r)
                            }
                            Ok(Err(e)) => Err(refusal(e, group.retry_after_ms)),
                            Err(text) => {
                                group.trip_stop(
                                    Refusal::new(
                                        RefusalCode::Unavailable,
                                        format!("the blob store panicked: {text}"),
                                    ),
                                    text.clone(),
                                    pool,
                                );
                                Err(panicked(&text))
                            }
                        }
                    };
                    answer_load(shared, to, expected, result);
                }
            }
            BlobOutput::LoadFailed { id, blob, refusal } => {
                if let Some((to, _, expected)) = group.take_load_waiter(id) {
                    let _ = blob;
                    let answer = if refusal.code == RefusalCode::NotFound {
                        not_found()
                    } else {
                        refusal
                    };
                    answer_load(shared, to, expected, Err(answer));
                }
            }
            BlobOutput::Whole => {
                maybe_restore_joined(
                    pool,
                    group,
                    blobs,
                    hub,
                    synced_targets,
                    Some(partition),
                    seen_quarantine_gen,
                    marked_quarantine_gen,
                );
            }
            BlobOutput::ScopeMismatch { peer, scope } => {
                note_scope_mismatch(shared, peer, scope);
            }
            BlobOutput::EpochNotice { .. } | BlobOutput::WholeReported { .. } => {}
            BlobOutput::Stopped => {
                let r = group.stop_refusal().unwrap_or_else(|| {
                    Refusal::new(
                        RefusalCode::Unavailable,
                        "the blob copier stopped after a storage failure",
                    )
                });
                group.trip_stop(r.clone(), r.detail.clone(), pool);
                pending_ops.clear();
            }
        }
    }
    if *marked_quarantine_gen < seen_quarantine_gen {
        maybe_restore_joined(
            pool,
            group,
            blobs,
            hub,
            synced_targets,
            None,
            seen_quarantine_gen,
            marked_quarantine_gen,
        );
    }
    group.publish_counters(hub.counters());
    if woke_followers {
        wake_followers(shared);
    }
}

/// Runs the peer blob replication worker thread (`zr-blob-copy`) driving the
/// per-partition [`PartitionBlobHub`] over `links` and its dedicated
/// `BlobStore` handle.
#[allow(
    clippy::too_many_arguments,
    reason = "thread entry takes ownership of hub, store, links, and callback"
)]
pub(crate) fn run_copier<A: App>(
    shared: Arc<Shared<A>>,
    mut blobs: Box<dyn BlobStore>,
    mut hub: PartitionBlobHub,
    links: Arc<dyn PeerLinks>,
    initial_sync: Vec<(u32, u64)>,
    retry_every: Nanos,
    on_whole: impl Fn(PartitionWholeReport),
) {
    let Some(pool) = shared.blobs.as_ref() else {
        return;
    };
    let Some(group) = pool.group.as_ref() else {
        return;
    };
    let _ = group.thread.set(std::thread::current());
    let tick_every = (retry_every / 2).clamp(MIN_COPIER_TICK, MAX_COPIER_TICK);
    let mut next_tick = shared.clock.now().saturating_add(tick_every);
    let mut synced_targets: BTreeMap<PartitionId, Lsn> = initial_sync
        .into_iter()
        .map(|(p, lsn)| (p, Lsn(lsn)))
        .collect();
    let mut out = PartitionBlobOutputs::default();
    let mut pending_ops: VecDeque<(PartitionId, BlobOpId, BlobOp)> = VecDeque::new();
    let mut peers_buf: Vec<BlobMessage> = Vec::new();
    let mut offers_buf: Vec<PendingOffer> = Vec::new();
    let mut loads_buf: Vec<PendingLoad> = Vec::new();
    let mut control_buf: Vec<BlobControlEvent> = Vec::new();
    let mut wants_buf: Vec<(BlobRef, Vec<PartitionId>)> = Vec::new();
    let mut names_done_buf: Vec<NamesDone> = Vec::new();
    let mut encode_buf: Vec<u8> = Vec::new();
    let mut seen_quarantine_gen = 0u64;
    let mut marked_quarantine_gen = 0u64;
    let left = || group.left.load(Ordering::SeqCst);

    if !hub.all_active_whole() {
        hub.tick(shared.clock.now(), &mut out);
        handle_hub_outputs(
            &shared,
            pool,
            group,
            blobs.as_mut(),
            &*links,
            &hub,
            &mut out,
            &mut pending_ops,
            &mut synced_targets,
            &mut encode_buf,
            seen_quarantine_gen,
            &mut marked_quarantine_gen,
            &on_whole,
        );
    }

    loop {
        if shared.workers_stop.load(Ordering::SeqCst) || left() {
            break;
        }
        if group.is_stopped() || hub.any_active_stopped() {
            let r = group.stop_refusal().unwrap_or_else(|| {
                Refusal::new(
                    RefusalCode::Unavailable,
                    "the blob copier stopped after a storage failure",
                )
            });
            pending_ops.clear();
            group.drain_all(&shared, false, &r);
            group.sleeping.store(true, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            if !shared.workers_stop.load(Ordering::SeqCst) && !left() {
                std::thread::park_timeout(Duration::from_millis(100));
            }
            group.sleeping.store(false, Ordering::SeqCst);
            continue;
        }

        let now = shared.clock.now();
        let mut worked = false;
        let mut requeued = false;

        group.take_names_done(&mut names_done_buf);
        for res in names_done_buf.drain(..) {
            worked = true;
            if let Some((refusal, reason)) = res.fatal {
                group.trip_stop(refusal, reason, pool);
            }
            if group.is_stopped() {
                continue;
            }
            hub.store_done(now, res.partition, res.op_id, res.done, &mut out);
            if !out.is_empty() {
                handle_hub_outputs(
                    &shared,
                    pool,
                    group,
                    blobs.as_mut(),
                    &*links,
                    &hub,
                    &mut out,
                    &mut pending_ops,
                    &mut synced_targets,
                    &mut encode_buf,
                    seen_quarantine_gen,
                    &mut marked_quarantine_gen,
                    &on_whole,
                );
            } else if marked_quarantine_gen < seen_quarantine_gen {
                maybe_restore_joined(
                    pool,
                    group,
                    blobs.as_mut(),
                    &hub,
                    &mut synced_targets,
                    None,
                    seen_quarantine_gen,
                    &mut marked_quarantine_gen,
                );
            }
        }

        group.take_control(&mut control_buf);
        for event in control_buf.drain(..) {
            worked = true;
            match event {
                BlobControlEvent::AddPartition {
                    partition,
                    copier,
                    record_bytes,
                    first_view,
                    initial_sync,
                } => {
                    if let Some(target) = initial_sync {
                        synced_targets
                            .entry(partition)
                            .and_modify(|cur| *cur = (*cur).max(target))
                            .or_insert(target);
                        group.whole.store(false, Ordering::Release);
                    }
                    hub.add_partition(
                        partition,
                        *copier,
                        record_bytes,
                        first_view,
                        shared.pins.as_deref(),
                    );
                }
                BlobControlEvent::Members {
                    partition,
                    record,
                    record_bytes,
                    role,
                    stint,
                    view,
                } => {
                    let _ = hub.set_members(
                        now,
                        partition,
                        &record,
                        record_bytes,
                        role,
                        stint,
                        view,
                        &mut out,
                    );
                }
                BlobControlEvent::Proposed {
                    partition,
                    epoch,
                    proposed,
                } => {
                    let _ = hub.set_proposed(now, partition, epoch, proposed.as_ref(), &mut out);
                }
                BlobControlEvent::Role {
                    partition,
                    role,
                    fence_view,
                    loading_open_entry,
                } => {
                    hub.set_role(
                        now,
                        partition,
                        role,
                        fence_view,
                        loading_open_entry,
                        &mut out,
                    );
                }
                BlobControlEvent::WholeQuestion {
                    partition,
                    question,
                } => {
                    hub.sync_whole_question(now, partition, question.as_ref(), &mut out);
                }
                BlobControlEvent::Retired { partition, area } => {
                    synced_targets.remove(&partition);
                    hub.set_retired(partition, area, shared.pins.as_deref(), &mut out);
                }
                BlobControlEvent::DropPartition { partition } => {
                    synced_targets.remove(&partition);
                    hub.drop_partition(partition, shared.pins.as_deref(), &mut out);
                }
                BlobControlEvent::Corrupt {
                    partition,
                    blob,
                    expires,
                    quarantine_gen,
                } => {
                    seen_quarantine_gen = seen_quarantine_gen.max(quarantine_gen);
                    hub.note_corrupt(now, partition, blob, expires, &mut out);
                }
            }
        }

        if let Some(wanted) = &group.wanted {
            for p in 0..wanted.partitions() {
                let _ = hub.set_pin(p, wanted.pin(p));
            }
            // Drain unsubmitted wants before pending sync targets so clearing
            // `dirty` inside `drain_unsubmitted_with_partitions` precedes
            // inspecting both maps.
            wanted.drain_unsubmitted_with_partitions(&mut wants_buf);
            let sync_pins = wanted.take_pending_sync();
            if !sync_pins.is_empty() {
                for &(p, lsn) in &sync_pins {
                    let slot = synced_targets.entry(p).or_insert(Lsn::ZERO);
                    if Lsn(lsn) > *slot {
                        *slot = Lsn(lsn);
                    }
                }
                group.whole.store(false, Ordering::Release);
                for &(p, lsn) in &sync_pins {
                    if let Err(why) = hub.enter_not_whole(p, now, vec![(p, lsn)], &mut out) {
                        let r = Refusal::new(RefusalCode::Unavailable, why);
                        group.trip_stop(r, why.to_string(), pool);
                    }
                }
                worked = true;
            }
            for (blob, partitions) in wants_buf.drain(..) {
                for want_part in partitions {
                    match hub.submit_want(now, want_part, blob, &mut out) {
                        Ok(()) => worked = true,
                        Err(r) if r.code == RefusalCode::Overloaded => {
                            wanted.requeue_partition(want_part, &blob);
                            requeued = true;
                        }
                        Err(_) => {
                            // Partition is stopped or not currently held in `hub`;
                            // clear its submitted wait so `in_flight` does not stick.
                            wanted.mark_absent_for(want_part, &blob);
                        }
                    }
                }
            }
        }

        group.take_requests(&mut offers_buf, &mut loads_buf);
        for offer in offers_buf.drain(..) {
            worked = true;
            let partition = hub.pick_offer_partition(&shared, offer.partition);
            if let Err(r) = hub.submit_offer(
                now,
                partition,
                offer.id,
                offer.blob,
                offer.sha256,
                offer.expires,
                &mut out,
            ) && let Some(to) = group.take_offer_waiter(offer.id)
            {
                answer_store(&shared, to, Err(r));
            }
        }
        for req in loads_buf.drain(..) {
            worked = true;
            let partition = hub.pick_load_partition(req.partition);
            if let Err(r) = hub.submit_load(now, partition, req.id, req.blob, &mut out)
                && let Some((to, _, blob)) = group.take_load_waiter(req.id)
            {
                answer_load(&shared, to, blob, Err(r));
            }
        }

        let more_peers = group.take_peers(&mut peers_buf, COPIER_PEER_BURST);
        for msg in peers_buf.drain(..) {
            worked = true;
            let _ = hub.deliver_peer(now, msg, &mut out);
        }

        if now >= next_tick {
            next_tick = now.saturating_add(tick_every);
            hub.tick(now, &mut out);
        }

        if !out.is_empty() {
            handle_hub_outputs(
                &shared,
                pool,
                group,
                blobs.as_mut(),
                &*links,
                &hub,
                &mut out,
                &mut pending_ops,
                &mut synced_targets,
                &mut encode_buf,
                seen_quarantine_gen,
                &mut marked_quarantine_gen,
                &on_whole,
            );
        } else {
            if marked_quarantine_gen < seen_quarantine_gen {
                maybe_restore_joined(
                    pool,
                    group,
                    blobs.as_mut(),
                    &hub,
                    &mut synced_targets,
                    None,
                    seen_quarantine_gen,
                    &mut marked_quarantine_gen,
                );
            }
            group.publish_counters(hub.counters());
        }

        let mut ops_done = 0usize;
        while ops_done < COPIER_OP_BURST
            && !group.is_stopped()
            && !hub.any_active_stopped()
            && !shared.workers_stop.load(Ordering::SeqCst)
            && !left()
        {
            let Some((partition, op_id, op)) = pending_ops.pop_front() else {
                break;
            };
            worked = true;
            if let BlobOp::Names { after, max } = op
                && group.names_enabled.load(Ordering::Acquire)
            {
                group.enqueue_names(NamesJob {
                    partition,
                    op_id,
                    after,
                    max,
                });
                continue;
            }
            ops_done += 1;
            let (done, fatal, qgen) = match guarded(|| exec_op(pool, group, blobs.as_mut(), op)) {
                Ok((done, err, qgen)) => (
                    done,
                    err.map(|e| (group_store_refusal(&e), e.to_string())),
                    qgen,
                ),
                Err(text) => (
                    BlobDone::Failed,
                    Some((
                        Refusal::new(
                            RefusalCode::Unavailable,
                            format!("the blob store panicked: {text}"),
                        ),
                        format!("the blob store panicked: {text}"),
                    )),
                    None,
                ),
            };
            if let Some(qgen) = qgen {
                seen_quarantine_gen = seen_quarantine_gen.max(qgen);
            }
            if let Some((refusal, reason)) = fatal {
                group.trip_stop(refusal, reason, pool);
            }
            hub.store_done(shared.clock.now(), partition, op_id, done, &mut out);
            if !out.is_empty() {
                handle_hub_outputs(
                    &shared,
                    pool,
                    group,
                    blobs.as_mut(),
                    &*links,
                    &hub,
                    &mut out,
                    &mut pending_ops,
                    &mut synced_targets,
                    &mut encode_buf,
                    seen_quarantine_gen,
                    &mut marked_quarantine_gen,
                    &on_whole,
                );
            } else if marked_quarantine_gen < seen_quarantine_gen {
                maybe_restore_joined(
                    pool,
                    group,
                    blobs.as_mut(),
                    &hub,
                    &mut synced_targets,
                    None,
                    seen_quarantine_gen,
                    &mut marked_quarantine_gen,
                );
            }
        }
        if ops_done > 0 {
            group.publish_counters(hub.counters());
        }

        if worked || more_peers || !pending_ops.is_empty() {
            continue;
        }

        group.sleeping.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let wake_now = group.has_work.swap(false, Ordering::AcqRel)
            || group.has_names_done()
            || (!requeued && group.has_follower_news())
            || shared.workers_stop.load(Ordering::SeqCst)
            || left();
        if !wake_now {
            let nap = Duration::from_nanos(next_tick.saturating_sub(shared.clock.now()))
                .min(Duration::from_millis(50));
            std::thread::park_timeout(nap);
        }
        group.sleeping.store(false, Ordering::SeqCst);
    }

    let shutting_down = Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down");
    group.drain_all(&shared, true, &shutting_down);
}

/// Inputs used to decide whether a partition's blob copier starts whole or
/// requires initial peer synchronization.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct PartitionBlobStartInput {
    /// Partition identifier.
    pub partition: PartitionId,
    /// Local membership role of this replica.
    pub member_role: MemberRole,
    /// Number of members in the committed group record.
    pub member_count: usize,
    /// Whether `joined.mark` is durably present on the blob store.
    pub joined: bool,
    /// Whether this boot is forming a brand-new group or fresh learner slot.
    pub is_new_group: bool,
    /// Whether any local log batch, base, log head, or snapshot already exists.
    pub has_data: bool,
    /// Whether blob staging and pin-follower tracking are enabled.
    pub staging: bool,
    /// Pin position reported by the pin follower (or `first - 1` when unstaged).
    pub start_pin: Lsn,
    /// Whether pin-follower recovery skipped ahead of released log history.
    pub skipped: bool,
    /// Persisted `sync-<partition>.lsn` mark read before opening the pin follower.
    pub existing_sync: Option<Lsn>,
}

/// Output of [`decide_partition_blob_start`].
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionBlobStartDecision {
    /// Initial wholeness state passed to `BlobCopier::new`.
    pub start: BlobStart,
    /// Sync target LSN to persist and record when starting `NotWhole`.
    pub sync_target: Option<Lsn>,
    /// Whether any stale in-memory or on-disk sync mark should be cleared.
    pub clear_stale_sync: bool,
}

/// Pure decision function for per-partition [`BlobStart`] initialization.
///
/// Matches runtime boot and D668 single-member semantics:
/// 1. `Retired` starts `Whole` with no sync changes.
/// 2. A sole voting `Member` (`member_count == 1`) starts `Whole` and clears
///    any stale sync mark (`skipped || existing_sync.is_some()`).
/// 3. All other replicas start `NotWhole` whenever they are a `Learner`, need
///    full sync (`!joined && (!is_new_group || has_data)`), skipped history, or
///    have an `existing_sync` mark.
#[doc(hidden)]
pub fn decide_partition_blob_start(input: PartitionBlobStartInput) -> PartitionBlobStartDecision {
    if input.member_role == MemberRole::Retired {
        return PartitionBlobStartDecision {
            start: BlobStart::Whole,
            sync_target: None,
            clear_stale_sync: false,
        };
    }
    if input.member_role == MemberRole::Member && input.member_count == 1 {
        return PartitionBlobStartDecision {
            start: BlobStart::Whole,
            sync_target: None,
            clear_stale_sync: input.skipped || input.existing_sync.is_some(),
        };
    }
    let need_full_sync = !input.joined && (!input.is_new_group || input.has_data);
    let needs_sync = input.member_role == MemberRole::Learner
        || need_full_sync
        || input.skipped
        || input.existing_sync.is_some();
    if needs_sync {
        let target = input
            .start_pin
            .max(input.existing_sync.unwrap_or(Lsn::ZERO));
        let pins = if input.staging {
            vec![(input.partition, target.0)]
        } else {
            Vec::new()
        };
        PartitionBlobStartDecision {
            start: BlobStart::NotWhole { pins },
            sync_target: Some(target),
            clear_stale_sync: false,
        }
    } else {
        PartitionBlobStartDecision {
            start: BlobStart::Whole,
            sync_target: None,
            clear_stale_sync: false,
        }
    }
}

/// Evaluates [`decide_partition_blob_start`] and applies its sync-mark side
/// effects to `store` and `wanted`.
#[doc(hidden)]
pub fn apply_partition_blob_start(
    input: PartitionBlobStartInput,
    store: Option<&mut dyn BlobStore>,
    wanted: Option<&Wanted>,
) -> Result<PartitionBlobStartDecision, StoreError> {
    let decision = decide_partition_blob_start(input);
    if decision.clear_stale_sync {
        if let Some(w) = wanted {
            w.clear_initial_sync(input.partition);
        }
        if let Some(s) = store {
            s.clear_sync_mark(input.partition)?;
        }
    } else if let Some(target) = decision.sync_target {
        if let Some(s) = store {
            s.save_sync_mark(input.partition, target)?;
        }
        if let Some(w) = wanted {
            w.record_initial_sync(input.partition, target);
        }
    }
    Ok(decision)
}

/// Diagnostic counters for per-partition peer blob routing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionBlobCounters {
    /// Incoming peer blob frames dropped silently because the partition is not
    /// held on this node.
    pub unknown_partition_drops: u64,
    /// Upload offers refused because the target partition is unheld or retired.
    pub unknown_partition_offers_refused: u64,
    /// Epoch notices emitted by active partitions on lower-epoch blob frames.
    pub active_epoch_notices: u64,
    /// Epoch notices emitted by stateless retired partition slots on
    /// lower-epoch blob frames.
    pub retired_epoch_notices: u64,
}

/// One wholeness report produced by a partition's primary [`BlobCopier`] to be
/// forwarded to [`zr_cluster::Replica::note_blob_whole`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionWholeReport {
    /// Partition identifier.
    pub partition: PartitionId,
    /// Membership epoch of the open change entry.
    pub epoch: u32,
    /// View in which the wholeness statement was confirmed.
    pub view: u64,
    /// Node number confirmed whole.
    pub node: u16,
    /// Membership stint of `node`.
    pub stint: u64,
    /// Nonce matching the primary's wholeness question.
    pub nonce: u64,
}

/// Aggregated outputs produced by [`PartitionBlobHub`] operations.
#[doc(hidden)]
#[derive(Default)]
pub struct PartitionBlobOutputs {
    /// Per-partition [`BlobOutput`]s excluding translated `EpochNotice` and
    /// `WholeReported` items.
    pub copier_outputs: Vec<(PartitionId, BlobOutput)>,
    /// Consensus [`Body::Epoch`] notices to send back to peers speaking an
    /// earlier epoch: `(destination_node, notice_message)`.
    pub epoch_notices: Vec<(u16, Message)>,
    /// Wholeness statements to deliver to each partition primary's `Replica`.
    pub whole_reports: Vec<PartitionWholeReport>,
}

impl PartitionBlobOutputs {
    fn is_empty(&self) -> bool {
        self.copier_outputs.is_empty()
            && self.epoch_notices.is_empty()
            && self.whole_reports.is_empty()
    }
}

struct ActivePartition {
    copier: BlobCopier,
    record_bytes: Bytes,
    first_view: u64,
    role: Role,
    member_role: MemberRole,
    /// Latest consensus/fence view observed for `NotLeader` route hints.
    view: u64,
}

enum PartitionSlot {
    Active(Box<ActivePartition>),
    Retired(GroupArea),
}

fn committed_blob_route(
    record: &GroupRecord,
    own: bool,
    leader: Option<u16>,
    view: Option<u64>,
) -> RefusalRoute {
    let any_client_addr = record
        .members
        .iter()
        .any(|m| m.address(AddressUse::Client).is_some());
    let mut route = RefusalRoute::default()
        .with_epoch(u64::from(record.epoch))
        .with_own(own);
    if let (Some(_), Some(v)) = (leader, view)
        && v != u64::MAX
    {
        route = route.with_view(v);
    }
    if any_client_addr {
        if let Some(l) = leader
            && let Some(addr) = record.members.address_of(l, AddressUse::Client)
            && !addr.is_empty()
        {
            route = route.with_address(addr);
        }
        let members = record
            .members
            .iter()
            .map(|m| {
                (
                    m.node,
                    m.address(AddressUse::Client).unwrap_or("").to_string(),
                )
            })
            .collect();
        route = route.with_members(members);
    }
    route
}

fn enrich_blob_not_leader(
    refusal: &mut Refusal,
    partition: PartitionId,
    slot: Option<&PartitionSlot>,
) {
    if refusal.code != RefusalCode::NotLeader {
        return;
    }
    if refusal.partition.is_none() {
        refusal.partition = Some(partition);
    }
    if refusal.route.is_some() {
        return;
    }
    let route =
        match slot {
            Some(PartitionSlot::Retired(area)) => {
                Some(committed_blob_route(&area.record, false, None, None))
            }
            Some(PartitionSlot::Active(active)) => GroupRecord::decode(&active.record_bytes)
                .ok()
                .map(|record| {
                    let own = matches!(active.role, Role::Primary | Role::Backup)
                        && active.member_role == MemberRole::Member;
                    let view = refusal.leader.map(|_| active.view);
                    committed_blob_route(&record, own, refusal.leader, view)
                }),
            None => None,
        };
    if let Some(route) = route
        && !route.is_empty()
    {
        refusal.route = Some(Box::new(route));
    }
}

/// Per-partition membership-aware blob replication hub.
///
/// Routes every peer [`BlobMessage`], local upload offer, client load, and
/// membership/role transition strictly by `PartitionId`:
/// * Unheld partitions drop incoming peer frames silently and increment
///   `unknown_partition_drops` (never routing another partition's messages or
///   uploads onto partition `0`).
/// * Upload offers bind strictly to the target partition's primary copier;
///   unheld/retired partitions and non-primary replicas refuse with
///   [`RefusalCode::NotLeader`], while an inherited open-entry load refuses
///   with [`RefusalCode::Overloaded`].
/// * Retired partition slots keep only their [`GroupArea`] and answer
///   lower-epoch peer blob frames with rate-limited [`Body::Epoch`] notices via
///   [`retired_blob_notice`], while clearing [`BlobPins::set_active`] so
///   retired partitions never freeze staged-blob sweeps.
#[doc(hidden)]
pub struct PartitionBlobHub {
    cluster_id: u64,
    self_node: u16,
    notice_retry: Nanos,
    partitions: BTreeMap<PartitionId, PartitionSlot>,
    retired_notice_at: BTreeMap<(PartitionId, u16), Nanos>,
    counters: PartitionBlobCounters,
}

impl PartitionBlobHub {
    /// Creates an empty per-partition blob replication hub for `self_node`.
    pub fn new(cluster_id: u64, self_node: u16, notice_retry: Nanos) -> Self {
        Self {
            cluster_id,
            self_node,
            notice_retry: notice_retry.max(1),
            partitions: BTreeMap::new(),
            retired_notice_at: BTreeMap::new(),
            counters: PartitionBlobCounters::default(),
        }
    }

    /// Returns diagnostic routing counters.
    pub fn counters(&self) -> &PartitionBlobCounters {
        &self.counters
    }

    /// Returns whether every currently active partition copier is whole.
    pub fn all_active_whole(&self) -> bool {
        self.partitions.values().all(|slot| match slot {
            PartitionSlot::Active(slot) => slot.copier.is_whole(),
            PartitionSlot::Retired(_) => true,
        })
    }

    /// Returns whether any active partition copier has stopped.
    pub fn any_active_stopped(&self) -> bool {
        self.partitions.values().any(|slot| match slot {
            PartitionSlot::Active(slot) => slot.copier.is_stopped(),
            PartitionSlot::Retired(_) => false,
        })
    }

    /// Returns whether any active partition copier has quarantined local blobs
    /// awaiting background repair.
    pub fn any_active_repairing(&self) -> bool {
        self.partitions.values().any(|slot| match slot {
            PartitionSlot::Active(slot) => slot.copier.repairing() > 0,
            PartitionSlot::Retired(_) => false,
        })
    }

    /// Notifies active partition copiers that `blob` was found corrupt and
    /// quarantined locally (with prior expiry `expires`, `0` if permanent).
    pub fn note_corrupt(
        &mut self,
        now: Nanos,
        partition: Option<PartitionId>,
        blob: BlobRef,
        expires: u64,
        out: &mut PartitionBlobOutputs,
    ) {
        if let Some(p) = partition
            && let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&p)
        {
            let mut raw = Vec::new();
            slot.copier.note_corrupt(now, blob, expires, &mut raw);
            self.collect_outputs(p, raw, out);
            return;
        }
        let active_parts: Vec<PartitionId> = self
            .partitions
            .iter()
            .filter_map(|(&p, slot)| matches!(slot, PartitionSlot::Active(_)).then_some(p))
            .collect();
        for p in active_parts {
            let mut raw = Vec::new();
            if let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&p) {
                slot.copier.note_corrupt(now, blob, expires, &mut raw);
            }
            self.collect_outputs(p, raw, out);
        }
    }

    fn pick_offer_partition<A: App>(
        &self,
        shared: &Shared<A>,
        requested: Option<PartitionId>,
    ) -> PartitionId {
        if let Some(p) = requested {
            return p;
        }
        for (&p, slot) in &self.partitions {
            if matches!(slot, PartitionSlot::Active(_))
                && shared
                    .parts
                    .get(p as usize)
                    .is_some_and(|part| part.leads.load(Ordering::Acquire))
            {
                return p;
            }
        }
        self.partitions
            .iter()
            .find_map(|(&p, slot)| matches!(slot, PartitionSlot::Active(_)).then_some(p))
            .unwrap_or(0)
    }

    fn pick_load_partition(&self, requested: Option<PartitionId>) -> PartitionId {
        if let Some(p) = requested {
            return p;
        }
        self.partitions
            .iter()
            .find_map(|(&p, slot)| matches!(slot, PartitionSlot::Active(_)).then_some(p))
            .unwrap_or(0)
    }

    /// Transitions an active partition into not-whole sync mode.
    pub fn enter_not_whole(
        &mut self,
        partition: PartitionId,
        now: Nanos,
        pins: Vec<(u32, u64)>,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), &'static str> {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return Ok(());
        };
        let mut raw = Vec::new();
        slot.copier.enter_not_whole(now, pins, &mut raw)?;
        self.collect_outputs(partition, raw, out);
        Ok(())
    }

    /// Returns the active [`BlobCopier`] for `partition`, if held.
    pub fn copier(&self, partition: PartitionId) -> Option<&BlobCopier> {
        match self.partitions.get(&partition) {
            Some(PartitionSlot::Active(slot)) => Some(&slot.copier),
            _ => None,
        }
    }

    /// Returns whether `partition` is currently in the stateless retired slot.
    pub fn is_retired(&self, partition: PartitionId) -> bool {
        matches!(
            self.partitions.get(&partition),
            Some(PartitionSlot::Retired(_))
        )
    }

    /// Installs an active partition copier with its initial encoded group record.
    pub fn add_partition(
        &mut self,
        partition: PartitionId,
        copier: BlobCopier,
        record_bytes: Bytes,
        first_view: u64,
        pins: Option<&BlobPins>,
    ) {
        let member_role = copier.member_role();
        let view = copier.view().max(first_view);
        self.partitions.insert(
            partition,
            PartitionSlot::Active(Box::new(ActivePartition {
                copier,
                record_bytes,
                first_view,
                role: Role::Backup,
                member_role,
                view,
            })),
        );
        self.retired_notice_at.retain(|&(p, _), _| p != partition);
        if let Some(pins) = pins {
            pins.set_active(partition, true);
        }
    }

    /// Updates an active partition's committed group record and membership role.
    #[allow(clippy::too_many_arguments)]
    pub fn set_members(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        record: &GroupRecord,
        record_bytes: Bytes,
        role: MemberRole,
        stint: u64,
        view: u64,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), &'static str> {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return Ok(());
        };
        slot.record_bytes = record_bytes;
        slot.first_view = record.first_view;
        slot.member_role = role;
        slot.view = view;
        let mut raw = Vec::new();
        slot.copier
            .set_group_record(now, record, role, stint, view, &mut raw)?;
        self.collect_outputs(partition, raw, out);
        Ok(())
    }

    /// Updates an active partition's proposed member list for an open change entry.
    pub fn set_proposed(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        epoch: u32,
        proposed: Option<&Members>,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), &'static str> {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return Ok(());
        };
        let mut raw = Vec::new();
        slot.copier.set_proposed(now, epoch, proposed, &mut raw)?;
        self.collect_outputs(partition, raw, out);
        Ok(())
    }

    /// Updates an active partition's consensus role, fence view, and open-entry loading flag.
    pub fn set_role(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        role: Role,
        fence_view: u64,
        loading_open_entry: bool,
        out: &mut PartitionBlobOutputs,
    ) {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return;
        };
        slot.role = role;
        slot.view = fence_view;
        let mut raw = Vec::new();
        slot.copier
            .set_role(now, role, fence_view, loading_open_entry, &mut raw);
        self.collect_outputs(partition, raw, out);
    }

    /// Replaces `partition` with a stateless retired slot answering lower-epoch notices.
    pub fn set_retired(
        &mut self,
        partition: PartitionId,
        area: GroupArea,
        pins: Option<&BlobPins>,
        out: &mut PartitionBlobOutputs,
    ) {
        if let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) {
            let mut raw = Vec::new();
            slot.copier.set_retired(area.record.epoch, &mut raw);
            self.collect_outputs(partition, raw, out);
        }
        self.partitions
            .insert(partition, PartitionSlot::Retired(area));
        self.retired_notice_at.retain(|&(p, _), _| p != partition);
        if let Some(pins) = pins {
            pins.set_active(partition, false);
        }
    }

    /// Removes `partition` from the hub and deactivates its pin floor.
    pub fn drop_partition(
        &mut self,
        partition: PartitionId,
        pins: Option<&BlobPins>,
        out: &mut PartitionBlobOutputs,
    ) {
        if let Some(PartitionSlot::Active(mut slot)) = self.partitions.remove(&partition) {
            let epoch = slot.copier.epoch();
            let mut raw = Vec::new();
            slot.copier.set_retired(epoch, &mut raw);
            for item in raw {
                if !matches!(
                    item,
                    BlobOutput::EpochNotice { .. } | BlobOutput::WholeReported { .. }
                ) {
                    out.copier_outputs.push((partition, item));
                }
            }
        }
        self.retired_notice_at.retain(|&(p, _), _| p != partition);
        if let Some(pins) = pins {
            pins.set_active(partition, false);
        }
    }

    /// Synchronizes the primary's current wholeness question with `partition`'s copier.
    pub fn sync_whole_question(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        question: Option<&BlobWholeQuestion>,
        out: &mut PartitionBlobOutputs,
    ) {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return;
        };
        let mut raw = Vec::new();
        slot.copier.sync_whole_question(now, question, &mut raw);
        self.collect_outputs(partition, raw, out);
    }

    /// Advances `partition`'s copier pin position to `lsn`.
    pub fn set_pin(&mut self, partition: PartitionId, lsn: Lsn) -> Result<(), Refusal> {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return Ok(());
        };
        slot.copier.set_pin(partition, lsn.0)
    }

    /// Submits a client upload offer to `partition`'s primary copier.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_offer(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        id: u64,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: u64,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), Refusal> {
        let mut raw = Vec::new();
        let res = match self.partitions.get_mut(&partition) {
            Some(PartitionSlot::Active(slot)) => {
                slot.copier.offer(now, id, blob, sha256, expires, &mut raw)
            }
            _ => {
                self.counters.unknown_partition_offers_refused += 1;
                Err(Refusal::not_leader(
                    None,
                    "partition is not held on this node",
                ))
            }
        };
        match res {
            Ok(()) => {
                self.collect_outputs(partition, raw, out);
                Ok(())
            }
            Err(mut refusal) => {
                enrich_blob_not_leader(&mut refusal, partition, self.partitions.get(&partition));
                Err(refusal)
            }
        }
    }

    /// Submits a remote blob load request for `partition`.
    pub fn submit_load(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        id: u64,
        blob: BlobRef,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), Refusal> {
        let mut raw = Vec::new();
        let res = match self.partitions.get_mut(&partition) {
            Some(PartitionSlot::Active(slot)) => slot.copier.load(now, id, blob, &mut raw),
            _ => Err(Refusal::not_leader(
                None,
                "partition is not held on this node",
            )),
        };
        match res {
            Ok(()) => {
                self.collect_outputs(partition, raw, out);
                Ok(())
            }
            Err(mut refusal) => {
                enrich_blob_not_leader(&mut refusal, partition, self.partitions.get(&partition));
                Err(refusal)
            }
        }
    }

    /// Registers a missing blob that `partition` needs from peers.
    pub fn submit_want(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        blob: BlobRef,
        out: &mut PartitionBlobOutputs,
    ) -> Result<(), Refusal> {
        let mut raw = Vec::new();
        let res = match self.partitions.get_mut(&partition) {
            Some(PartitionSlot::Active(slot)) => slot.copier.want(now, blob, &mut raw),
            _ => Err(Refusal::not_leader(
                None,
                "partition is not held on this node",
            )),
        };
        match res {
            Ok(()) => {
                self.collect_outputs(partition, raw, out);
                Ok(())
            }
            Err(mut refusal) => {
                enrich_blob_not_leader(&mut refusal, partition, self.partitions.get(&partition));
                Err(refusal)
            }
        }
    }

    /// Routes one decoded peer [`BlobMessage`] to its target partition.
    /// Returns `true` if the partition was known (active or retired) and
    /// `false` if the partition is unheld and the frame was dropped silently.
    pub fn deliver_peer(
        &mut self,
        now: Nanos,
        message: BlobMessage,
        out: &mut PartitionBlobOutputs,
    ) -> bool {
        let partition = message.partition;
        match self.partitions.get_mut(&partition) {
            None => {
                self.counters.unknown_partition_drops += 1;
                false
            }
            Some(PartitionSlot::Retired(area)) => {
                if let Some(notice) =
                    retired_blob_notice(self.cluster_id, partition, area, &message)
                {
                    let key = (partition, message.from);
                    let allowed = self
                        .retired_notice_at
                        .get(&key)
                        .is_none_or(|&t| now >= t.saturating_add(self.notice_retry));
                    if allowed {
                        let cap = (MAX_REPLICAS as usize) * 8;
                        if !self.retired_notice_at.contains_key(&key)
                            && self.retired_notice_at.len() >= cap
                        {
                            let retry = self.notice_retry;
                            self.retired_notice_at
                                .retain(|_, t| now < t.saturating_add(retry));
                            if self.retired_notice_at.len() >= cap
                                && let Some((&oldest, _)) =
                                    self.retired_notice_at.iter().min_by_key(|&(_, t)| *t)
                            {
                                self.retired_notice_at.remove(&oldest);
                            }
                        }
                        self.retired_notice_at.insert(key, now);
                        self.counters.retired_epoch_notices += 1;
                        out.epoch_notices.push((message.from, notice));
                    }
                }
                true
            }
            Some(PartitionSlot::Active(slot)) => {
                let mut raw = Vec::new();
                slot.copier.receive(now, message, &mut raw);
                self.collect_outputs(partition, raw, out);
                true
            }
        }
    }

    /// Completes one local blob store operation for `partition`.
    pub fn store_done(
        &mut self,
        now: Nanos,
        partition: PartitionId,
        op_id: BlobOpId,
        done: BlobDone,
        out: &mut PartitionBlobOutputs,
    ) {
        let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) else {
            return;
        };
        let mut raw = Vec::new();
        slot.copier.store_done(now, op_id, done, &mut raw);
        self.collect_outputs(partition, raw, out);
    }

    /// Advances timeouts and periodic retries across all active partitions.
    pub fn tick(&mut self, now: Nanos, out: &mut PartitionBlobOutputs) {
        let active_parts: Vec<PartitionId> = self
            .partitions
            .iter()
            .filter_map(|(&p, slot)| matches!(slot, PartitionSlot::Active(_)).then_some(p))
            .collect();
        for partition in active_parts {
            let mut raw = Vec::new();
            if let Some(PartitionSlot::Active(slot)) = self.partitions.get_mut(&partition) {
                slot.copier.tick(now, &mut raw);
            }
            self.collect_outputs(partition, raw, out);
        }
    }

    fn collect_outputs(
        &mut self,
        partition: PartitionId,
        raw: Vec<BlobOutput>,
        out: &mut PartitionBlobOutputs,
    ) {
        let notice_meta = match self.partitions.get(&partition) {
            Some(PartitionSlot::Active(slot)) => Some((
                slot.copier.epoch(),
                slot.copier.stint(),
                slot.first_view,
                slot.record_bytes.clone(),
            )),
            _ => None,
        };
        for item in raw {
            match item {
                BlobOutput::EpochNotice { to } => {
                    if let Some((epoch, stint, first_view, ref record_bytes)) = notice_meta {
                        self.counters.active_epoch_notices += 1;
                        out.epoch_notices.push((
                            to,
                            Message::in_epoch(
                                self.cluster_id,
                                partition,
                                self.self_node,
                                epoch,
                                stint,
                                first_view,
                                Body::Epoch {
                                    record: record_bytes.clone(),
                                },
                            ),
                        ));
                    }
                }
                BlobOutput::WholeReported {
                    epoch,
                    view,
                    node,
                    stint,
                    nonce,
                } => {
                    out.whole_reports.push(PartitionWholeReport {
                        partition,
                        epoch,
                        view,
                        node,
                        stint,
                        nonce,
                    });
                }
                BlobOutput::TimedOut {
                    id,
                    blob,
                    mut refusal,
                } => {
                    enrich_blob_not_leader(
                        &mut refusal,
                        partition,
                        self.partitions.get(&partition),
                    );
                    out.copier_outputs
                        .push((partition, BlobOutput::TimedOut { id, blob, refusal }));
                }
                BlobOutput::LoadFailed {
                    id,
                    blob,
                    mut refusal,
                } => {
                    enrich_blob_not_leader(
                        &mut refusal,
                        partition,
                        self.partitions.get(&partition),
                    );
                    out.copier_outputs
                        .push((partition, BlobOutput::LoadFailed { id, blob, refusal }));
                }
                other => out.copier_outputs.push((partition, other)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// A port's job that stores `bytes` bytes for `tenant`.
    fn store(tenant: &'static [u8], bytes: usize) -> BlobJob {
        BlobJob::Store {
            to: StoreTo::Edge {
                edge: 0,
                generation: 0,
                conn: 1,
                request: 1,
            },
            tenant: Bytes::from_static(tenant),
            data: Bytes::from(vec![0; bytes]),
            partition: None,
        }
    }

    #[test]
    fn a_server_that_carries_no_tenant_lets_its_ports_blobs_in_and_out_with_no_lock() {
        // Two workers and blobs of at most 1,024 bytes: 2,048 may wait.
        let blobs = BlobShared::new(mpsc::channel(16), 2, 1_024);
        let none = Bytes::new();
        for _ in 0..3 {
            // A blob to store, counted from before it is queued until a
            // worker takes it, and a load, which counts no bytes.
            let job = store(b"", 1_000);
            assert!(blobs.admit_from_port(&none, 1_000, false).is_ok());
            assert!(blobs.admit_from_port(&none, 1_000, false).is_ok());
            // The bound to the byte: 48 more fill it, and one more is
            // refused.
            assert!(blobs.admit_from_port(&none, 48, false).is_ok());
            assert!(blobs.admit_from_port(&none, 1, false).is_err());
            assert_eq!(blobs.waiting.load(Ordering::SeqCst), 2_048);
            blobs.taken(&store(b"", 48));
            blobs.taken(&job);
            blobs.taken(&job);
            assert!(blobs.admit_from_port(&none, 0, false).is_ok());
            assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
        }
        assert_eq!(blobs.locks.load(Ordering::SeqCst), 0, "a lock was taken");

        // Once a tenant is seen, the blobs that name none are held as one
        // tenant: at most half of what the others leave.
        let a = Bytes::from_static(b"a");
        assert!(blobs.admit_from_port(&a, 0, false).is_ok());
        assert!(blobs.admit_from_port(&none, 1_000, false).is_ok());
        assert!(matches!(
            blobs.admit_from_port(&none, 1_000, false),
            Err(PastBytes::Tenant)
        ));
        assert!(blobs.admit_from_port(&a, 500, false).is_ok());
        blobs.taken(&store(b"", 1_000));
        blobs.taken(&store(b"a", 500));
        assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
        let by_tenant = blobs.lock_by_tenant();
        assert!(by_tenant.by_tenant.is_empty());
        assert_eq!(by_tenant.total, 0);
    }

    #[test]
    fn the_embedding_programs_blobs_that_wait_count_with_the_ports_blobs_that_name_no_tenant() {
        // One worker and blobs of at most 1,000 bytes: once the ports carry
        // tenants, 3,000 may wait, and a tenant may hold half of what the
        // others leave.
        let blobs = BlobShared::new(mpsc::channel(16), 1, 1_000);
        let none = Bytes::new();
        let a = Bytes::from_static(b"a");
        assert!(blobs.admit_from_port(&a, 0, false).is_ok());
        // A blob of the embedding program's, of a tenant's or not, waits.
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Never);
        assert!(blobs.admit(1_000));
        blobs.embedded_enter();
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Waiting);
        // A port's blob that names no tenant counts with it: 1,000 held and
        // 1,000 more would be more than half of the 1,000 the others leave.
        assert!(matches!(
            blobs.admit_from_port(&none, 1_000, false),
            Err(PastBytes::Tenant)
        ));
        // A tenant's own part does not count it: it holds none, and 1,000 is
        // half of the 2,000 the others leave.
        assert!(blobs.admit_from_port(&a, 1_000, false).is_ok());
        let embedded = BlobJob::Store {
            to: StoreTo::Slot(crate::slot::pair().0),
            tenant: Bytes::from_static(b"a"),
            data: Bytes::from(vec![0; 1_000]),
            partition: None,
        };
        blobs.taken(&embedded);
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Idle);
        blobs.taken(&store(b"a", 1_000));
        assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
        // With the embedding program's blob gone, the same blob that names no
        // tenant is let in.
        assert!(blobs.admit_from_port(&none, 1_000, false).is_ok());
        blobs.taken(&store(b"", 1_000));
        assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn embedded_blob_state_tracks_waiting_jobs_and_returns_to_idle() {
        let blobs = BlobShared::new(mpsc::channel(16), 1, 1_024);
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Never);
        blobs.embedded_seen();
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Idle);
        blobs.embedded_enter();
        blobs.embedded_enter();
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Waiting);
        let load = BlobJob::Load {
            to: LoadTo::Slot(crate::slot::pair().0),
            tenant: Bytes::new(),
            blob: BlobRef {
                hash: [0; 32],
                len: 0,
            },
            partition: None,
        };
        let store_job = BlobJob::Store {
            to: StoreTo::Slot(crate::slot::pair().0),
            tenant: Bytes::new(),
            data: Bytes::new(),
            partition: None,
        };
        blobs.taken(&load);
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Waiting);
        blobs.taken(&store_job);
        assert_eq!(blobs.embedded_state(), EmbeddedBlobs::Idle);
    }

    /// One blob counted in and out of the bytes that wait, as a row of
    /// [`what_counting_a_ports_blob_costs`] does it.
    type Step = fn(&BlobShared, &Bytes, &BlobJob);

    #[test]
    fn what_counting_a_ports_blob_costs() {
        let rounds: u64 = 200_000;
        let none = Bytes::new();
        let job = store(b"", 1_000);
        let before: Step = |blobs, _, job| {
            assert!(blobs.admit_within(1_000, blobs.may_wait));
            blobs.release(job.waits());
        };
        let rows: [(&str, bool, Step); 4] = [
            (
                "the steps every blob took before tenants were counted",
                false,
                before,
            ),
            (
                "a port's blob on a server that carries no tenant, with no lock",
                false,
                |blobs, none, job| {
                    assert!(blobs.admit_from_port(none, 1_000, false).is_ok());
                    blobs.taken(job);
                },
            ),
            (
                "a port's blob that names no tenant on a server that carries tenants, let in under the lock",
                true,
                |blobs, none, job| {
                    assert!(blobs.admit_from_port(none, 1_000, true).is_ok());
                    blobs.taken(job);
                },
            ),
            // The first row again, last, to show how far two runs of the
            // same steps differ.
            (
                "the steps every blob took before tenants were counted, again",
                false,
                before,
            ),
        ];
        for threads in [1, 8] {
            for (label, tenants, step) in rows {
                // Eight workers and blobs of at most 1 MiB, so that eight
                // threads' blobs at once are never refused.
                let blobs = BlobShared::new(mpsc::channel(16), 8, 1 << 20);
                blobs.carries_tenants.store(tenants, Ordering::SeqCst);
                let started = Instant::now();
                std::thread::scope(|scope| {
                    for _ in 0..threads {
                        scope.spawn(|| {
                            for _ in 0..rounds {
                                step(&blobs, &none, &job);
                            }
                        });
                    }
                });
                let took = started.elapsed();
                assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
                assert_eq!(blobs.lock_by_tenant().total, 0);
                println!(
                    "MEASURE blob bytes, {threads} threads, {label}: {} ns a blob in each thread",
                    took.as_nanos() / u128::from(rounds)
                );
            }
        }
    }

    #[test]
    fn group_blob_peer_inbox_bounds_count_and_bytes_and_counts_drops() {
        let g = GroupBlobs::new(GroupBlobsInit {
            offers_cap: 4,
            loads_cap: 4,
            inbox_cap: 2,
            inbox_bytes_cap: 100,
            max_blob: 1024,
            retry_after_ms: 10,
            initially_whole: true,
            swept: Timestamp(50),
            wanted: None,
            sync_io: Arc::new(Mutex::new(())),
        });
        assert_eq!(g.swept(), Timestamp(50));
        g.note_swept(Timestamp(20));
        assert_eq!(g.swept(), Timestamp(50));
        g.note_swept(Timestamp(80));
        assert_eq!(g.swept(), Timestamp(80));
        let msg = BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: zr_cluster::BlobBody::Have {
                scope: 0,
                blob: BlobRef {
                    hash: [1; 32],
                    len: 10,
                },
                sha256: [1; 32],
                expires: 0,
            },
        };
        // First oversized frame is admitted when inbox is empty, second drops on bytes.
        assert!(g.push_peer(msg.clone(), 150));
        assert!(!g.push_peer(msg.clone(), 10));
        let mut drained = Vec::new();
        assert!(!g.take_peers(&mut drained, 8));
        assert_eq!(drained.len(), 1);

        // Count cap of 2 drops the third frame even when bytes fit.
        assert!(g.push_peer(msg.clone(), 20));
        assert!(g.push_peer(msg.clone(), 20));
        assert!(!g.push_peer(msg, 20));
        assert_eq!(g.inbox_counts(), (3, 2));
    }

    #[test]
    fn partition_blob_hub_enforces_unknown_partition_primary_binding_multi_partition_and_retired_notices()
     {
        use zr_cluster::{AreaMark, BlobBody, BlobConfig, BlobMembers, BlobStart, Member};

        assert_eq!(LAST_BLOB_TAG, BlobMessage::LAST_TAG);
        assert_eq!(LAST_BLOB_TAG, 72);
        assert!(tracks_sync(true));
        assert!(!tracks_sync(false));

        let base_in = PartitionBlobStartInput {
            partition: 2,
            member_role: MemberRole::Member,
            member_count: 3,
            joined: true,
            is_new_group: false,
            has_data: false,
            staging: true,
            start_pin: Lsn(10),
            skipped: false,
            existing_sync: None,
        };
        assert_eq!(
            decide_partition_blob_start(PartitionBlobStartInput {
                member_role: MemberRole::Retired,
                skipped: true,
                existing_sync: Some(Lsn(50)),
                ..base_in
            }),
            PartitionBlobStartDecision {
                start: BlobStart::Whole,
                sync_target: None,
                clear_stale_sync: false,
            }
        );
        // Sole member (D668) starts Whole and clears stale sync marks.
        assert_eq!(
            decide_partition_blob_start(PartitionBlobStartInput {
                member_count: 1,
                skipped: true,
                existing_sync: Some(Lsn(25)),
                ..base_in
            }),
            PartitionBlobStartDecision {
                start: BlobStart::Whole,
                sync_target: None,
                clear_stale_sync: true,
            }
        );
        // Learner starts NotWhole even when joined.mark is already present.
        assert_eq!(
            decide_partition_blob_start(PartitionBlobStartInput {
                member_role: MemberRole::Learner,
                joined: true,
                existing_sync: Some(Lsn(15)),
                ..base_in
            }),
            PartitionBlobStartDecision {
                start: BlobStart::NotWhole {
                    pins: vec![(2, 15)]
                },
                sync_target: Some(Lsn(15)),
                clear_stale_sync: false,
            }
        );
        // New group without data starts Whole; with data starts NotWhole.
        assert_eq!(
            decide_partition_blob_start(PartitionBlobStartInput {
                joined: false,
                is_new_group: true,
                has_data: false,
                ..base_in
            }),
            PartitionBlobStartDecision {
                start: BlobStart::Whole,
                sync_target: None,
                clear_stale_sync: false,
            }
        );
        assert_eq!(
            decide_partition_blob_start(PartitionBlobStartInput {
                joined: false,
                is_new_group: true,
                has_data: true,
                staging: false,
                ..base_in
            }),
            PartitionBlobStartDecision {
                start: BlobStart::NotWhole { pins: Vec::new() },
                sync_target: Some(Lsn(10)),
                clear_stale_sync: false,
            }
        );
        // Side effects of `apply_partition_blob_start`.
        {
            let mut store = zr_blob::MemBlobStore::new();
            let wanted = Wanted::new(4, 16, true);
            let d = apply_partition_blob_start(
                PartitionBlobStartInput {
                    member_role: MemberRole::Learner,
                    start_pin: Lsn(7),
                    existing_sync: Some(Lsn(12)),
                    ..base_in
                },
                Some(&mut store),
                Some(&wanted),
            )
            .unwrap();
            assert_eq!(d.sync_target, Some(Lsn(12)));
            assert_eq!(store.sync_mark(2).unwrap(), Some(Lsn(12)));
            assert!(
                wanted
                    .take_clearable_sync(&BTreeMap::from([(2, Lsn(11))]))
                    .is_empty()
            );

            let d_clear = apply_partition_blob_start(
                PartitionBlobStartInput {
                    member_count: 1,
                    skipped: false,
                    existing_sync: Some(Lsn(12)),
                    ..base_in
                },
                Some(&mut store),
                Some(&wanted),
            )
            .unwrap();
            assert!(d_clear.clear_stale_sync);
            assert_eq!(store.sync_mark(2).unwrap(), None);
            assert!(!wanted.has_pending_sync());
            assert!(
                wanted
                    .take_clearable_sync(&BTreeMap::from([(2, Lsn(100))]))
                    .is_empty()
            );
        }

        let pins = BlobPins::new(3);
        pins.raise(0, Timestamp(100));
        pins.raise(1, Timestamp(50));
        pins.raise(2, Timestamp(20));
        assert_eq!(pins.horizon(), Timestamp(20));

        let mut hub = PartitionBlobHub::new(7, 0, 10_000_000);
        let rec0 = GroupRecord::formation(
            Members::from_vec(vec![
                Member::formation(0),
                Member::formation(1),
                Member::formation(2),
            ])
            .unwrap(),
        );
        let rec1 = GroupRecord::formation(
            Members::from_vec(vec![Member::formation(0), Member::formation(3)]).unwrap(),
        );

        let cfg0 = BlobConfig::new(7, 0, 1);
        let c0 = BlobCopier::new(
            cfg0,
            0,
            BlobMembers::from_members(&rec0.members).unwrap(),
            BlobStart::Whole,
        )
        .unwrap();
        let cfg1 = BlobConfig::new(7, 0, 2);
        let c1 = BlobCopier::new(
            cfg1,
            1,
            BlobMembers::from_members(&rec1.members).unwrap(),
            BlobStart::Whole,
        )
        .unwrap();
        hub.add_partition(0, c0, rec0.to_bytes(), 0, Some(&pins));
        hub.add_partition(1, c1, rec1.to_bytes(), 0, Some(&pins));
        // Partition 2 is not held on this node.
        pins.set_active(2, false);
        assert_eq!(pins.horizon(), Timestamp(50));

        let blob = BlobRef {
            hash: [0xAB; 32],
            len: 16,
        };
        let sha = [0xCD; 32];
        let mut out = PartitionBlobOutputs::default();

        // Unknown/unheld partition peer message is dropped silently and counted,
        // never routed to partition 0.
        let unknown_msg = BlobMessage {
            cluster_id: 7,
            partition: 2,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Want { blob, offset: 0 },
        };
        assert!(!hub.deliver_peer(0, unknown_msg, &mut out));
        assert_eq!(hub.counters().unknown_partition_drops, 1);
        assert!(out.copier_outputs.is_empty());
        assert!(out.epoch_notices.is_empty());

        // Upload targeting unheld partition 2 is refused with NotLeader (never
        // routed onto partition 0).
        let err = hub
            .submit_offer(0, 2, 1, blob, sha, 0, &mut out)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::NotLeader);
        assert_eq!(hub.counters().unknown_partition_offers_refused, 1);

        // Before `Role::Primary`, backup partition 0 refuses uploads with NotLeader.
        let err = hub
            .submit_offer(0, 0, 1, blob, sha, 0, &mut out)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::NotLeader);

        // Primary while `loading_open_entry == true` refuses with Overloaded.
        hub.set_role(0, 0, Role::Primary, 1, true, &mut out);
        let err = hub
            .submit_offer(0, 0, 1, blob, sha, 0, &mut out)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::Overloaded);

        // Once ready, partition 0 accepts its offer while partition 1 (still
        // Backup) refuses independently — same blob is counted independently
        // per partition.
        hub.set_role(0, 0, Role::Primary, 1, false, &mut out);
        hub.submit_offer(0, 0, 1, blob, sha, 0, &mut out).unwrap();
        assert_eq!(hub.copier(0).unwrap().open_offers(), 1);
        assert_eq!(
            hub.submit_offer(0, 1, 2, blob, sha, 0, &mut out)
                .unwrap_err()
                .code,
            RefusalCode::NotLeader
        );
        hub.set_role(0, 1, Role::Primary, 2, false, &mut out);
        hub.submit_offer(0, 1, 2, blob, sha, 0, &mut out).unwrap();
        assert_eq!(hub.copier(1).unwrap().open_offers(), 1);
        assert_eq!(hub.copier(0).unwrap().open_offers(), 1);

        // Retiring partition 1 drops its live copier into a stateless retired
        // slot, marks partition 1 inactive in BlobPins (unblocking horizon to
        // partition 0's 100), refuses new offers, and answers lower-epoch peer
        // blob frames with a Body::Epoch notice carrying the retiring record.
        let retired_rec = GroupRecord {
            epoch: 2,
            q: 10,
            hash: 0x5555,
            first_view: 3,
            members: Members::from_vec(vec![Member::formation(3)]).unwrap(),
        };
        let retired_area = GroupArea {
            role: MemberRole::Retired,
            mark: AreaMark::None,
            node: 0,
            stint: 0,
            record: retired_rec.clone(),
        };
        out = PartitionBlobOutputs::default();
        hub.set_retired(1, retired_area, Some(&pins), &mut out);
        assert!(hub.is_retired(1));
        assert!(!pins.is_active(1));
        assert_eq!(pins.horizon(), Timestamp(100));
        assert!(out.copier_outputs.iter().any(|(p, o)| {
            *p == 1
                && matches!(
                    o,
                    BlobOutput::TimedOut { id: 2, refusal, .. } if refusal.code == RefusalCode::NotLeader
                )
        }));
        assert_eq!(
            hub.submit_offer(10, 1, 3, blob, sha, 0, &mut out)
                .unwrap_err()
                .code,
            RefusalCode::NotLeader
        );

        out = PartitionBlobOutputs::default();
        let old_epoch_msg = BlobMessage {
            cluster_id: 7,
            partition: 1,
            from: 3,
            epoch: 1,
            stint: 0,
            view: 1,
            ask: 9,
            body: BlobBody::Want { blob, offset: 0 },
        };
        assert!(hub.deliver_peer(20_000_000, old_epoch_msg, &mut out));
        assert_eq!(hub.counters().retired_epoch_notices, 1);
        assert_eq!(out.epoch_notices.len(), 1);
        let (to, notice) = &out.epoch_notices[0];
        assert_eq!(*to, 3);
        assert_eq!(notice.epoch, 2);
        assert_eq!(notice.partition, 1);
        assert_eq!(
            notice.body,
            Body::Epoch {
                record: retired_rec.to_bytes(),
            }
        );
    }

    /// A replace `{0, 1, 2}` to `{1, 2, 3}` whose primary, node 0, leaves. The
    /// partition thread hands the copier the dropped proposed set and the role
    /// change as two control events, so the copier's thread can run a turn
    /// between them. No upload may be answered in that turn unless a quorum of
    /// the group that continues holds it.
    #[test]
    fn partition_blob_hub_step_down_in_two_turns_answers_only_uploads_the_next_group_holds() {
        use std::collections::{BTreeMap, BTreeSet};

        use zr_cluster::{
            BlobBody, BlobConfig, BlobDone, BlobMembers, BlobStart, BlobStat, Member,
        };

        let record = GroupRecord::formation(
            Members::from_vec(vec![
                Member::formation(0),
                Member::formation(1),
                Member::formation(2),
            ])
            .unwrap(),
        );
        let next = Members::from_vec(vec![
            Member::formation(1),
            Member::formation(2),
            Member::formation(3),
        ])
        .unwrap();
        let continuing: [u16; 3] = [1, 2, 3];

        let mut hub = PartitionBlobHub::new(7, 0, 10_000_000);
        let copier = BlobCopier::new(
            BlobConfig::new(7, 0, 1),
            0,
            BlobMembers::from_members(&record.members).unwrap(),
            BlobStart::Whole,
        )
        .unwrap();
        hub.add_partition(0, copier, record.to_bytes(), 0, None);

        let sha = [0xCD; 32];
        let blob_of = |id: u64| BlobRef {
            hash: [id as u8; 32],
            len: 16,
        };
        /// Who holds each upload, the ask sent to each backup for it, and
        /// which uploads were answered or cancelled.
        #[derive(Default)]
        struct Uploads {
            holders: BTreeMap<u64, BTreeSet<u16>>,
            asks: BTreeMap<(u64, u16), u64>,
            answered: BTreeSet<u64>,
            cancelled: BTreeSet<u64>,
        }
        impl Uploads {
            /// Carries out the store operations and notes what the hub sends
            /// and answers.
            fn settle(
                &mut self,
                hub: &mut PartitionBlobHub,
                now: Nanos,
                out: &mut PartitionBlobOutputs,
            ) {
                loop {
                    let items = std::mem::take(&mut out.copier_outputs);
                    if items.is_empty() {
                        break;
                    }
                    for (partition, item) in items {
                        match item {
                            BlobOutput::Store { id, .. } => {
                                let stat = BlobStat {
                                    sha256: [0xCD; 32],
                                    expires: 0,
                                };
                                hub.store_done(now, partition, id, BlobDone::Stat(Some(stat)), out);
                            }
                            BlobOutput::Send { to, message } => {
                                if let BlobBody::Have { blob, .. } = message.body {
                                    let upload = u64::from(blob.hash[0]);
                                    self.asks.insert((upload, to), message.ask);
                                    self.holders.entry(upload).or_default().insert(0);
                                }
                            }
                            BlobOutput::Held { id, .. } => {
                                self.answered.insert(id);
                            }
                            BlobOutput::TimedOut { id, .. } => {
                                self.cancelled.insert(id);
                            }
                            _ => {}
                        }
                    }
                }
            }

            fn held(&self, upload: u64, from: u16, blob: BlobRef) -> BlobMessage {
                BlobMessage {
                    cluster_id: 7,
                    partition: 0,
                    from,
                    epoch: 0,
                    stint: 0,
                    view: 1,
                    ask: self.asks[&(upload, from)],
                    body: BlobBody::Held { blob, expires: 0 },
                }
            }
        }
        let mut uploads = Uploads::default();

        let mut out = PartitionBlobOutputs::default();
        hub.set_role(0, 0, Role::Primary, 1, false, &mut out);
        hub.set_proposed(0, 0, record.epoch, Some(&next), &mut out)
            .unwrap();
        for id in 1..=3u64 {
            hub.submit_offer(10, 0, id, blob_of(id), sha, 0, &mut out)
                .unwrap();
        }
        uploads.settle(&mut hub, 10, &mut out);

        // Upload 1 reaches members 1 and 2 before the step-down. Uploads 2
        // and 3 reach one backup each: with the primary that is a quorum of
        // the old group and one member of the new one.
        for (upload, from) in [(1, 1), (1, 2), (2, 1), (3, 2)] {
            let message = uploads.held(upload, from, blob_of(upload));
            hub.deliver_peer(20, message, &mut out);
            uploads.holders.entry(upload).or_default().insert(from);
            uploads.settle(&mut hub, 20, &mut out);
        }
        assert_eq!(uploads.answered, BTreeSet::from([1]));

        // First turn of the copier's thread: it finds the dropped proposed
        // set alone, then delivers peer frames and runs its tick.
        hub.set_proposed(30, 0, record.epoch, None, &mut out)
            .unwrap();
        let repeated = uploads.held(2, 1, blob_of(2));
        hub.deliver_peer(30, repeated, &mut out);
        hub.tick(30, &mut out);
        uploads.settle(&mut hub, 30, &mut out);

        // Second turn: the role change.
        hub.set_role(40, 0, Role::ViewChange, 2, false, &mut out);
        hub.tick(40, &mut out);
        uploads.settle(&mut hub, 40, &mut out);

        for id in &uploads.answered {
            let have = continuing
                .iter()
                .filter(|node| uploads.holders[id].contains(node))
                .count();
            assert!(
                have >= 2,
                "upload {id} was answered with {have} of 3 holders in the group that continues"
            );
        }
        assert_eq!(uploads.answered, BTreeSet::from([1]));
        assert_eq!(uploads.cancelled, BTreeSet::from([2, 3]));
        assert_eq!(hub.copier(0).unwrap().open_offers(), 0);
    }

    #[test]
    fn partition_blob_hub_offer_submitted_between_step_down_calls_needs_continuing_quorum() {
        use std::collections::{BTreeMap, BTreeSet};

        use zr_cluster::{
            BlobBody, BlobConfig, BlobDone, BlobMembers, BlobStart, BlobStat, Member,
        };

        let record = GroupRecord::formation(
            Members::from_vec(vec![
                Member::formation(0),
                Member::formation(1),
                Member::formation(2),
            ])
            .unwrap(),
        );
        let next = Members::from_vec(vec![
            Member::formation(1),
            Member::formation(2),
            Member::formation(3),
        ])
        .unwrap();
        let continuing: [u16; 3] = [1, 2, 3];

        let mut hub = PartitionBlobHub::new(7, 0, 10_000_000);
        let copier = BlobCopier::new(
            BlobConfig::new(7, 0, 1),
            0,
            BlobMembers::from_members(&record.members).unwrap(),
            BlobStart::Whole,
        )
        .unwrap();
        hub.add_partition(0, copier, record.to_bytes(), 0, None);

        let sha = [0xCD; 32];
        let blob_of = |id: u64| BlobRef {
            hash: [id as u8; 32],
            len: 16,
        };
        #[derive(Default)]
        struct Uploads {
            holders: BTreeMap<u64, BTreeSet<u16>>,
            asks: BTreeMap<(u64, u16), u64>,
            answered: BTreeSet<u64>,
            cancelled: BTreeSet<u64>,
        }
        impl Uploads {
            fn settle(
                &mut self,
                hub: &mut PartitionBlobHub,
                now: Nanos,
                out: &mut PartitionBlobOutputs,
            ) {
                loop {
                    let items = std::mem::take(&mut out.copier_outputs);
                    if items.is_empty() {
                        break;
                    }
                    for (partition, item) in items {
                        match item {
                            BlobOutput::Store { id, .. } => {
                                let stat = BlobStat {
                                    sha256: [0xCD; 32],
                                    expires: 0,
                                };
                                hub.store_done(now, partition, id, BlobDone::Stat(Some(stat)), out);
                            }
                            BlobOutput::Send { to, message } => {
                                if let BlobBody::Have { blob, .. } = message.body {
                                    let upload = u64::from(blob.hash[0]);
                                    self.asks.insert((upload, to), message.ask);
                                    self.holders.entry(upload).or_default().insert(0);
                                }
                            }
                            BlobOutput::Held { id, .. } => {
                                self.answered.insert(id);
                            }
                            BlobOutput::TimedOut { id, .. } => {
                                self.cancelled.insert(id);
                            }
                            _ => {}
                        }
                    }
                }
            }

            fn held(&self, upload: u64, from: u16, blob: BlobRef) -> BlobMessage {
                BlobMessage {
                    cluster_id: 7,
                    partition: 0,
                    from,
                    epoch: 0,
                    stint: 0,
                    view: 1,
                    ask: self.asks[&(upload, from)],
                    body: BlobBody::Held { blob, expires: 0 },
                }
            }
        }
        let mut uploads = Uploads::default();

        let mut out = PartitionBlobOutputs::default();
        hub.set_role(0, 0, Role::Primary, 1, false, &mut out);
        hub.set_proposed(1, 0, record.epoch, Some(&next), &mut out)
            .unwrap();
        out.copier_outputs.clear();

        // First half of a step-down arrives: proposed set is cleared while the
        // copier still sees Role::Primary until set_role arrives.
        hub.set_proposed(30, 0, record.epoch, None, &mut out)
            .unwrap();
        out.copier_outputs.clear();

        // Upload 4 (holders {0, 1}: 2/3 of current, 1/3 of dropped proposed)
        // and upload 5 (holders {0, 1, 2}: 2/3 of both sets) open in the gap.
        hub.submit_offer(31, 0, 4, blob_of(4), sha, 0, &mut out)
            .unwrap();
        hub.submit_offer(31, 0, 5, blob_of(5), sha, 0, &mut out)
            .unwrap();
        uploads.settle(&mut hub, 31, &mut out);

        for (upload, from) in [(4, 1), (5, 1), (5, 2)] {
            let message = uploads.held(upload, from, blob_of(upload));
            hub.deliver_peer(32, message, &mut out);
            uploads.holders.entry(upload).or_default().insert(from);
            uploads.settle(&mut hub, 32, &mut out);
        }
        hub.tick(35, &mut out);
        uploads.settle(&mut hub, 35, &mut out);

        assert!(
            !uploads.answered.contains(&4),
            "upload 4 opened mid-step-down must not complete on current members alone"
        );
        assert_eq!(uploads.answered, BTreeSet::from([5]));

        // Second half of step-down arrives and cancels upload 4 with NotLeader.
        hub.set_role(40, 0, Role::ViewChange, 2, false, &mut out);
        hub.tick(40, &mut out);
        uploads.settle(&mut hub, 40, &mut out);

        for id in &uploads.answered {
            let have = continuing
                .iter()
                .filter(|node| uploads.holders[id].contains(node))
                .count();
            assert!(
                have >= 2,
                "upload {id} was answered with {have} of 3 holders in the group that continues"
            );
        }
        assert_eq!(uploads.answered, BTreeSet::from([5]));
        assert_eq!(uploads.cancelled, BTreeSet::from([4]));
        assert_eq!(hub.copier(0).unwrap().open_offers(), 0);
    }
}

/// The ports marked as carrying tenants while a blob that names no tenant is
/// let in with no lock, under loom. Built with `--cfg loom`, the bytes that
/// wait, the mark and the lock of the bytes by tenant are loom's, and the
/// code is [`BlobShared`]'s as it is. Three threads: one marks the ports
/// (a tenant's job with no bytes), one lets in a tenant's blob, one a blob
/// that names no tenant, with or without a blob of the embedding program's
/// waiting.
///
/// ```text
/// RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 \
///   cargo test -p zero-rs-runtime --lib --release --target-dir target/loom -- model::
/// ```
#[cfg(all(test, loom))]
mod model {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    fn store(tenant: &'static [u8], bytes: usize) -> BlobJob {
        BlobJob::Store {
            to: StoreTo::Edge {
                edge: 0,
                generation: 0,
                conn: 1,
                request: 1,
            },
            tenant: Bytes::from_static(tenant),
            data: Bytes::from(vec![0; bytes]),
            partition: None,
        }
    }

    /// Runs the three threads on a queue of `workers` workers and blobs of
    /// at most 4 bytes, with `embedded` bytes of the embedding program's
    /// waiting and each port's blob of 4, and gives `check` whether the
    /// tenant's blob and the one that names no tenant were let in, once the
    /// counts are checked; then takes them back to none.
    fn transition(workers: usize, embedded: u64, check: fn(bool, bool)) {
        let mut model = loom::model::Builder::new();
        if model.preemption_bound.is_none() {
            model.preemption_bound = Some(3);
        }
        model.check(move || {
            let blobs = Arc::new(BlobShared::new(mpsc::channel(16), workers, 4));
            assert!(blobs.admit(embedded));
            let marks = {
                let blobs = blobs.clone();
                thread::spawn(move || {
                    blobs
                        .admit_from_port(&Bytes::from_static(b"a"), 0, false)
                        .is_ok()
                })
            };
            let tenant = {
                let blobs = blobs.clone();
                thread::spawn(move || {
                    blobs
                        .admit_from_port(&Bytes::from_static(b"b"), 4, false)
                        .is_ok()
                })
            };
            let none = blobs.admit_from_port(&Bytes::new(), 4, false).is_ok();
            assert!(marks.join().unwrap());
            let tenant = tenant.join().unwrap();
            // No byte counted twice or lost: the bytes that wait are those
            // let in, and the tenant's are counted as its own.
            let want = embedded + if tenant { 4 } else { 0 } + if none { 4 } else { 0 };
            assert_eq!(blobs.waiting.load(Ordering::SeqCst), want);
            {
                let by_tenant = blobs.lock_by_tenant();
                assert_eq!(by_tenant.total, if tenant { 4 } else { 0 });
                assert_eq!(
                    by_tenant.by_tenant.get(b"b".as_slice()).copied(),
                    tenant.then_some(4)
                );
            }
            check(tenant, none);
            if tenant {
                blobs.taken(&store(b"b", 4));
            }
            if none {
                blobs.taken(&store(b"", 4));
            }
            blobs.release(embedded);
            assert_eq!(blobs.waiting.load(Ordering::SeqCst), 0);
            let by_tenant = blobs.lock_by_tenant();
            assert_eq!(by_tenant.total, 0);
            assert!(by_tenant.by_tenant.is_empty());
        });
    }

    /// Three workers: 12 bytes may wait, before tenants are seen and after.
    /// The blob that names no tenant counts with the embedding program's, so
    /// whichever of the two ports' blobs comes second would take its tenant
    /// past half of what the others leave: 4 + 4 + 2 x 4 > 12 for the
    /// tenant's after it, 4 + 8 + 2 x 4 > 12 for it after the tenant's. Both
    /// in at once is a decision made on bytes that were not seen.
    #[test]
    fn the_ports_marked_while_a_blob_is_let_in_with_no_lock_let_in_no_tenant_on_bytes_it_did_not_see()
     {
        transition(3, 4, |tenant, none| {
            assert!(!(tenant && none), "both blobs were let in");
        });
    }

    /// One worker, and no blob of the embedding program's waiting: 4 bytes
    /// may wait before tenants are seen, 12 after. Each
    /// of the two ports' blobs fits beside the other once the bound is 12,
    /// so both are let in, even when the blob that names no tenant no longer
    /// fits the bound of 4 that it took for the one that holds.
    #[test]
    fn the_ports_marked_while_a_blob_is_let_in_with_no_lock_hold_it_to_the_bound_that_holds_then() {
        transition(1, 0, |tenant, none| {
            assert!(tenant && none, "tenant {tenant}, no tenant {none}");
        });
    }
}
