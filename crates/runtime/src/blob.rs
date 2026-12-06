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

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::Thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_base::mpsc;
use zr_core::{App, BlobRef, BlobStore, Nanos, Refusal, RefusalCode, StoreError, Timestamp};

use crate::edge::EdgeEvent;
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
    Edge { edge: u32, conn: u64, request: u64 },
}

pub(crate) enum LoadTo {
    Slot(SlotTx<Result<Bytes, Refusal>>),
    Edge { edge: u32, conn: u64, request: u64 },
}

/// A job for the workers. The tenant is the one the gateway's checks gave
/// the request, or empty.
pub(crate) enum BlobJob {
    Store {
        to: StoreTo,
        tenant: Bytes,
        data: Bytes,
    },
    Load {
        to: LoadTo,
        tenant: Bytes,
        blob: BlobRef,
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

/// The most staged blobs one sweep removes. A sweep that removes this many
/// is run again at once, between jobs.
const SWEEP_BATCH: usize = 1024;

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
        }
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
            return Refusal {
                detail: "no room to stage another upload for now".into(),
                ..Refusal::overloaded(retry_after_ms)
            };
        }
        StoreError::Io(_) | StoreError::Corrupt(_) => RefusalCode::Internal,
    };
    Refusal::new(code, error.to_string())
}

/// Stores `data` for `tenant`. Once it is written, `expiry` says until when
/// it is staged, or that it is kept for good.
fn store(
    blobs: &mut dyn BlobStore,
    tenant: &[u8],
    data: &[u8],
    expiry: impl FnOnce() -> Option<Timestamp>,
) -> Result<BlobRef, StoreError> {
    let id = blobs.begin_for(tenant)?;
    if let Err(error) = blobs.write(id, data) {
        blobs.abort(id);
        return Err(error);
    }
    match expiry() {
        Some(expires) => blobs.finish_staged(id, expires),
        None => blobs.finish(id),
    }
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

/// Sweeps the staged blobs that expired before the horizon, if a sweep is
/// due, and says when the next one is.
fn sweep<A: App>(shared: &Shared<A>, blobs: &mut dyn BlobStore, due: &mut Nanos) {
    let Some(pins) = &shared.pins else {
        return;
    };
    let now = shared.clock.now();
    if now < *due {
        return;
    }
    let result = blobs.sweep(pins.horizon(), SWEEP_BATCH);
    *due = match result {
        Ok(removed) if removed >= SWEEP_BATCH => now,
        _ => now.saturating_add(nanos(shared.cfg.sweep_every)),
    };
    *shared
        .sweep_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = result.err().map(|e| e.to_string());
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
            conn,
            request,
        } => {
            if let Some(port) = shared.edge(edge) {
                port.answer(EdgeEvent::BlobStored {
                    conn,
                    request,
                    result,
                });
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
            conn,
            request,
        } => {
            if let Some(port) = shared.edge(edge) {
                let result = result.map(|data| (blob, data));
                port.answer(EdgeEvent::Blob {
                    conn,
                    request,
                    result,
                });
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

/// Does one job with the worker's handle onto the store. Returns the answer
/// for its caller and, if the store panicked, what the panic said: the
/// answer then says so too.
fn work<A: App>(
    shared: &Shared<A>,
    pool: &BlobShared,
    blobs: &mut dyn BlobStore,
    job: BlobJob,
) -> (Answer, Option<String>) {
    let retry = shared.cfg.engine.retry_after_ms;
    match job {
        BlobJob::Store { to, tenant, data } => {
            let stored = guarded(|| store(&mut *blobs, &tenant, &data, || expiry(shared)));
            let (result, said) = match stored {
                Ok(result) => (result.map_err(|e| refusal(e, retry)), None),
                Err(text) => (Err(panicked(&text)), Some(text)),
            };
            (Answer::Stored(to, result), said)
        }
        BlobJob::Load { to, tenant, blob } => {
            let loaded = guarded(|| load(&*blobs, &tenant, &blob, pool.max_blob, retry));
            let (result, said) = match loaded {
                Ok(result) => (result, None),
                Err(text) => (Err(panicked(&text)), Some(text)),
            };
            (Answer::Loaded(to, blob, result), said)
        }
    }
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
                answer.give(&shared);
                continue;
            }
            answer.give(&shared);
            if left() {
                break;
            }
            if sweeps && let Err(text) = guarded(|| sweep(&shared, blobs.as_mut(), &mut due)) {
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
            && let Err(text) = guarded(|| sweep(&shared, blobs.as_mut(), &mut due))
        {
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// A port's job that stores `bytes` bytes for `tenant`.
    fn store(tenant: &'static [u8], bytes: usize) -> BlobJob {
        BlobJob::Store {
            to: StoreTo::Edge {
                edge: 0,
                conn: 1,
                request: 1,
            },
            tenant: Bytes::from_static(tenant),
            data: Bytes::from(vec![0; bytes]),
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
        };
        let store_job = BlobJob::Store {
            to: StoreTo::Slot(crate::slot::pair().0),
            tenant: Bytes::new(),
            data: Bytes::new(),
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
                conn: 1,
                request: 1,
            },
            tenant: Bytes::from_static(tenant),
            data: Bytes::from(vec![0; bytes]),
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
