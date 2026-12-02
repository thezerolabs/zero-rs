//! What every thread of a runtime can see.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Thread;

use zr_base::{CachePadded, mpsc};
use zr_core::{App, PartitionId, Refusal, RefusalCode, partition_of};
use zr_engine::{BlobPins, SharedView};
use zr_io::{Clock, Doorbell};

use crate::blob::{BlobJob, BlobShared};
use crate::catchup::CatchUpLink;
use crate::config::RuntimeConfig;
use crate::edge::{EdgeShared, no_blobs, out_of_queue, share_for};
use crate::group::GroupInbox;
use crate::request::Request;
use crate::scrub::ScrubCounts;
use crate::stats::{AtomicEngineStats, PartitionStats};

/// A partition's thread is awake, or about to look at its queue.
pub(crate) const AWAKE: u8 = 0;
/// It sleeps where an unpark wakes it.
pub(crate) const PARKED: u8 = 1;
/// It sleeps in its log, where only its bell wakes it (D406).
pub(crate) const IN_RING: u8 = 2;

/// One partition, as other threads see it.
pub(crate) struct PartShared<A: App> {
    pub(crate) tx: mpsc::Sender<Request<A>>,
    /// How the thread sleeps, if it does: [`AWAKE`], [`PARKED`] or
    /// [`IN_RING`].
    pub(crate) sleeping: AtomicU8,
    pub(crate) thread: OnceLock<Thread>,
    /// The thread's bell, where there are bells.
    pub(crate) bell: OnceLock<Arc<Doorbell>>,
    pub(crate) stopped: AtomicBool,
    pub(crate) reason: Mutex<Option<String>>,
    pub(crate) sleeps: SleepCounts,
    /// The engine's counters as the partition last published them
    /// (D448). Only the partition's thread writes them, and it does so
    /// often, so they keep off the line senders read `sleeping` from.
    pub(crate) stats: CachePadded<AtomicEngineStats>,
    /// Requests refused because the queue was full. Senders write it, so it
    /// has a line of its own too.
    pub(crate) queue_refused: CachePadded<AtomicU64>,
    /// What the embedding program holds of the queue. Its senders write it,
    /// so it has a line of its own too.
    pub(crate) embedded: CachePadded<Embedded>,
    /// Subscriptions catching up from the log, on their way to the follower
    /// thread and back.
    pub(crate) catch_up: CatchUpLink<A>,
    /// What reaches the partition from its peers, its disk and its
    /// follower, when it is a replica of a group.
    pub(crate) group: OnceLock<Arc<GroupInbox<A>>>,
    /// The settings the system refused, each with why, for health. Written
    /// at start; read by health only.
    pub(crate) refused: Mutex<Vec<(&'static str, String)>>,
    /// What the scrub of the partition's log has done and found. Its
    /// follower thread writes it.
    pub(crate) scrub: ScrubCounts,
}

impl<A: App> PartShared<A> {
    pub(crate) fn new(tx: mpsc::Sender<Request<A>>) -> PartShared<A> {
        PartShared {
            tx,
            sleeping: AtomicU8::new(AWAKE),
            thread: OnceLock::new(),
            bell: OnceLock::new(),
            stopped: AtomicBool::new(false),
            reason: Mutex::new(None),
            sleeps: SleepCounts::default(),
            stats: CachePadded::default(),
            queue_refused: CachePadded::default(),
            embedded: CachePadded::default(),
            catch_up: CatchUpLink::new(),
            group: OnceLock::new(),
            refused: Mutex::new(Vec::new()),
            scrub: ScrubCounts::default(),
        }
    }

    /// Records a setting the system refused, for health.
    pub(crate) fn note_refused(&self, setting: &'static str, why: String) {
        self.refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((setting, why));
    }

    /// The partition's counters, read without asking it.
    pub(crate) fn snapshot(&self) -> PartitionStats {
        PartitionStats {
            engine: self.stats.load(),
            queued: self.tx.len(),
            queue_capacity: self.tx.capacity(),
            queue_refused: self.queue_refused.load(Ordering::Relaxed),
            group: self.group.get().map(|inbox| {
                let sleeps = self.sleeps.parked.load(Ordering::Relaxed);
                Box::new(inbox.stats(sleeps))
            }),
            scrub_passes: self.scrub.passes.load(Ordering::Relaxed),
            scrub_bytes: self.scrub.bytes.load(Ordering::Relaxed),
            scrub_damage: self.scrub.damage.load(Ordering::Relaxed),
        }
    }

    /// What a sender is told who finds the queue closed. A runtime that is
    /// shutting down closes it, and so does a partition whose thread
    /// failed while the runtime goes on: then the sender is told that the
    /// partition stopped, and why, as health is (DX11221).
    pub(crate) fn closed(&self, shutting_down_now: bool) -> Refusal {
        if shutting_down_now || !self.stopped.load(Ordering::SeqCst) {
            return shutting_down();
        }
        let reason = self
            .reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_else(|| "the partition stopped".to_string());
        Refusal::new(RefusalCode::Stopped, reason)
    }

    /// Wakes the thread if it sleeps, for something just given to it.
    pub(crate) fn wake(&self) {
        // The partition sets `sleeping` and then looks at its queue; a
        // sender queues and then looks at `sleeping`. The fence makes sure
        // that at least one of the two sees the other.
        fence(Ordering::SeqCst);
        self.wake_if_sleeping();
    }

    /// [`wake`](Self::wake) for a caller that counts its wake-ups: calls
    /// `found` first if the thread says that it sleeps where an unpark
    /// wakes it, and returns whether it did. The thread says so before it
    /// looks whether anything waits for it, so some that are found asleep
    /// never slept. The waking itself is `wake`'s.
    pub(crate) fn wake_noting(&self, found: impl FnOnce()) -> bool {
        fence(Ordering::SeqCst);
        let asleep = self.sleeping.load(Ordering::Relaxed) == PARKED;
        if asleep {
            found();
        }
        self.wake_if_sleeping();
        asleep
    }

    /// Wakes the partition if it says it sleeps. Only for a sender that has
    /// queued and then made the fence of [`wake`](Self::wake) itself, once
    /// for everything it queued: an edge port, at the end of a turn.
    pub(crate) fn wake_if_sleeping(&self) {
        match self.sleeping.load(Ordering::Relaxed) {
            PARKED => {
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
            }
            // The bell is rung once for each such sleep, by the sender that
            // takes the thread out of it; the others see it awake.
            IN_RING
                if self
                    .sleeping
                    .compare_exchange(IN_RING, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok() =>
            {
                if let Some(bell) = self.bell.get() {
                    bell.ring();
                    self.sleeps.rung.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
            }
            _ => {}
        }
    }
}

/// What the embedding program holds of one partition's queue: the marks of
/// its requests that may still be in it, as a port keeps them (see the
/// documentation of `edge.rs`), and its requests refused at its share.
///
/// Any thread may send for the embedding program, so its marks are kept
/// under a lock, held for the look at the share, the push and the read of
/// the mark. It is taken only while the embedding program is held to a share
/// (see [`Shared::embedded_share`]).
#[derive(Debug, Default)]
pub(crate) struct Embedded {
    marks: Mutex<VecDeque<usize>>,
    refused: AtomicU64,
}

impl Embedded {
    /// How many of the embedding program's requests were refused because
    /// they would have taken it past its share of the queue.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// How often a partition's thread has slept, and how.
#[derive(Debug, Default)]
pub(crate) struct SleepCounts {
    pub(crate) parked: AtomicU64,
    pub(crate) naps: AtomicU64,
    pub(crate) in_ring: AtomicU64,
    pub(crate) rung: AtomicU64,
}

/// How often a partition's thread has slept so far, and how
/// ([`Handle::sleeps`](crate::Handle::sleeps)).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Sleeps {
    /// Sleeps parked, until a sender, a timer, the end of a wait for more
    /// commands (D419) or the end of a write made by a helper thread woke
    /// it.
    pub parked: u64,
    /// Short sleeps while a write was on its way to the disk, that a sender
    /// could not cut short.
    pub naps: u64,
    /// Sleeps in the log while a write was on its way, ended by the write or
    /// by a sender ringing the thread's bell, whichever came first (D406).
    pub in_ring: u64,
    /// The times a sender rang the bell.
    pub rung: u64,
}

impl SleepCounts {
    pub(crate) fn snapshot(&self) -> Sleeps {
        Sleeps {
            parked: self.parked.load(Ordering::Relaxed),
            naps: self.naps.load(Ordering::Relaxed),
            in_ring: self.in_ring.load(Ordering::Relaxed),
            rung: self.rung.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct Shared<A: App> {
    pub(crate) app: Arc<A>,
    pub(crate) cfg: RuntimeConfig,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) parts: Vec<PartShared<A>>,
    pub(crate) edges: Box<[OnceLock<Arc<EdgeShared<A>>>]>,
    pub(crate) next_edge: AtomicU32,
    pub(crate) blobs: Option<BlobShared>,
    /// Present when uploads are staged: the partitions' floors, the pin
    /// followers' horizons and what they found missing.
    pub(crate) pins: Option<Arc<BlobPins>>,
    /// The last error of the sweep of staged blobs, if its last run failed.
    pub(crate) sweep_error: Mutex<Option<String>>,
    pub(crate) views: Vec<(String, Vec<SharedView>)>,
    /// Partitions stop taking requests and wind down.
    pub(crate) shutdown: AtomicBool,
    /// Followers and workers finish and leave. Set after the partitions are
    /// done, so that followers see the whole log.
    pub(crate) workers_stop: AtomicBool,
    /// The last error of each follower that has one.
    pub(crate) follower_errors: Mutex<Vec<(PartitionId, String, String)>>,
    /// How many follower threads there are.
    pub(crate) follower_threads: usize,
}

impl<A: App> Shared<A> {
    pub(crate) fn partition_of(&self, key: &[u8]) -> PartitionId {
        partition_of(key, self.parts.len() as u32)
    }

    /// Queues a request of the embedding program's for a partition and wakes
    /// it, or hands the request back with the reason.
    ///
    /// The embedding program is one more source of requests beside the edge
    /// ports, held to the same share of each partition's queue (see
    /// [`Shared::embedded_share`]): past it a request is refused as
    /// overloaded, and the ports still enter. A drop past it is handed back
    /// as one that finds the queue full is, and its sender lets it go.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn send(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        match self.embedded_share() {
            Some(share) => self.enqueue_within(partition, share, request)?,
            None => self.enqueue(partition, request)?,
        }
        self.parts[partition as usize].wake();
        Ok(())
    }

    /// The most of the embedding program's requests that may be in one
    /// partition's queue at once: the share each port has
    /// ([`RuntimeConfig::edge_share`]), once a port has been made. Before
    /// that there is no other source to leave room for, and nothing is
    /// counted: the queue alone bounds it. `None` too when the share is the
    /// whole queue, which the queue bounds already.
    ///
    /// The requests it queued before the first port was made carry no mark,
    /// so for as long as they are in the queue its count is too low by as
    /// many.
    pub(crate) fn embedded_share(&self) -> Option<usize> {
        let ports = self.next_edge.load(Ordering::Relaxed);
        if ports == 0 {
            return None;
        }
        let queue = self.cfg.request_queue;
        let share = share_for(
            queue,
            self.cfg.max_edges,
            self.cfg.edge_share.map(NonZeroUsize::get),
            ports,
        );
        (share < queue).then_some(share)
    }

    /// Queues a request of the embedding program's for a partition while
    /// fewer than `share` of its requests are in the queue, without waking
    /// the partition, or hands it back with the reason. Its marks are let go
    /// as a port's are, once its count has reached the share.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    fn enqueue_within(
        &self,
        partition: PartitionId,
        share: usize,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let part = &self.parts[partition as usize];
        let mut marks = part
            .embedded
            .marks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let room = marks.len() < share || {
            let taken = part.tx.taken();
            while marks.front().is_some_and(|mark| out_of_queue(*mark, taken)) {
                marks.pop_front();
            }
            marks.len() < share
        };
        let pushed = if room {
            part.tx.push(request)
        } else {
            Err(request)
        };
        if pushed.is_ok() {
            marks.push_back(part.tx.pushed());
        }
        drop(marks);
        let Err(request) = pushed else {
            return Ok(());
        };
        // A queue that closed is told as such: the partition may take
        // nothing from it again, and its places never come back.
        if room || part.tx.is_closed() {
            return Err(self.not_queued(part, request));
        }
        if !matches!(request, Request::Drop { .. } | Request::Unsubscribe { .. }) {
            part.embedded.refused.fetch_add(1, Ordering::Relaxed);
        }
        let mut refusal = Refusal::overloaded(self.cfg.engine.retry_after_ms);
        refusal.detail =
            "the embedding program has its whole share of the partition's queue in use".into();
        Err((request, refusal))
    }

    /// Queues a request for a partition without waking it, or hands it back
    /// with the reason. The sender wakes the partition later, and must:
    /// with a fence after its last request, then
    /// [`PartShared::wake_if_sleeping`], before it waits for anything.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn enqueue(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let part = &self.parts[partition as usize];
        match part.tx.push(request) {
            Ok(()) => Ok(()),
            Err(request) => Err(self.not_queued(part, request)),
        }
    }

    /// A request the queue of `part` did not take, and why: it closed or it
    /// is full.
    fn not_queued(&self, part: &PartShared<A>, request: Request<A>) -> (Request<A>, Refusal) {
        let refusal = if part.tx.is_closed() {
            part.closed(self.shutdown.load(Ordering::SeqCst))
        } else {
            // A drop or an unsubscribe is not refused for this: its sender
            // keeps it until there is room, or lets a drop go, so it is not
            // counted.
            if !matches!(request, Request::Drop { .. } | Request::Unsubscribe { .. }) {
                part.queue_refused.fetch_add(1, Ordering::Relaxed);
            }
            Refusal::overloaded(self.cfg.engine.retry_after_ms)
        };
        (request, refusal)
    }

    /// Queues a job for the blob workers, or hands it back with the reason.
    #[allow(
        clippy::result_large_err,
        reason = "the job is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn blob(&self, job: BlobJob) -> Result<(), (BlobJob, Refusal)> {
        let Some(blobs) = &self.blobs else {
            return Err((job, no_blobs()));
        };
        let waits = job.waits();
        if waits > blobs.max_blob {
            let refusal = Refusal::new(RefusalCode::TooLarge, "the blob is larger than the limit");
            return Err((job, refusal));
        }
        // The queue is bounded in jobs and, for the blobs to be stored, in
        // bytes: a blob that waits is in memory that nothing else counts.
        // It is counted before it is queued, so that the worker that takes
        // it never takes off what was not yet added.
        let refused = if blobs.admit(waits) {
            match blobs.tx.push(job) {
                Ok(()) => {
                    blobs.wake();
                    return Ok(());
                }
                Err(job) => {
                    blobs.release(waits);
                    job
                }
            }
        } else {
            job
        };
        if blobs.tx.is_closed() {
            return Err((refused, shutting_down()));
        }
        Err((refused, Refusal::overloaded(self.cfg.engine.retry_after_ms)))
    }

    pub(crate) fn edge(&self, id: u32) -> Option<&Arc<EdgeShared<A>>> {
        self.edges.get(id as usize)?.get()
    }
}

pub(crate) fn shutting_down() -> Refusal {
    Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down")
}
