//! What every thread of a runtime can see.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Thread;

use zr_base::{CachePadded, mpsc};
use zr_core::{App, PartitionId, Refusal, RefusalCode, partition_of};
use zr_engine::{BlobPins, SharedView};
use zr_io::Clock;

use crate::blob::{BlobJob, BlobShared};
use crate::config::RuntimeConfig;
use crate::edge::{EdgeShared, no_blobs};
use crate::request::Request;
use crate::stats::{AtomicEngineStats, PartitionStats};

/// One partition, as other threads see it.
pub(crate) struct PartShared<A: App> {
    pub(crate) tx: mpsc::Sender<Request<A>>,
    pub(crate) sleeping: AtomicBool,
    pub(crate) thread: OnceLock<Thread>,
    pub(crate) stopped: AtomicBool,
    pub(crate) reason: Mutex<Option<String>>,
    /// The engine's counters as the partition last published them
    /// (DX0801). Only the partition's thread writes them, and it does so
    /// often, so they keep off the line senders read `sleeping` from.
    pub(crate) stats: CachePadded<AtomicEngineStats>,
    /// Requests refused because the queue was full. Senders write it, so it
    /// has a line of its own too.
    pub(crate) queue_refused: CachePadded<AtomicU64>,
}

impl<A: App> PartShared<A> {
    pub(crate) fn new(tx: mpsc::Sender<Request<A>>) -> PartShared<A> {
        PartShared {
            tx,
            sleeping: AtomicBool::new(false),
            thread: OnceLock::new(),
            stopped: AtomicBool::new(false),
            reason: Mutex::new(None),
            stats: CachePadded::default(),
            queue_refused: CachePadded::default(),
        }
    }

    /// The partition's counters, read without asking it.
    pub(crate) fn snapshot(&self) -> PartitionStats {
        PartitionStats {
            engine: self.stats.load(),
            queued: self.tx.len(),
            queue_capacity: self.tx.capacity(),
            queue_refused: self.queue_refused.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn wake(&self) {
        // The partition sets `sleeping` and then looks at its queue; a
        // sender queues and then looks at `sleeping`. The fence makes sure
        // that at least one of the two sees the other.
        fence(Ordering::SeqCst);
        self.wake_if_sleeping();
    }

    /// Wakes the partition if it says it sleeps. Only for a sender that has
    /// queued and then made the fence of [`wake`](Self::wake) itself, once
    /// for everything it queued: an edge port, at the end of a turn.
    pub(crate) fn wake_if_sleeping(&self) {
        if self.sleeping.load(Ordering::Relaxed)
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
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
}

impl<A: App> Shared<A> {
    pub(crate) fn partition_of(&self, key: &[u8]) -> PartitionId {
        partition_of(key, self.parts.len() as u32)
    }

    /// Queues a request for a partition, or hands it back with the reason.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn send(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        self.enqueue(partition, request)?;
        self.parts[partition as usize].wake();
        Ok(())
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
            Err(request) => {
                let refusal = if part.tx.is_closed() {
                    shutting_down()
                } else {
                    // A drop is not answered, so it is not counted: its
                    // sender keeps it, or lets it go, and nobody is refused.
                    if !matches!(request, Request::Drop { .. }) {
                        part.queue_refused.fetch_add(1, Ordering::Relaxed);
                    }
                    Refusal::overloaded(self.cfg.engine.retry_after_ms)
                };
                Err((request, refusal))
            }
        }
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
        if let BlobJob::Store { data, .. } = &job
            && data.len() as u64 > blobs.max_blob
        {
            let refusal = Refusal::new(RefusalCode::TooLarge, "the blob is larger than the limit");
            return Err((job, refusal));
        }
        match blobs.tx.push(job) {
            Ok(()) => {
                blobs.wake();
                Ok(())
            }
            Err(job) if blobs.tx.is_closed() => Err((job, shutting_down())),
            Err(job) => Err((job, Refusal::overloaded(self.cfg.engine.retry_after_ms))),
        }
    }

    pub(crate) fn edge(&self, id: u32) -> Option<&Arc<EdgeShared<A>>> {
        self.edges.get(id as usize)?.get()
    }
}

pub(crate) fn shutting_down() -> Refusal {
    Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down")
}
