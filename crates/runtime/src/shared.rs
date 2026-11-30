//! What every thread of a runtime can see.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Thread;

use zr_base::mpsc;
use zr_core::{App, PartitionId, Refusal, RefusalCode, partition_of};
use zr_engine::SharedView;
use zr_io::Clock;

use crate::blob::{BlobJob, BlobShared};
use crate::config::RuntimeConfig;
use crate::edge::{EdgeShared, no_blobs};
use crate::request::Request;

/// One partition, as other threads see it.
pub(crate) struct PartShared<A: App> {
    pub(crate) tx: mpsc::Sender<Request<A>>,
    pub(crate) sleeping: AtomicBool,
    pub(crate) thread: OnceLock<Thread>,
    pub(crate) stopped: AtomicBool,
    pub(crate) reason: Mutex<Option<String>>,
}

impl<A: App> PartShared<A> {
    pub(crate) fn wake(&self) {
        // The partition sets `sleeping` and then looks at its queue; a
        // sender queues and then looks at `sleeping`. The fence makes sure
        // that at least one of the two sees the other.
        fence(Ordering::SeqCst);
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
        let part = &self.parts[partition as usize];
        match part.tx.push(request) {
            Ok(()) => {
                part.wake();
                Ok(())
            }
            Err(request) => {
                let refusal = if part.tx.is_closed() {
                    shutting_down()
                } else {
                    Refusal::overloaded(self.cfg.engine.retry_after_ms)
                };
                Err((request, refusal))
            }
        }
    }

    /// Queues a job for the blob workers, or hands it back with the reason.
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
