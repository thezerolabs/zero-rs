//! The blob workers: a few threads that do blob store work for everyone, so
//! that no core that must not wait ever touches a file. Each takes the next
//! job when it is free, so a large blob being stored holds up only the
//! worker storing it. Jobs may finish in any order.

use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::Thread;
use std::time::Duration;

use bytes::Bytes;
use zr_base::mpsc;
use zr_core::{App, BlobRef, BlobStore, Refusal, RefusalCode, StoreError};

use crate::edge::EdgeEvent;
use crate::shared::Shared;
use crate::slot::SlotTx;

pub(crate) enum StoreTo {
    Slot(SlotTx<Result<BlobRef, Refusal>>),
    Edge { edge: u32, conn: u64, request: u64 },
}

pub(crate) enum LoadTo {
    Slot(SlotTx<Result<Bytes, Refusal>>),
    Edge { edge: u32, conn: u64, request: u64 },
}

pub(crate) enum BlobJob {
    Store { to: StoreTo, data: Bytes },
    Load { to: LoadTo, blob: BlobRef },
}

/// Where one worker sleeps.
#[derive(Default)]
struct Sleeper {
    sleeping: AtomicBool,
    thread: OnceLock<Thread>,
}

/// What callers need to reach the workers.
pub(crate) struct BlobShared {
    pub(crate) tx: mpsc::Sender<BlobJob>,
    /// The workers take the jobs from here in turn.
    rx: Mutex<mpsc::Receiver<BlobJob>>,
    workers: Box<[Sleeper]>,
    pub(crate) max_blob: u64,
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
            max_blob,
        }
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
        self.receiver().pop()
    }
}

/// What the caller of a blob store call that failed is told. A store with
/// no room is overloaded, with `retry_after_ms` as the hint.
fn refusal(error: StoreError, retry_after_ms: u32) -> Refusal {
    let code = match &error {
        StoreError::NotFound => RefusalCode::NotFound,
        StoreError::Invalid(_) => RefusalCode::TooLarge,
        StoreError::Full(_) => {
            return Refusal {
                detail: error.to_string(),
                ..Refusal::overloaded(retry_after_ms)
            };
        }
        StoreError::Io(_) | StoreError::Corrupt(_) => RefusalCode::Internal,
    };
    Refusal::new(code, error.to_string())
}

fn store(blobs: &mut dyn BlobStore, data: &[u8]) -> Result<BlobRef, StoreError> {
    let id = blobs.begin()?;
    if let Err(error) = blobs.write(id, data) {
        blobs.abort(id);
        return Err(error);
    }
    blobs.finish(id)
}

fn load(blobs: &dyn BlobStore, blob: &BlobRef, max: u64, retry: u32) -> Result<Bytes, Refusal> {
    if blob.len > max {
        return Err(Refusal::new(
            RefusalCode::TooLarge,
            "the blob is larger than the limit",
        ));
    }
    if !blobs.contains(blob).map_err(|e| refusal(e, retry))? {
        return Err(Refusal::new(RefusalCode::NotFound, "no such blob"));
    }
    let mut data = vec![0u8; blob.len as usize];
    let mut at = 0;
    while at < data.len() {
        let n = blobs
            .read(blob, at as u64, &mut data[at..])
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

/// The loop of worker `index`, with its own handle onto the store. Ends
/// when the runtime stops its workers.
pub(crate) fn run<A: App>(shared: Arc<Shared<A>>, index: usize, mut blobs: Box<dyn BlobStore>) {
    let pool = shared
        .blobs
        .as_ref()
        .expect("the workers run only when there is a blob store");
    let me = &pool.workers[index];
    let _ = me.thread.set(std::thread::current());
    let retry = shared.cfg.engine.retry_after_ms;
    let mut handle = |job: BlobJob| match job {
        BlobJob::Store { to, data } => {
            let result = store(blobs.as_mut(), &data).map_err(|e| refusal(e, retry));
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
        BlobJob::Load { to, blob } => {
            let result = load(blobs.as_ref(), &blob, pool.max_blob, retry);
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
    };
    loop {
        while let Some(job) = pool.pop() {
            handle(job);
        }
        if shared.workers_stop.load(Ordering::SeqCst) {
            break;
        }
        me.sleeping.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if pool.receiver().is_empty() && !shared.workers_stop.load(Ordering::SeqCst) {
            std::thread::park_timeout(Duration::from_millis(100));
        }
        me.sleeping.store(false, Ordering::SeqCst);
    }
    // The first worker to stop closes the queue. Whatever is still queued is
    // answered, not dropped; the other workers finish the job in hand.
    let shutting_down = || Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down");
    pool.receiver().close(|job| match job {
        BlobJob::Store {
            to: StoreTo::Slot(slot),
            ..
        } => slot.fill(Err(shutting_down())),
        BlobJob::Load {
            to: LoadTo::Slot(slot),
            ..
        } => slot.fill(Err(shutting_down())),
        BlobJob::Store {
            to:
                StoreTo::Edge {
                    edge,
                    conn,
                    request,
                },
            ..
        } => {
            if let Some(port) = shared.edge(edge) {
                port.answer(EdgeEvent::BlobStored {
                    conn,
                    request,
                    result: Err(shutting_down()),
                });
                port.wake();
            }
        }
        BlobJob::Load {
            to:
                LoadTo::Edge {
                    edge,
                    conn,
                    request,
                },
            ..
        } => {
            if let Some(port) = shared.edge(edge) {
                port.answer(EdgeEvent::Blob {
                    conn,
                    request,
                    result: Err(shutting_down()),
                });
                port.wake();
            }
        }
    });
}
