//! The blob worker: one thread that does blob store work for everyone, so
//! that no core that must not wait ever touches a file.

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering, fence};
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

/// What callers need to reach the worker.
pub(crate) struct BlobShared {
    pub(crate) tx: mpsc::Sender<BlobJob>,
    pub(crate) sleeping: AtomicBool,
    pub(crate) thread: OnceLock<Thread>,
    pub(crate) max_blob: u64,
}

impl BlobShared {
    pub(crate) fn wake(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed)
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
    }
}

fn refusal(error: StoreError) -> Refusal {
    let code = match &error {
        StoreError::NotFound => RefusalCode::NotFound,
        StoreError::Invalid(_) => RefusalCode::TooLarge,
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

fn load(blobs: &dyn BlobStore, blob: &BlobRef, max: u64) -> Result<Bytes, Refusal> {
    if blob.len > max {
        return Err(Refusal::new(
            RefusalCode::TooLarge,
            "the blob is larger than the limit",
        ));
    }
    if !blobs.contains(blob).map_err(refusal)? {
        return Err(Refusal::new(RefusalCode::NotFound, "no such blob"));
    }
    let mut data = vec![0u8; blob.len as usize];
    let mut at = 0;
    while at < data.len() {
        let n = blobs
            .read(blob, at as u64, &mut data[at..])
            .map_err(refusal)?;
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

/// The worker's loop. Ends when the runtime stops its workers.
pub(crate) fn run<A: App>(
    shared: Arc<Shared<A>>,
    mut blobs: Box<dyn BlobStore>,
    mut rx: mpsc::Receiver<BlobJob>,
) {
    let me = shared
        .blobs
        .as_ref()
        .expect("the worker runs only when there is a blob store");
    let _ = me.thread.set(std::thread::current());
    let mut handle = |job: BlobJob| match job {
        BlobJob::Store { to, data } => {
            let result = store(blobs.as_mut(), &data).map_err(refusal);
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
            let result = load(blobs.as_ref(), &blob, me.max_blob);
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
        while let Some(job) = rx.pop() {
            handle(job);
        }
        if shared.workers_stop.load(Ordering::SeqCst) {
            break;
        }
        me.sleeping.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if rx.is_empty() && !shared.workers_stop.load(Ordering::SeqCst) {
            std::thread::park_timeout(Duration::from_millis(100));
        }
        me.sleeping.store(false, Ordering::SeqCst);
    }
    // Whatever is still queued is answered, not dropped.
    let shutting_down = || Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down");
    rx.close(|job| match job {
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
