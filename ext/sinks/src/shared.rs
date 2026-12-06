//! One sink for several partitions.

use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError, SinkEvent};

/// A sink that several owners deliver into.
///
/// The engine gives each partition its own follower, and each follower owns
/// the sink it delivers to. `Shared` wraps one sink so that clones of it
/// can be handed to the followers of several partitions: every clone
/// delivers into the same sink, one delivery at a time.
///
/// While one delivery is being written the others wait, so a slow sink
/// slows every partition that shares it.
#[derive(Debug)]
pub struct Shared<S> {
    name: Arc<str>,
    sink: Arc<Mutex<S>>,
}

impl<S: Sink> Shared<S> {
    /// Wraps `sink`. The name is the sink's own.
    pub fn new(sink: S) -> Shared<S> {
        Shared {
            name: Arc::from(sink.name()),
            sink: Arc::new(Mutex::new(sink)),
        }
    }

    /// Runs `read` with the sink, for example to ask it how far it got.
    ///
    /// The sink is locked while `read` runs, so `read` must not use this
    /// shared sink or a clone of it: that would wait for itself for ever.
    pub fn with<T>(&self, read: impl FnOnce(&mut S) -> T) -> Result<T, SinkError> {
        Ok(read(&mut *self.lock()?))
    }

    /// Locks the sink. If a delivery panicked while it held the lock, the
    /// sink may have stopped half way, and it is not used again.
    fn lock(&self) -> Result<MutexGuard<'_, S>, SinkError> {
        self.sink.lock().map_err(|_| {
            SinkError(format!(
                "sink {} stopped: a delivery into it panicked",
                self.name
            ))
        })
    }
}

impl<S> Clone for Shared<S> {
    fn clone(&self) -> Shared<S> {
        Shared {
            name: Arc::clone(&self.name),
            sink: Arc::clone(&self.sink),
        }
    }
}

impl<S: Sink> Sink for Shared<S> {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        self.lock()?.position(partition)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.lock()?.deliver(batch)
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.lock()?.event(event)
    }
}
