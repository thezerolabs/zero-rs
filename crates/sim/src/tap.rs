//! A log that passes everything on and keeps a copy of what it was given.
//!
//! The copy is what lets the oracle say exactly which records the engine
//! wrote at which positions, so that a record the log invented or changed
//! cannot hide.

use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Log, LogError, LogHalt, LogReader, Lsn, Records};

/// Every record the engine has handed to the log, in order. Record `n` is at
/// index `n - 1`. Shared between the tap and the history.
pub(crate) type Written = Arc<Mutex<Vec<Vec<u8>>>>;

/// Locks a mutex whether or not a panic happened while it was held.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Sits between the engine and its log.
pub(crate) struct Tap {
    inner: Box<dyn Log>,
    written: Written,
    /// The position of the last record the log took.
    end: u64,
}

impl Tap {
    pub(crate) fn new(inner: Box<dyn Log>, written: Written) -> Tap {
        let end = inner.last().0;
        Tap {
            inner,
            written,
            end,
        }
    }
}

impl Log for Tap {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn first(&self) -> Lsn {
        self.inner.first()
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        {
            // The copy is taken before the log is asked: a batch the log
            // turns down may still have reached the disk in part.
            let mut written = lock(&self.written);
            written.truncate(self.end as usize);
            written.extend(records.iter().map(<[u8]>::to_vec));
        }
        let result = self.inner.begin_append(records);
        if result.is_ok() {
            self.end += records.len() as u64;
        }
        result
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.inner.poll_append()
    }

    fn wait_append(&mut self, timeout: std::time::Duration) {
        self.inner.wait_append(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.inner.wait_ends_on_bell()
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.inner.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.inner.reader()
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.inner.close()
    }

    fn halt_handle(&self) -> Option<LogHalt> {
        self.inner.halt_handle()
    }
}
