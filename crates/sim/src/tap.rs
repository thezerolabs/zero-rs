//! A log that passes everything on and keeps a copy of what it was given.
//!
//! The copy is what lets the oracle say exactly which records the engine
//! wrote at which positions, so that a record the log invented or changed
//! cannot hide.

use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{
    Log, LogError, LogHalt, LogReader, LogReaderFactory, Lsn, OpenCut, OpenDamage, Promise,
    Records, Scrub,
};

/// Every record the engine has handed to the log, in order. Record `n` is at
/// index `n - 1`. Shared between the tap and the history.
pub(crate) type Written = Arc<Mutex<Vec<Vec<u8>>>>;

/// Locks a mutex whether or not a panic happened while it was held.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Sits between the engine and its log, and hands the log every call of
/// the trait: one left to the trait's default would give the default in
/// place of what the log gives.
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

    fn durable(&self) -> Lsn {
        self.inner.durable()
    }

    fn first(&self) -> Lsn {
        self.inner.first()
    }

    fn last_chain_hash(&self) -> Option<u64> {
        self.inner.last_chain_hash()
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn appends_in_flight(&self) -> usize {
        self.inner.appends_in_flight()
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

    fn begin_append_with(&mut self, records: &Records, promise: Promise) -> Result<(), LogError> {
        {
            let mut written = lock(&self.written);
            written.truncate(self.end as usize);
            written.extend(records.iter().map(<[u8]>::to_vec));
        }
        let result = self.inner.begin_append_with(records, promise);
        if result.is_ok() {
            self.end += records.len() as u64;
        }
        result
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        {
            // A group record takes the next position, as a record of a
            // batch does, and is copied before the log is asked for the
            // same reason.
            let mut written = lock(&self.written);
            written.truncate(self.end as usize);
            written.push(record.to_vec());
        }
        let result = self.inner.begin_change(record);
        if result.is_ok() {
            self.end += 1;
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

    fn watch_fd(&mut self, fd: Option<i32>) -> bool {
        self.inner.watch_fd(fd)
    }

    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.inner.set_wake(wake);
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

    fn reader_factory(&self) -> Option<LogReaderFactory> {
        self.inner.reader_factory()
    }

    fn note_idle(&mut self) {
        self.inner.note_idle();
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.inner.close()
    }

    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        self.inner.scrubber()
    }

    fn halt_handle(&self) -> Option<LogHalt> {
        self.inner.halt_handle()
    }

    fn damage_at_open(&self) -> Option<OpenDamage> {
        self.inner.damage_at_open()
    }

    fn cut_at_open(&self) -> Option<OpenCut> {
        self.inner.cut_at_open()
    }
}

#[cfg(test)]
mod tests {
    use zr_core::{ScrubDamage, ScrubStep};

    use super::*;

    /// A scrub each of whose steps checks the same bytes and ends a pass.
    struct Steps(u64);

    impl Scrub for Steps {
        fn step(&mut self, _: u64) -> ScrubStep {
            ScrubStep {
                checked: self.0,
                passed: true,
                ..ScrubStep::default()
            }
        }
    }

    fn kept() -> OpenDamage {
        let damage = ScrubDamage {
            unit: "00000000000000000002.seg".to_string(),
            offset: 64,
            why: "batch header fails its checksum".to_string(),
            expected: String::new(),
            found: String::new(),
        };
        OpenDamage::new(
            damage,
            Lsn(9),
            Lsn(10),
            "batch header fails its checksum".to_string(),
        )
    }

    /// A log with everything the trait's defaults would hide: two points,
    /// changes of a group's members, a scrubber, damage its open kept and
    /// what its open cut off.
    struct Everything {
        last: u64,
    }

    impl Log for Everything {
        fn last(&self) -> Lsn {
            Lsn(self.last)
        }

        fn durable(&self) -> Lsn {
            Lsn(self.last - 2)
        }

        fn first(&self) -> Lsn {
            Lsn(1)
        }

        fn appends_in_flight(&self) -> usize {
            4
        }

        fn begin_append(&mut self, _: &Records) -> Result<(), LogError> {
            Err(LogError::Busy)
        }

        fn begin_change(&mut self, _: &[u8]) -> Result<(), LogError> {
            self.last += 1;
            Ok(())
        }

        fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
            Some(Ok(Lsn(self.last)))
        }

        fn replay(
            &mut self,
            _: Lsn,
            _: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<(), LogError> {
            Ok(())
        }

        fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
            Ok(())
        }

        fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
            Err(LogError::Stopped)
        }

        fn scrubber(&self) -> Option<Box<dyn Scrub>> {
            Some(Box::new(Steps(7)))
        }

        fn damage_at_open(&self) -> Option<OpenDamage> {
            Some(kept())
        }

        fn cut_at_open(&self) -> Option<OpenCut> {
            Some(OpenCut::new(Lsn(3), 2, Lsn(4), Lsn(6)))
        }
    }

    #[test]
    fn what_the_log_says_of_itself_comes_through_the_tap_as_the_log_says_it() {
        let tap = Tap::new(Box::new(Everything { last: 5 }), Written::default());
        assert_eq!(tap.last(), Lsn(5));
        assert_eq!(tap.durable(), Lsn(3));
        assert_eq!(tap.appends_in_flight(), 4);
        assert_eq!(tap.damage_at_open(), Some(kept()));
        assert_eq!(
            tap.cut_at_open(),
            Some(OpenCut::new(Lsn(3), 2, Lsn(4), Lsn(6)))
        );
        let Some(mut scrub) = tap.scrubber() else {
            panic!("the tap hid the log's scrubber");
        };
        assert_eq!(scrub.step(1).checked, 7);
    }

    #[test]
    fn a_change_of_members_goes_to_the_log_and_into_the_copy_at_its_position() {
        let written = Written::default();
        lock(&written).extend((1..=5u8).map(|n| vec![n]));
        let mut tap = Tap::new(Box::new(Everything { last: 5 }), written.clone());
        if let Err(e) = tap.begin_change(b"members") {
            panic!("the change was refused: {e}");
        }
        assert!(matches!(tap.poll_append(), Some(Ok(Lsn(6)))));
        assert_eq!(tap.last(), Lsn(6));
        assert_eq!(tap.end, 6);
        let copy = lock(&written).clone();
        assert_eq!(copy.len(), 6);
        assert_eq!(copy[5], b"members");
    }
}
