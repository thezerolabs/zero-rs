//! One full flush shared by the writers of many files on one device
//! (DX0607).
//!
//! On macOS a full flush (`F_FULLFSYNC`) makes the drive write its whole
//! cache to the medium, and Apple documents that it also makes durable what
//! was `fsync`ed on the same device before it began. Writers that each
//! `fsync` their own file can therefore share one. The first to arrive
//! while none is on its way makes it. Those that arrive while one is on its
//! way wait for the next, which the first of them to see the last one end
//! makes for all of them. Only a flush that begins after a writer's own
//! sync covers that writer.
//!
//! A flush that fails fails every writer it was made for. It fails, too,
//! every writer that was writing, syncing or waiting while it was made,
//! since what those had handed to the drive may have been lost with it.
//! Each writer takes a [`Ticket`] before it writes, and any flush that fails
//! after that fails it. A writer that takes its ticket after the failure is
//! not touched by it. A full flush of the device made apart from the
//! coordinator, such as a full sync of one file, that fails is told to it,
//! and counts as a flush that failed.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// What a writer takes before it writes: how many flushes had failed by
/// then. Any flush that fails after it fails the writer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ticket(u64);

#[derive(Debug, Default)]
struct State {
    /// Flushes begun so far. One is on its way while this is ahead of
    /// `ended`.
    begun: u64,
    /// Flushes ended so far, well or not.
    ended: u64,
    /// Flushes that failed so far.
    failed: u64,
    /// What the last failure said.
    error: Option<(io::ErrorKind, String)>,
    /// Writers waiting now for a flush that another makes.
    waiting: usize,
}

/// Shares full flushes between the writers of one device.
#[derive(Debug, Default)]
pub(crate) struct FlushCoordinator {
    state: Mutex<State>,
    ended: Condvar,
}

impl FlushCoordinator {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The ticket of a writer that is about to write.
    pub(crate) fn ticket(&self) -> Ticket {
        Ticket(self.lock().failed)
    }

    /// Returns once a flush that began after this call has ended, with how
    /// it went, and whether this writer made it. The writer makes the flush,
    /// by calling `flush`, if no other writer is making one when its turn
    /// comes; `flush` is called at most once. Every writer that the flush
    /// covers gets its outcome. A writer whose ticket a failed flush has
    /// overtaken gets that failure at once, and makes no flush.
    pub(crate) fn flush(
        &self,
        ticket: Ticket,
        flush: impl FnOnce() -> io::Result<()>,
    ) -> (bool, io::Result<()>) {
        let mut state = self.lock();
        // The next flush to begin is the first one that covers what this
        // writer synced before the call.
        let mine = state.begun + 1;
        let mut flush = Some(flush);
        loop {
            let made = flush.is_none();
            if state.failed != ticket.0 {
                return (made, Err(failure(&state)));
            }
            if state.ended >= mine {
                return (made, Ok(()));
            }
            if state.begun == state.ended {
                // None is on its way: this writer makes the next one, for
                // itself and for everyone waiting. A writer gets here at
                // most once, since the flush it makes is the one it needs.
                state.begun += 1;
                drop(state);
                let make = flush.take().expect("a writer makes one flush at most");
                let mut unended = Unended(Some(self));
                let result = make();
                unended.0 = None;
                self.end(result.as_ref().err());
                state = self.lock();
                continue;
            }
            state.waiting += 1;
            state = self
                .ended
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            state.waiting -= 1;
        }
    }

    /// Ends the flush on its way, with `error` if it failed, and wakes
    /// everyone waiting for it.
    fn end(&self, error: Option<&io::Error>) {
        let mut state = self.lock();
        state.ended += 1;
        if let Some(e) = error {
            failed(&mut state, e);
        }
        drop(state);
        self.ended.notify_all();
    }

    /// Fails every writer whose ticket is taken already, as a flush that
    /// failed would, for a full flush of the device made apart from the
    /// coordinator that failed with `error`.
    pub(crate) fn fail(&self, error: &io::Error) {
        failed(&mut self.lock(), error);
        self.ended.notify_all();
    }

    /// How many writers wait now for a flush that another makes.
    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.lock().waiting
    }
}

/// Ends the flush on its way as a failure if the writer making it panics,
/// so that the others are not left waiting for it.
struct Unended<'a>(Option<&'a FlushCoordinator>);

impl Drop for Unended<'_> {
    fn drop(&mut self) {
        if let Some(coordinator) = self.0.take() {
            coordinator.end(Some(&io::Error::other(
                "the thread making a full flush panicked",
            )));
        }
    }
}

/// Counts a failed flush.
fn failed(state: &mut State, error: &io::Error) {
    state.failed += 1;
    state.error = Some((error.kind(), error.to_string()));
}

/// The error every writer that a failed flush overtook gets.
fn failure(state: &State) -> io::Error {
    match &state.error {
        Some((kind, message)) => {
            io::Error::new(*kind, format!("a shared full flush failed: {message}"))
        }
        None => io::Error::other("a shared full flush failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    type Outcome = (bool, io::Result<()>);
    /// Where the flushes the tests hold learn how to end.
    type Ends = Arc<Mutex<Receiver<io::Result<()>>>>;

    /// A flush that says it has begun and then ends as it is told.
    fn held(begun: &Sender<()>, end: &Ends) -> impl FnOnce() -> io::Result<()> + Send + 'static {
        let begun = begun.clone();
        let end = end.clone();
        move || {
            begun.send(()).unwrap();
            end.lock().unwrap().recv().unwrap()
        }
    }

    /// A writer on another thread, with its ticket taken now.
    fn writer(
        coordinator: &Arc<FlushCoordinator>,
        flush: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> JoinHandle<Outcome> {
        let coordinator = coordinator.clone();
        let ticket = coordinator.ticket();
        std::thread::spawn(move || coordinator.flush(ticket, flush))
    }

    /// Waits until `n` writers wait for a flush that another makes.
    fn until_waiting(coordinator: &FlushCoordinator, n: usize) {
        let start = Instant::now();
        while coordinator.waiting() != n {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{} writers wait, not {n}",
                coordinator.waiting()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn channels() -> (Sender<()>, Receiver<()>, Sender<io::Result<()>>, Ends) {
        let (begun_tx, begun) = mpsc::channel();
        let (end, end_rx) = mpsc::channel();
        (begun_tx, begun, end, Arc::new(Mutex::new(end_rx)))
    }

    #[test]
    fn a_writer_alone_makes_its_own_flush_and_gets_its_outcome() {
        let coordinator = FlushCoordinator::default();
        let before = coordinator.ticket();
        let (made, result) = coordinator.flush(coordinator.ticket(), || Ok(()));
        assert!(made);
        result.unwrap();
        let (made, result) = coordinator.flush(coordinator.ticket(), || {
            Err(io::Error::other("the drive said no"))
        });
        assert!(made);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("the drive said no"), "{error}");
        // A writer that took its ticket before the failure fails with it,
        // and makes no flush.
        let (made, result) = coordinator.flush(before, || {
            panic!("a writer the failure overtook made a flush")
        });
        assert!(!made);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("the drive said no")
        );
        // One that takes its ticket after the failure is not touched by it.
        let (made, result) = coordinator.flush(coordinator.ticket(), || Ok(()));
        assert!(made);
        result.unwrap();
    }

    #[test]
    fn writers_that_come_while_a_flush_is_on_its_way_share_the_next_one() {
        let coordinator = Arc::new(FlushCoordinator::default());
        let (begun_tx, begun, end, ends) = channels();
        let first = writer(&coordinator, held(&begun_tx, &ends));
        begun.recv().unwrap();
        // Three writers come while the first flush is on its way. That
        // flush began before their syncs, so it covers none of them.
        let made = Arc::new(AtomicU64::new(0));
        let others: Vec<_> = (0..3)
            .map(|_| {
                let made = made.clone();
                writer(&coordinator, move || {
                    made.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            })
            .collect();
        until_waiting(&coordinator, 3);
        assert_eq!(made.load(Ordering::SeqCst), 0);
        end.send(Ok(())).unwrap();
        let (led, result) = first.join().unwrap();
        assert!(led);
        result.unwrap();
        let mut leaders = 0;
        for other in others {
            let (led, result) = other.join().unwrap();
            result.unwrap();
            leaders += u32::from(led);
        }
        // One of them made the second flush, for all three.
        assert_eq!(leaders, 1);
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_failed_flush_fails_everyone_it_was_made_for_and_everyone_on_their_way() {
        let coordinator = Arc::new(FlushCoordinator::default());
        let (begun_tx, begun, end, ends) = channels();
        // The first flush, made by one writer, ends well.
        let first = writer(&coordinator, held(&begun_tx, &ends));
        begun.recv().unwrap();
        // Two writers come while it is on its way and wait for the next.
        let second = writer(&coordinator, held(&begun_tx, &ends));
        let third = writer(&coordinator, held(&begun_tx, &ends));
        until_waiting(&coordinator, 2);
        end.send(Ok(())).unwrap();
        first.join().unwrap().1.unwrap();
        // One of the two makes the second flush, which covers both.
        begun.recv().unwrap();
        until_waiting(&coordinator, 1);
        // Another writer is writing while it is on its way, and a fifth
        // comes and waits for the flush after it.
        let writing = coordinator.ticket();
        let fifth = writer(&coordinator, || {
            panic!("a writer that a failed flush overtook made a flush")
        });
        until_waiting(&coordinator, 2);
        end.send(Err(io::Error::other("the cache could not be written")))
            .unwrap();
        let mut leaders = 0;
        for waiter in [second, third, fifth] {
            let (led, result) = waiter.join().unwrap();
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("the cache could not be written"),
                "{error}"
            );
            leaders += u32::from(led);
        }
        assert_eq!(leaders, 1);
        let (made, result) = coordinator.flush(writing, || {
            panic!("a writer that a failed flush overtook made a flush")
        });
        assert!(!made);
        assert!(result.is_err());
        // A writer that begins after the failure makes a flush of its own.
        let (made, result) = coordinator.flush(coordinator.ticket(), || Ok(()));
        assert!(made);
        result.unwrap();
    }

    #[test]
    fn a_full_flush_that_failed_apart_from_the_coordinator_fails_every_writer_on_its_way() {
        let coordinator = Arc::new(FlushCoordinator::default());
        let (begun_tx, begun, end, ends) = channels();
        let making = writer(&coordinator, held(&begun_tx, &ends));
        begun.recv().unwrap();
        let waiting = writer(&coordinator, || Ok(()));
        until_waiting(&coordinator, 1);
        let writing = coordinator.ticket();
        coordinator.fail(&io::Error::other("a full sync of another file failed"));
        // The one waiting learns at once; the one making the flush when it
        // ends, though the flush itself went well.
        let (made, result) = waiting.join().unwrap();
        assert!(!made);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("another file"), "{error}");
        end.send(Ok(())).unwrap();
        let (made, result) = making.join().unwrap();
        assert!(made);
        assert!(result.is_err());
        let (made, result) = coordinator.flush(writing, || panic!("made after the failure"));
        assert!(!made);
        assert!(result.is_err());
        let (made, result) = coordinator.flush(coordinator.ticket(), || Ok(()));
        assert!(made);
        result.unwrap();
    }

    #[test]
    fn a_writer_whose_flush_panics_fails_the_writers_waiting_for_it() {
        let coordinator = Arc::new(FlushCoordinator::default());
        let (begun_tx, begun, end, ends) = channels();
        let panicking = {
            let flush = held(&begun_tx, &ends);
            writer(&coordinator, move || {
                let _ = flush();
                panic!("the flush panicked")
            })
        };
        begun.recv().unwrap();
        let waiting = writer(&coordinator, || Ok(()));
        until_waiting(&coordinator, 1);
        end.send(Ok(())).unwrap();
        assert!(panicking.join().is_err());
        let (made, result) = waiting.join().unwrap();
        assert!(!made);
        assert!(result.is_err());
        let (made, result) = coordinator.flush(coordinator.ticket(), || Ok(()));
        assert!(made);
        result.unwrap();
    }

    #[test]
    fn many_writers_get_one_flush_at_a_time_and_each_one_that_began_after_it_came() {
        let coordinator = Arc::new(FlushCoordinator::default());
        let flushing = Arc::new(AtomicBool::new(false));
        let begun = Arc::new(AtomicU64::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let coordinator = coordinator.clone();
                let flushing = flushing.clone();
                let begun = begun.clone();
                std::thread::spawn(move || {
                    let mut made = 0;
                    for _ in 0..300 {
                        let came = begun.load(Ordering::SeqCst);
                        let ticket = coordinator.ticket();
                        let (led, result) = coordinator.flush(ticket, || {
                            begun.fetch_add(1, Ordering::SeqCst);
                            assert!(!flushing.swap(true, Ordering::SeqCst), "two at once");
                            std::thread::yield_now();
                            flushing.store(false, Ordering::SeqCst);
                            Ok(())
                        });
                        result.unwrap();
                        assert!(begun.load(Ordering::SeqCst) > came);
                        made += u64::from(led);
                    }
                    made
                })
            })
            .collect();
        let made: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(made, begun.load(Ordering::SeqCst));
        assert!((1..=2_400).contains(&made), "{made} flushes");
    }
}
