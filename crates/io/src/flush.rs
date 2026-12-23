//! One full flush shared by the writers of many files on one device
//! (D407, D413).
//!
//! On macOS a full flush (`F_FULLFSYNC`) makes the drive write its whole
//! cache to the medium, and Apple documents that it also makes durable what
//! was `fsync`ed on the same device before it began. Writers that each
//! `fsync` their own file can therefore share one. Only a flush that begins
//! after a writer's own sync covers that writer, and one flush is on its way
//! at a time: writers that come while it is on its way wait for the next.
//!
//! The writer that is to make a flush first gathers the others. It waits
//! until no writer is still writing or syncing, and until as many writers
//! wait for the flush as the last flush served, since those come back as
//! soon as their next write is synced. It waits a quarter of the time a
//! flush takes at most, then begins the flush for every writer waiting for
//! it. A writer that comes alone, after a flush that served one and with no
//! other on its way, begins its flush at once.
//!
//! A flush that fails fails every writer it was made for. It fails, too,
//! every writer that was writing, syncing or waiting while it was made,
//! since what those had handed to the drive may have been lost with it.
//! Each writer takes a [`Ticket`] before it writes, and any flush that fails
//! after that fails it. A writer that takes its ticket after the failure is
//! not touched by it. A full flush of the device made apart from the
//! coordinator, such as a full sync of one file, that fails is told to it,
//! and counts as a flush that failed.

#[cfg(all(test, loom))]
use loom::sync::{Condvar, Mutex, MutexGuard};
use std::io;
use std::sync::PoisonError;
#[cfg(not(all(test, loom)))]
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// What a writer takes before it writes: how many flushes had failed by
/// then. Any flush that fails after it fails the writer. Until the writer
/// waits for a flush with it, or drops it, the writer is on its way, and the
/// writer about to make a flush waits for it a little.
#[derive(Debug)]
pub(crate) struct Ticket<'a> {
    /// The coordinator, until the writer waits for a flush with the ticket.
    coordinator: Option<&'a FlushCoordinator>,
    failed: u64,
}

impl Drop for Ticket<'_> {
    /// A writer that drops its ticket without waiting for a flush with it,
    /// as one whose write or sync failed does, is no longer on its way.
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.take() {
            coordinator.leave(self.failed);
        }
    }
}

/// How a writer's wait for a shared flush went.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Whether this writer made the flush.
    pub(crate) made: bool,
    /// Whether it waited for other writers before it began the flush.
    pub(crate) gathered: bool,
    /// Whether that wait ran out before everyone it waited for had come.
    pub(crate) ran_out: bool,
    /// How the flush went, or the failure that overtook the writer's ticket.
    pub(crate) result: io::Result<()>,
}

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
    /// Writers holding a ticket taken since the last failure that have
    /// neither waited for a flush with it nor dropped it: they are writing
    /// or syncing.
    on_way: usize,
    /// Writers waiting for the next flush to begin, the one gathering them
    /// included.
    joined: usize,
    /// How many writers the last flush to begin was made for, if none has
    /// failed since.
    last: usize,
    /// Whether a writer is gathering the others before it begins the next
    /// flush.
    gathering: bool,
    /// How long a flush takes, in nanoseconds, smoothed over the last few;
    /// zero until one has been made.
    took: u64,
    /// How long a writer gathering the others waits at most, when a test
    /// sets it.
    #[cfg(test)]
    bound: Option<Duration>,
    /// Whether `gather()` may time out under loom instead of waiting for
    /// `on_way == 0` or failure.
    #[cfg(all(test, loom))]
    can_time_out: bool,
}

/// Shares full flushes between the writers of one device.
#[derive(Debug, Default)]
pub(crate) struct FlushCoordinator {
    state: Mutex<State>,
    /// Rung when a flush ends, when a failure is told, and when the writer
    /// gathering for the next flush gives that up.
    ended: Condvar,
    /// Rung for the writer gathering the others, when a writer joins or
    /// leaves, or a failure is told.
    changed: Condvar,
}

impl FlushCoordinator {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The ticket of a writer that is about to write.
    pub(crate) fn ticket(&self) -> Ticket<'_> {
        let mut state = self.lock();
        state.on_way += 1;
        Ticket {
            coordinator: Some(self),
            failed: state.failed,
        }
    }

    /// A writer drops the ticket it took when `failed` flushes had failed,
    /// without waiting for a flush with it.
    fn leave(&self, failed: u64) {
        let mut state = self.lock();
        // A failure since the ticket was taken has counted it out already.
        if state.failed == failed {
            state.on_way -= 1;
            self.changed.notify_one();
        }
    }

    /// Returns once a flush that began after this call has ended, with how
    /// it went, and whether this writer made it. The writer makes the flush,
    /// by calling `flush`, if no other writer is making one or gathering for
    /// one when its turn comes; `flush` is called at most once. Before it
    /// calls `flush` it gathers the others, as the module says. Every writer
    /// that the flush covers gets its outcome. A writer whose ticket a
    /// failed flush has overtaken gets that failure at once, and makes no
    /// flush.
    pub(crate) fn share(
        &self,
        mut ticket: Ticket<'_>,
        flush: impl FnOnce() -> io::Result<()>,
    ) -> Shared {
        debug_assert!(
            ticket.coordinator.is_some_and(|c| std::ptr::eq(c, self)),
            "a ticket of another coordinator"
        );
        ticket.coordinator = None;
        let ticket = ticket.failed;
        let mut shared = Shared {
            made: false,
            gathered: false,
            ran_out: false,
            result: Ok(()),
        };
        let mut state = self.lock();
        if state.failed == ticket {
            state.on_way -= 1;
            state.joined += 1;
            self.changed.notify_one();
        }
        // The next flush to begin is the first one that covers what this
        // writer synced before the call.
        let mine = state.begun + 1;
        let mut flush = Some(flush);
        loop {
            if state.failed != ticket {
                shared.result = Err(failure(&state));
                return shared;
            }
            if state.ended >= mine {
                return shared;
            }
            if state.begun == state.ended && !state.gathering {
                // None is on its way and no writer gathers for the next one:
                // this writer makes it, for itself and for everyone waiting.
                // A writer gets here at most once, since the flush it makes
                // is the one it needs.
                let (gathered, ran_out);
                (state, gathered, ran_out) = self.gather(state, ticket);
                if state.failed != ticket {
                    continue;
                }
                state.begun += 1;
                state.last = state.joined;
                state.joined = 0;
                drop(state);
                shared.made = true;
                shared.gathered = gathered;
                shared.ran_out = ran_out;
                let make = flush.take().expect("a writer makes one flush at most");
                let mut unended = Unended(Some(self));
                let started = Instant::now();
                let result = make();
                unended.0 = None;
                self.end(Some(started.elapsed()), result.as_ref().err());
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

    /// The writer about to make the next flush gathers the others: it waits
    /// until none is on its way and as many wait for the flush as the last
    /// one served, or until its wait runs out. Returns whether it waited, and
    /// whether the wait ran out. A failure that overtakes the writer's
    /// ticket ends the wait, and leaves the flush to a writer that came
    /// after the failure.
    fn gather<'s>(
        &'s self,
        mut state: MutexGuard<'s, State>,
        ticket: u64,
    ) -> (MutexGuard<'s, State>, bool, bool) {
        let bound = bound(&state);
        if gathered(&state) || bound.is_zero() {
            return (state, false, false);
        }
        #[cfg(not(all(test, loom)))]
        let ran_out = {
            let until = Instant::now() + bound;
            state.gathering = true;
            let mut ran_out = false;
            while state.failed == ticket && !gathered(&state) {
                let now = Instant::now();
                if now >= until {
                    ran_out = true;
                    break;
                }
                state = self
                    .changed
                    .wait_timeout(state, until - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            ran_out
        };
        #[cfg(all(test, loom))]
        let ran_out = {
            let can_time_out = state.can_time_out;
            state.gathering = true;
            let mut ran_out = false;
            if can_time_out {
                let mut timed_out = false;
                while state.failed == ticket && !gathered(&state) {
                    if timed_out {
                        ran_out = true;
                        break;
                    }
                    drop(state);
                    loom::thread::yield_now();
                    state = self.lock();
                    timed_out = true;
                }
            } else {
                while state.failed == ticket && !gathered(&state) {
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
            ran_out
        };
        state.gathering = false;
        if state.failed != ticket {
            self.ended.notify_all();
        }
        (state, true, ran_out)
    }

    /// Ends the flush on its way, which took `took` if it was timed, with
    /// `error` if it failed, and wakes everyone waiting for it.
    fn end(&self, took: Option<Duration>, error: Option<&io::Error>) {
        let mut state = self.lock();
        state.ended += 1;
        if let Some(took) = took {
            let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
            state.took = smoothed(state.took, took);
        }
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
        self.changed.notify_all();
    }

    /// [`FlushCoordinator::share`], with only whether the writer made the
    /// flush, and the outcome.
    #[cfg(test)]
    fn flush(
        &self,
        ticket: Ticket<'_>,
        flush: impl FnOnce() -> io::Result<()>,
    ) -> (bool, io::Result<()>) {
        let shared = self.share(ticket, flush);
        (shared.made, shared.result)
    }

    /// Has the writer gathering the others wait `bound` at most, however
    /// long flushes take.
    #[cfg(test)]
    pub(crate) fn set_bound(&self, bound: Duration) {
        self.lock().bound = Some(bound);
    }

    /// Controls whether `gather()` may simulate a wait timeout under loom.
    #[cfg(all(test, loom))]
    pub(crate) fn set_gather_can_time_out(&self, on: bool) {
        self.lock().can_time_out = on;
    }

    /// How many writers wait now for a flush that another makes.
    #[cfg(all(test, not(loom)))]
    fn waiting(&self) -> usize {
        self.lock().waiting
    }

    /// Whether a writer is gathering the others now.
    #[cfg(all(test, not(loom)))]
    fn gathering(&self) -> bool {
        self.lock().gathering
    }
}

/// Whether the writer about to make a flush has everyone it waits for: no
/// writer is on its way, and as many wait for the flush as the last one
/// served.
fn gathered(state: &State) -> bool {
    state.on_way == 0 && state.joined >= state.last
}

/// How long the writer about to make a flush waits at most.
fn bound(state: &State) -> Duration {
    #[cfg(test)]
    if let Some(bound) = state.bound {
        return bound;
    }
    Duration::from_nanos(gather_bound(state.took))
}

/// How long, in nanoseconds, the writer about to make a flush waits at most
/// for the others, when a flush takes `took`: a quarter of it, and nothing
/// before one has been made. The simulated disk waits as long.
pub(crate) fn gather_bound(took: u64) -> u64 {
    took / 4
}

/// How long a flush takes, smoothed, when it took `took` so far, or zero if
/// none had been made, and the last one took `sample`.
pub(crate) fn smoothed(took: u64, sample: u64) -> u64 {
    if took == 0 {
        sample
    } else {
        took - took / 8 + sample / 8
    }
}

/// Ends the flush on its way as a failure if the writer making it panics,
/// so that the others are not left waiting for it.
struct Unended<'a>(Option<&'a FlushCoordinator>);

impl Drop for Unended<'_> {
    fn drop(&mut self) {
        if let Some(coordinator) = self.0.take() {
            coordinator.end(
                None,
                Some(&io::Error::other("the thread making a full flush panicked")),
            );
        }
    }
}

/// Counts a failed flush. Every writer on its way or waiting holds a ticket
/// it overtook, and fails: none of them is waited for any more, and none
/// comes back from the last flush.
fn failed(state: &mut State, error: &io::Error) {
    state.failed += 1;
    state.error = Some((error.kind(), error.to_string()));
    state.on_way = 0;
    state.joined = 0;
    state.last = 0;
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

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread::JoinHandle;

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
        let (taken_tx, taken) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let ticket = coordinator.ticket();
            taken_tx.send(()).unwrap();
            coordinator.flush(ticket, flush)
        });
        taken.recv().unwrap();
        handle
    }

    /// A writer on another thread, with its ticket taken now, that is
    /// writing and syncing until it is told its sync ended; then it waits for
    /// a flush.
    fn syncing(
        coordinator: &Arc<FlushCoordinator>,
        flush: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> (Sender<()>, JoinHandle<Outcome>) {
        let coordinator = coordinator.clone();
        let (taken_tx, taken) = mpsc::channel();
        let (synced, synced_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let ticket = coordinator.ticket();
            taken_tx.send(()).unwrap();
            synced_rx.recv().unwrap();
            coordinator.flush(ticket, flush)
        });
        taken.recv().unwrap();
        (synced, handle)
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

    /// Waits until a writer gathers the others for the flush it is about to
    /// make.
    fn until_gathering(coordinator: &FlushCoordinator) {
        let start = Instant::now();
        while !coordinator.gathering() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no writer gathers the others"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn channels() -> (Sender<()>, Receiver<()>, Sender<io::Result<()>>, Ends) {
        let (begun_tx, begun) = mpsc::channel();
        let (end, end_rx) = mpsc::channel();
        (begun_tx, begun, end, Arc::new(Mutex::new(end_rx)))
    }

    /// A flush that counts itself in `flushes`.
    fn counted(flushes: &Arc<AtomicU64>) -> impl FnOnce() -> io::Result<()> + Send + 'static {
        let flushes = flushes.clone();
        move || {
            flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A flush that the writer given it must not make.
    fn never() -> io::Result<()> {
        panic!("a writer made a flush that another was to make")
    }

    /// How long the writer about to make a flush may wait, in the tests that
    /// look at the order of what happens rather than at the time it takes:
    /// far longer than any of them runs.
    const LONG: Duration = Duration::from_secs(10);

    /// Long enough for a writer that wrongly began a flush to have begun it.
    const A_WHILE: Duration = Duration::from_millis(30);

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

    #[test]
    fn the_writer_about_to_make_a_flush_waits_for_a_writer_still_syncing_and_covers_it() {
        let coordinator = Arc::new(FlushCoordinator::default());
        coordinator.set_bound(LONG);
        let flushes = Arc::new(AtomicU64::new(0));
        // A writer has taken its ticket and is still writing or syncing.
        let syncing = coordinator.ticket();
        let maker = writer(&coordinator, counted(&flushes));
        until_gathering(&coordinator);
        std::thread::sleep(A_WHILE);
        assert_eq!(
            flushes.load(Ordering::SeqCst),
            0,
            "a flush began while a writer was still syncing"
        );
        // Its sync ends, and the flush that begins now covers it too.
        let (made, result) = coordinator.flush(syncing, never);
        assert!(!made);
        result.unwrap();
        let (made, result) = maker.join().unwrap();
        assert!(made);
        result.unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_writer_that_drops_its_ticket_is_not_waited_for() {
        let coordinator = Arc::new(FlushCoordinator::default());
        coordinator.set_bound(LONG);
        let flushes = Arc::new(AtomicU64::new(0));
        let failing = coordinator.ticket();
        let maker = writer(&coordinator, counted(&flushes));
        until_gathering(&coordinator);
        std::thread::sleep(A_WHILE);
        assert_eq!(flushes.load(Ordering::SeqCst), 0);
        // Its write failed: it waits for no flush, and none waits for it.
        drop(failing);
        let (made, result) = maker.join().unwrap();
        assert!(made);
        result.unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_writer_about_to_make_a_flush_waits_for_those_the_last_one_served_to_come_back() {
        let coordinator = Arc::new(FlushCoordinator::default());
        coordinator.set_bound(LONG);
        let flushes = Arc::new(AtomicU64::new(0));
        // Two writers are writing when a third comes: the flush the third
        // makes waits for both, and serves all three.
        let (second_synced, second) = syncing(&coordinator, never);
        let (third_synced, third) = syncing(&coordinator, never);
        let first = writer(&coordinator, counted(&flushes));
        until_gathering(&coordinator);
        second_synced.send(()).unwrap();
        until_waiting(&coordinator, 1);
        std::thread::sleep(A_WHILE);
        assert_eq!(flushes.load(Ordering::SeqCst), 0);
        third_synced.send(()).unwrap();
        for writer in [first, second, third] {
            writer.join().unwrap().1.unwrap();
        }
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
        // The first comes back alone with its next write, and no one else is
        // on their way yet: it waits for the other two to come back too.
        let first = writer(&coordinator, counted(&flushes));
        until_gathering(&coordinator);
        let second = writer(&coordinator, never);
        until_waiting(&coordinator, 1);
        std::thread::sleep(A_WHILE);
        assert_eq!(
            flushes.load(Ordering::SeqCst),
            1,
            "the flush began before the writers the last one served came back"
        );
        let third = writer(&coordinator, never);
        for writer in [first, second, third] {
            writer.join().unwrap().1.unwrap();
        }
        assert_eq!(flushes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_writer_alone_after_a_flush_that_served_one_does_not_wait() {
        let coordinator = FlushCoordinator::default();
        coordinator.set_bound(LONG);
        for _ in 0..3 {
            let shared = coordinator.share(coordinator.ticket(), || Ok(()));
            assert!(shared.made);
            assert!(!shared.gathered, "a writer alone waited for others");
            shared.result.unwrap();
        }
    }

    #[test]
    fn the_wait_for_the_others_runs_out_and_the_flush_begins_without_them() {
        let coordinator = FlushCoordinator::default();
        let bound = Duration::from_millis(40);
        coordinator.set_bound(bound);
        let slow = coordinator.ticket();
        let started = Instant::now();
        let shared = coordinator.share(coordinator.ticket(), || Ok(()));
        assert!(started.elapsed() >= bound);
        assert!(shared.made && shared.gathered && shared.ran_out);
        shared.result.unwrap();
        // The slow writer's sync ended after that flush began, so the flush
        // did not cover it: it makes the next one.
        let shared = coordinator.share(slow, || Ok(()));
        assert!(shared.made);
        assert!(!shared.gathered);
        shared.result.unwrap();
    }

    #[test]
    fn a_failure_while_a_writer_gathers_the_others_fails_it_and_a_later_writer_makes_its_own() {
        let coordinator = Arc::new(FlushCoordinator::default());
        coordinator.set_bound(LONG);
        let before = coordinator.ticket();
        let gathering = writer(&coordinator, never);
        until_gathering(&coordinator);
        coordinator.fail(&io::Error::other("a full sync of another file failed"));
        let (made, result) = gathering.join().unwrap();
        assert!(!made);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("another file"), "{error}");
        // A writer that comes after the failure makes its own flush, and does
        // not wait for the one on its way from before the failure, which
        // fails when it comes.
        let shared = coordinator.share(coordinator.ticket(), || Ok(()));
        assert!(shared.made);
        assert!(!shared.gathered);
        shared.result.unwrap();
        let (made, result) = coordinator.flush(before, never);
        assert!(!made);
        assert!(result.is_err());
    }

    #[test]
    fn writers_that_come_while_one_gathers_after_a_failure_are_not_left_waiting() {
        // Whichever comes first, the gathering writer learning of the
        // failure or the writers that come after it, one of those makes a
        // flush for them all.
        for _ in 0..20 {
            let coordinator = Arc::new(FlushCoordinator::default());
            coordinator.set_bound(LONG);
            let before = coordinator.ticket();
            let gathering = writer(&coordinator, never);
            until_gathering(&coordinator);
            coordinator.fail(&io::Error::other("a full sync of another file failed"));
            let flushes = Arc::new(AtomicU64::new(0));
            let after: Vec<_> = (0..3)
                .map(|_| writer(&coordinator, counted(&flushes)))
                .collect();
            assert!(gathering.join().unwrap().1.is_err());
            for writer in after {
                writer.join().unwrap().1.unwrap();
            }
            assert!((1..=3).contains(&flushes.load(Ordering::SeqCst)));
            drop(before);
        }
    }

    #[test]
    fn the_wait_is_a_quarter_of_how_long_a_flush_takes_smoothed_and_none_before_the_first() {
        assert_eq!(gather_bound(0), 0);
        assert_eq!(smoothed(0, 4_000_000), 4_000_000);
        assert_eq!(gather_bound(smoothed(0, 4_000_000)), 1_000_000);
        // One slow flush moves it an eighth of the way.
        assert_eq!(smoothed(4_000_000, 12_000_000), 5_000_000);
        let coordinator = FlushCoordinator::default();
        assert!(bound(&coordinator.lock()).is_zero());
    }
}

#[cfg(all(test, loom))]
mod model {
    use super::*;

    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use loom::thread;

    /// Runs `body` under every schedule within the preemption bound (default 3,
    /// overridable via `LOOM_MAX_PREEMPTIONS`).
    fn check(body: impl Fn() + Send + Sync + 'static) {
        let mut model = loom::model::Builder::new();
        if model.preemption_bound.is_none() {
            model.preemption_bound = Some(3);
        }
        model.check(body);
    }

    #[test]
    fn concurrent_share_serializes_and_covers_each_ticket() {
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            let in_flush = Arc::new(AtomicUsize::new(0));
            let begun = Arc::new(AtomicU64::new(0));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let coordinator = coordinator.clone();
                    let in_flush = in_flush.clone();
                    let begun = begun.clone();
                    thread::spawn(move || {
                        let ticket = coordinator.ticket();
                        let came = begun.load(Ordering::SeqCst);
                        let (made, result) = coordinator.flush(ticket, || {
                            let prev = in_flush.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(prev, 0, "two flushes ran concurrently");
                            begun.fetch_add(1, Ordering::SeqCst);
                            thread::yield_now();
                            in_flush.fetch_sub(1, Ordering::SeqCst);
                            Ok(())
                        });
                        result.unwrap();
                        assert!(
                            begun.load(Ordering::SeqCst) > came,
                            "writer returned without a flush beginning after entry"
                        );
                        u64::from(made)
                    })
                })
                .collect();
            let made: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
            assert_eq!(made, begun.load(Ordering::SeqCst));
            assert!((1..=2).contains(&made));
            assert_eq!(in_flush.load(Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn gather_waits_for_on_way_ticket_or_ticket_drop() {
        // Case 1: gather waits until an on-way ticket enters share(), covering both.
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            coordinator.set_bound(Duration::from_secs(10));
            let flushes = Arc::new(AtomicU64::new(0));
            let on_way = coordinator.ticket();

            let maker = {
                let coordinator = coordinator.clone();
                let flushes = flushes.clone();
                thread::spawn(move || {
                    coordinator.share(coordinator.ticket(), || {
                        flushes.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                })
            };

            let second = coordinator.share(on_way, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            let first = maker.join().unwrap();
            first.result.unwrap();
            second.result.unwrap();
            let flushes = flushes.load(Ordering::SeqCst);
            assert!((1..=2).contains(&flushes));
            assert_eq!(u64::from(first.made) + u64::from(second.made), flushes);
        });

        // Case 2: dropping an on-way ticket releases the gatherer without deadlock.
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            coordinator.set_bound(Duration::from_secs(10));
            let flushes = Arc::new(AtomicU64::new(0));

            let dropper = {
                let coordinator = coordinator.clone();
                thread::spawn(move || {
                    let dropped = coordinator.ticket();
                    thread::yield_now();
                    drop(dropped);
                })
            };
            let shared = coordinator.share(coordinator.ticket(), || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            dropper.join().unwrap();
            assert!(shared.made);
            shared.result.unwrap();
            assert_eq!(flushes.load(Ordering::SeqCst), 1);
        });

        // Case 3: gather times out under loom and a late writer makes a second flush.
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            coordinator.set_bound(Duration::from_secs(10));
            coordinator.set_gather_can_time_out(true);
            let flushes = Arc::new(AtomicU64::new(0));
            let slow = coordinator.ticket();

            let first = coordinator.share(coordinator.ticket(), || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            assert!(first.made && first.gathered && first.ran_out);
            first.result.unwrap();

            let second = coordinator.share(slow, || {
                flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            assert!(second.made && !second.gathered);
            second.result.unwrap();
            assert_eq!(flushes.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn sync_failure_and_external_fail_fan_out_without_deadlock() {
        // Case 1: a failing flush fails prior tickets and lets a post-failure ticket succeed.
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            let other = {
                let coordinator = coordinator.clone();
                thread::spawn(move || {
                    let ticket = coordinator.ticket();
                    coordinator.flush(ticket, || Err(io::Error::other("flush boom")))
                })
            };
            let (made_a, res_a) =
                coordinator.flush(coordinator.ticket(), || Err(io::Error::other("flush boom")));
            let (made_b, res_b) = other.join().unwrap();
            assert!(res_a.is_err());
            assert!(res_b.is_err());
            assert!((1..=2).contains(&(u64::from(made_a) + u64::from(made_b))));

            let (made_after, res_after) = coordinator.flush(coordinator.ticket(), || Ok(()));
            assert!(made_after);
            res_after.unwrap();
        });

        // Case 2: external fail() while one writer gathers/flushes and another holds a ticket.
        check(|| {
            let coordinator = Arc::new(FlushCoordinator::default());
            coordinator.set_bound(Duration::from_secs(10));

            let failer = {
                let coordinator = coordinator.clone();
                thread::spawn(move || {
                    coordinator.fail(&io::Error::other("external flush failed"));
                })
            };
            let w1 = {
                let coordinator = coordinator.clone();
                thread::spawn(move || {
                    let t1 = coordinator.ticket();
                    coordinator.flush(t1, || Ok(()))
                })
            };
            let (_, _) = coordinator.flush(coordinator.ticket(), || Ok(()));
            let _ = w1.join().unwrap();
            failer.join().unwrap();

            // A ticket taken after join succeeds (allowing gather timeout when
            // the earlier flush happened to serve both threads after fail()).
            coordinator.set_gather_can_time_out(true);
            let (made_after, res_after) = coordinator.flush(coordinator.ticket(), || Ok(()));
            assert!(made_after);
            res_after.unwrap();
        });
    }
}
