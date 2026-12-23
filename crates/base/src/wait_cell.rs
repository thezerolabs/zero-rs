//! Where one waiter waits for a signal: a thread that parks, or a task's
//! waker.
//!
//! A signal is one atomic operation, and it wakes only a waiter that is
//! registered, so a value that nobody sleeps on costs no system call. One
//! word says both whether the cell is signalled and whether a waiter is
//! registered. Registering and signalling are each a read-modify-write of
//! it, and so come in one order for every thread: either the registration
//! comes first and the signal finds the waiter, or the signal comes first
//! and the registration fails and the waiter does not sleep (DX12002).
//!
//! What the waiter waits for, a value or a queue of items, is not kept here:
//! the caller keeps it, writes it before it signals, and looks at it again
//! whenever registering fails or a wait ends.

use std::task::Waker;

use crate::sync::{AtomicUsize, Ordering, Thread, UnsafeCell, current, park, spin_loop};

/// The cell is signalled.
const SIGNAL: usize = 0b001;
/// The cell holds a registered waiter, and nobody is touching it.
const WAITER: usize = 0b010;
/// The waiter's side owns the cell: it is putting a waiter in or taking one
/// out. Never set together with `WAITER`.
const BUSY: usize = 0b100;

/// Who waits on a [`WaitCell`].
pub enum Waiter {
    /// A thread that parks, woken by an unpark.
    Thread(Thread),
    /// A task, woken by its waker.
    Waker(Waker),
}

impl Waiter {
    /// Wakes the waiter.
    pub fn wake(self) {
        match self {
            Waiter::Thread(thread) => thread.unpark(),
            Waiter::Waker(waker) => waker.wake(),
        }
    }
}

/// A signal, and the one waiter that waits for it.
///
/// [`WaitCell::signal`] marks the cell signalled and hands back the waiter
/// registered, if there is one, for the caller to wake. The waiter's side
/// registers with [`WaitCell::register`] or [`WaitCell::register_waker`],
/// which fail once the cell is signalled; a thread can do both steps with
/// [`WaitCell::wait`]. [`WaitCell::reset`] makes the cell new again, for the
/// next value or the next item.
///
/// The cell is meant for one waiter at a time. Two threads that both act
/// as the waiter are sound, but the second waits while the first is in the
/// middle of a step, and only the last registration stays.
pub struct WaitCell {
    /// `SIGNAL`, `WAITER` and `BUSY`. The table of the states, and of the
    /// ordering of each step, is in docs/DX_DECISIONS.md (DX12002).
    state: AtomicUsize,
    /// The registered waiter. Touched only by the thread that owns it under
    /// `state`: the one that set `BUSY`, or the signaller that found
    /// `WAITER` and set `SIGNAL`.
    waiter: UnsafeCell<Option<Waiter>>,
}

// SAFETY: the waiter in the cell is touched only by the one thread that owns
// the cell under `state`, as the comments at each access say, and a waiter
// may move between threads: `Thread` and `Waker` are both `Send`.
unsafe impl Sync for WaitCell {}

impl Default for WaitCell {
    fn default() -> WaitCell {
        WaitCell::new()
    }
}

impl WaitCell {
    /// A cell that is not signalled and has no waiter.
    pub fn new() -> WaitCell {
        WaitCell {
            state: AtomicUsize::new(0),
            waiter: UnsafeCell::new(None),
        }
    }

    /// Marks the cell signalled. Returns the registered waiter, taken out of
    /// the cell, if there was one; the caller wakes it, best once it has let
    /// go of any lock of its own. A cell that is signalled already stays so,
    /// and `None` is returned: two signals before the waiter looks are one
    /// wake-up. A signal never waits for anyone.
    #[must_use = "a waiter that is not woken may sleep for ever"]
    pub fn signal(&self) -> Option<Waiter> {
        // Release: a waiter that sees the signal sees what was written before
        // it. Acquire: when a waiter is found, its registration is seen.
        if self.state.fetch_or(SIGNAL, Ordering::AcqRel) != WAITER {
            return None;
        }
        // SAFETY: this call found `WAITER` and set `SIGNAL`, which makes it
        // the cell's owner until it clears `WAITER`: another signal finds
        // `SIGNAL` set and leaves the cell alone, and the waiter's side waits
        // while it sees `SIGNAL` and `WAITER` together. The acquire above saw
        // the release that registered the waiter.
        let waiter = self.waiter.with_mut(|cell| unsafe { (*cell).take() });
        // Release: the cell is given back empty, and the next write to it
        // comes after this read.
        self.state.fetch_and(!WAITER, Ordering::Release);
        waiter
    }

    /// Whether the cell is signalled.
    pub fn is_signalled(&self) -> bool {
        self.state.load(Ordering::Acquire) & SIGNAL != 0
    }

    /// Whether a waiter is registered and the cell is not signalled.
    pub fn has_waiter(&self) -> bool {
        self.state.load(Ordering::Acquire) == WAITER
    }

    /// Registers `waiter` to be woken by the next signal, in place of any
    /// waiter registered before. Returns false, and keeps no waiter, if the
    /// cell is signalled: the caller must not sleep, and should look again
    /// at what it waits for.
    pub fn register(&self, waiter: Waiter) -> bool {
        if !self.claim() {
            return false;
        }
        // SAFETY: `claim` set `BUSY`, so this thread owns the cell.
        let old = self
            .waiter
            .with_mut(|cell| unsafe { (*cell).replace(waiter) });
        let registered = self.publish();
        drop(old);
        registered
    }

    /// Registers a task's waker, as [`WaitCell::register`] does. A waker
    /// that wakes the same task as the one registered already is not cloned.
    pub fn register_waker(&self, waker: &Waker) -> bool {
        if !self.claim() {
            return false;
        }
        let old = self.waiter.with_mut(|cell| {
            // SAFETY: `claim` set `BUSY`, so this thread owns the cell; the
            // shared borrow ends before the cell is written.
            let same = matches!(
                unsafe { &*cell },
                Some(Waiter::Waker(held)) if held.will_wake(waker)
            );
            if same {
                None
            } else {
                // SAFETY: as above, and no borrow of the cell is left.
                unsafe { (*cell).replace(Waiter::Waker(waker.clone())) }
            }
        });
        let registered = self.publish();
        drop(old);
        registered
    }

    /// Blocks the calling thread until the cell is signalled. Returns at
    /// once if it is signalled already.
    ///
    /// An unpark meant for an earlier wait, or for anything else the thread
    /// waits for, ends a park here early; the thread then finds the cell not
    /// signalled and parks again, still registered. So this takes the
    /// thread's unpark token, as any wait that parks does.
    pub fn wait(&self) {
        if self.register(Waiter::Thread(current())) {
            while !self.is_signalled() {
                park();
            }
        }
    }

    /// Takes back the registered waiter, if there is one, as a waiter that
    /// stops waiting does. Returns whether the cell is signalled: a waiter
    /// whose time ran out just as the signal came finds it here.
    pub fn cancel(&self) -> bool {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & SIGNAL != 0 {
                // With `WAITER` still set, the signaller takes the waiter out
                // by itself.
                return true;
            }
            match state {
                0 => return false,
                WAITER => match self.state.compare_exchange_weak(
                    WAITER,
                    BUSY,
                    Ordering::Acquire,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(now) => state = now,
                },
                _ => {
                    // `BUSY`: another thread acting as the waiter.
                    spin_loop();
                    state = self.state.load(Ordering::Acquire);
                }
            }
        }
        // SAFETY: the exchange above set `BUSY`, so this thread owns the cell.
        let waiter = self.waiter.with_mut(|cell| unsafe { (*cell).take() });
        // Acquire, for a signal that came meanwhile; release, to give the
        // cell back.
        let signalled = self.state.fetch_and(!BUSY, Ordering::AcqRel) & SIGNAL != 0;
        drop(waiter);
        signalled
    }

    /// Makes the cell new: not signalled, with no waiter. A signal that came
    /// just before is cleared too, so the caller looks at what it waits for
    /// after this, not before. Returns the waiter that was registered, for
    /// the caller to drop where it likes.
    pub fn reset(&self) -> Option<Waiter> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            let to = match state {
                0 => return None,
                SIGNAL => 0,
                WAITER => BUSY,
                _ => {
                    // `SIGNAL` and `WAITER`: a signaller between its two
                    // steps. `BUSY`: another thread acting as the waiter.
                    spin_loop();
                    state = self.state.load(Ordering::Acquire);
                    continue;
                }
            };
            match self
                .state
                .compare_exchange_weak(state, to, Ordering::Acquire, Ordering::Acquire)
            {
                Ok(_) if to == 0 => return None,
                Ok(_) => break,
                Err(now) => state = now,
            }
        }
        // SAFETY: the exchange above set `BUSY`, so this thread owns the cell.
        let waiter = self.waiter.with_mut(|cell| unsafe { (*cell).take() });
        // Clears a signal that came meanwhile as well, and gives the cell
        // back.
        self.state.swap(0, Ordering::AcqRel);
        waiter
    }

    /// Takes the cell for the waiter's side, from `0` or `WAITER` to `BUSY`.
    /// Returns false if the cell is signalled.
    fn claim(&self) -> bool {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & SIGNAL != 0 {
                return false;
            }
            if state & BUSY != 0 {
                // Another thread acting as the waiter.
                spin_loop();
                state = self.state.load(Ordering::Acquire);
                continue;
            }
            match self.state.compare_exchange_weak(
                state,
                BUSY,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(now) => state = now,
            }
        }
    }

    /// Ends the waiter's side's work on a cell that now holds a waiter: from
    /// `BUSY` to `WAITER`. If a signal came meanwhile, the waiter is taken
    /// back out and the cell left signalled. Returns whether the waiter stays
    /// registered.
    fn publish(&self) -> bool {
        // Release: a signal that finds `WAITER` sees the waiter written.
        // Acquire on failure: the caller sees what the signaller wrote.
        if self
            .state
            .compare_exchange(BUSY, WAITER, Ordering::Release, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
        // SAFETY: the word is `SIGNAL` and `BUSY`, and `BUSY` is still this
        // thread's: the signal took nothing, and nobody else touches a cell
        // that is `BUSY`.
        let waiter = self.waiter.with_mut(|cell| unsafe { (*cell).take() });
        self.state.fetch_and(!BUSY, Ordering::Release);
        drop(waiter);
        false
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting() -> (Arc<Count>, Waker) {
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        (count, waker)
    }

    fn woken(count: &Count) -> usize {
        count.0.load(Ordering::SeqCst)
    }

    #[test]
    fn a_signal_before_anyone_registers_wakes_nobody_and_keeps_the_waiter_awake() {
        let cell = WaitCell::new();
        assert!(!cell.is_signalled());
        assert!(cell.signal().is_none(), "nobody to wake");
        assert!(cell.is_signalled());
        let (count, waker) = counting();
        assert!(!cell.register_waker(&waker), "signalled already");
        assert!(!cell.register(Waiter::Thread(current())));
        assert!(!cell.has_waiter());
        cell.wait();
        assert!(cell.signal().is_none(), "a second signal is the same one");
        assert_eq!(woken(&count), 0);
        assert!(cell.reset().is_none());
        assert!(!cell.is_signalled());
    }

    #[test]
    fn a_registered_waiter_is_taken_out_by_the_signal_and_by_no_later_one() {
        let cell = WaitCell::new();
        let (count, waker) = counting();
        assert!(cell.register_waker(&waker));
        assert!(cell.has_waiter());
        assert!(!cell.is_signalled());
        let waiter = cell.signal().expect("the registered waiter");
        assert!(!cell.has_waiter() && cell.is_signalled());
        waiter.wake();
        assert_eq!(woken(&count), 1);
        assert!(cell.signal().is_none());
        assert_eq!(woken(&count), 1);
    }

    #[test]
    fn a_waker_of_the_same_task_is_not_cloned_and_another_takes_its_place() {
        let cell = WaitCell::new();
        let (first, first_waker) = counting();
        let (second, second_waker) = counting();
        assert!(cell.register_waker(&first_waker));
        assert_eq!(Arc::strong_count(&first), 3, "the cell holds one clone");
        assert!(cell.register_waker(&first_waker));
        assert_eq!(
            Arc::strong_count(&first),
            3,
            "and no more for the same task"
        );
        assert!(cell.register_waker(&second_waker));
        assert_eq!(Arc::strong_count(&first), 2, "the first is let go");
        cell.signal().expect("the second waker").wake();
        assert_eq!((woken(&first), woken(&second)), (0, 1));
    }

    #[test]
    fn a_waiter_that_cancels_is_not_woken_and_one_too_late_hears_of_the_signal() {
        let cell = WaitCell::new();
        let (count, waker) = counting();
        assert!(cell.register_waker(&waker));
        assert!(!cell.cancel(), "not signalled");
        assert_eq!(Arc::strong_count(&count), 2, "the waker is let go");
        assert!(cell.signal().is_none(), "nobody to wake");
        assert!(cell.cancel(), "signalled");
        assert!(cell.reset().is_none());
        assert!(cell.register_waker(&waker));
        let waiter = cell.signal().expect("registered");
        assert!(cell.cancel(), "too late: the signal came");
        waiter.wake();
        assert_eq!(woken(&count), 1);
    }

    #[test]
    fn a_reset_clears_the_signal_and_hands_back_the_waiter() {
        let cell = WaitCell::new();
        let (count, waker) = counting();
        assert!(cell.register_waker(&waker));
        assert!(matches!(cell.reset(), Some(Waiter::Waker(_))));
        assert_eq!(Arc::strong_count(&count), 2);
        assert!(!cell.has_waiter() && !cell.is_signalled());
        assert!(cell.signal().is_none());
        assert!(cell.reset().is_none());
        assert!(!cell.is_signalled());
        assert!(cell.register_waker(&waker), "the cell is new again");
    }

    #[test]
    fn a_thread_that_waits_is_woken_by_a_signal_from_another_thread() {
        let cell = Arc::new(WaitCell::new());
        let rounds = if cfg!(miri) { 20 } else { 2_000 };
        for _ in 0..rounds {
            let waiter = {
                let cell = cell.clone();
                std::thread::spawn(move || cell.wait())
            };
            while !cell.has_waiter() {
                std::thread::yield_now();
            }
            cell.signal().expect("the waiting thread").wake();
            waiter.join().unwrap();
            assert!(cell.reset().is_none());
        }
    }

    #[test]
    fn every_signal_of_a_stream_of_them_is_seen_by_a_waiter_that_looks_again() {
        // The pattern of a subscription: the producer writes, then signals;
        // the consumer looks, waits if there is nothing, and makes the cell
        // new before it looks again.
        let items = if cfg!(miri) { 50 } else { 20_000 };
        let cell = Arc::new(WaitCell::new());
        let written = Arc::new(AtomicUsize::new(0));
        let producer = {
            let (cell, written) = (cell.clone(), written.clone());
            std::thread::spawn(move || {
                let mut wakes = 0;
                for n in 1..=items {
                    written.store(n, Ordering::Release);
                    if let Some(waiter) = cell.signal() {
                        waiter.wake();
                        wakes += 1;
                    }
                }
                wakes
            })
        };
        let mut seen = 0;
        let mut waits = 0;
        while seen < items {
            let now = written.load(Ordering::Acquire);
            if now > seen {
                seen = now;
                continue;
            }
            if cell.register(Waiter::Thread(current())) {
                waits += 1;
                while !cell.is_signalled() {
                    park();
                }
            }
            drop(cell.reset());
        }
        let wakes = producer.join().unwrap();
        assert!(wakes <= waits, "{wakes} wake-ups for {waits} waits");
    }
}
