//! A simulated clock that can hold up a thread just after it reads the
//! time, as a busy machine can.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use zr_core::{Nanos, Timestamp};
use zr_io::{Clock, SimClock};

/// How long a held thread waits to be let go before it goes on anyway, so
/// that a test that fails before it lets go does not hang.
const HELD_AT_MOST: Duration = Duration::from_secs(60);

/// A [`SimClock`] that can hold up the next thread of a given name that
/// reads the wall-clock time, once, just after it has read it: as a
/// machine that stops a thread between reading the time and using it.
/// Clones share the time and the hold.
#[derive(Clone)]
pub struct HeldClock {
    sim: SimClock,
    hold: Arc<Hold>,
}

#[derive(Default)]
struct Hold {
    state: Mutex<HoldState>,
    changed: Condvar,
}

#[derive(Default)]
struct HoldState {
    /// The name of the thread to hold the next time it reads the wall-clock
    /// time.
    armed: Option<String>,
    /// How many holds have begun.
    begun: u64,
    /// How many of them have been let go: a thread is held while this is
    /// less than [`begun`](HoldState::begun).
    released: u64,
}

impl Hold {
    fn state(&self) -> MutexGuard<'_, HoldState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl HeldClock {
    /// A clock on `sim`, which holds up no thread until told to.
    pub fn new(sim: SimClock) -> HeldClock {
        HeldClock {
            sim,
            hold: Arc::new(Hold::default()),
        }
    }

    /// The simulated clock underneath, to move the time with.
    pub fn sim(&self) -> &SimClock {
        &self.sim
    }

    /// Holds up the next thread named `thread` that reads the wall-clock
    /// time, just after it has read it, until [`HeldClock::release`]. Armed
    /// while a thread is held, it holds the next reading after the one held,
    /// that thread's too, once that one is let go.
    pub fn hold_next(&self, thread: &str) {
        self.hold.state().armed = Some(thread.to_string());
    }

    /// Waits up to `patience` for a thread to be held, one not let go yet.
    /// Returns whether one is.
    pub fn wait_held(&self, patience: Duration) -> bool {
        let deadline = Instant::now() + patience;
        let mut state = self.hold.state();
        while state.released == state.begun {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self
                .hold
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    /// Lets the held thread go on, with the time it read before it was held.
    /// A hold armed and not taken yet stays armed.
    pub fn release(&self) {
        let mut state = self.hold.state();
        state.released = state.begun;
        self.hold.changed.notify_all();
    }
}

impl Clock for HeldClock {
    fn now(&self) -> Nanos {
        self.sim.now()
    }

    fn wall(&self) -> Timestamp {
        let at = self.sim.wall();
        let mut state = self.hold.state();
        let me = thread::current();
        if state.armed.is_some() && state.armed.as_deref() == me.name() {
            state.armed = None;
            state.begun += 1;
            let hold = state.begun;
            self.hold.changed.notify_all();
            let deadline = Instant::now() + HELD_AT_MOST;
            while state.released < hold {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                state = self
                    .hold
                    .changed
                    .wait_timeout(state, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_held_after_reading_the_time_goes_on_with_the_time_it_read() {
        let clock = HeldClock::new(SimClock::new(1_000));
        clock.hold_next("reader");
        let reader = {
            let clock = clock.clone();
            thread::Builder::new()
                .name("reader".into())
                .spawn(move || clock.wall())
                .unwrap()
        };
        assert!(clock.wait_held(Duration::from_secs(20)), "nobody was held");
        // Any other thread reads the time as it is.
        clock.sim().advance(5);
        assert_eq!(clock.wall(), Timestamp(1_005));
        clock.release();
        assert_eq!(reader.join().unwrap(), Timestamp(1_000));
        // Held once only.
        assert_eq!(
            thread::Builder::new()
                .name("reader".into())
                .spawn({
                    let clock = clock.clone();
                    move || clock.wall()
                })
                .unwrap()
                .join()
                .unwrap(),
            Timestamp(1_005)
        );
    }

    #[test]
    fn a_hold_armed_while_a_thread_is_held_holds_its_next_reading() {
        let clock = HeldClock::new(SimClock::new(1_000));
        clock.hold_next("reader");
        let reader = {
            let clock = clock.clone();
            thread::Builder::new()
                .name("reader".into())
                .spawn(move || (clock.wall(), clock.wall(), clock.wall()))
                .unwrap()
        };
        assert!(clock.wait_held(Duration::from_secs(20)), "nobody was held");
        clock.sim().advance(5);
        clock.hold_next("reader");
        clock.release();
        // Held again, at its second reading, which it made after the move.
        assert!(clock.wait_held(Duration::from_secs(20)), "not held again");
        clock.sim().advance(7);
        clock.release();
        // Not held a third time: it reads the time as it is.
        assert_eq!(
            reader.join().unwrap(),
            (Timestamp(1_000), Timestamp(1_005), Timestamp(1_012))
        );
        assert!(
            !clock.wait_held(Duration::from_millis(1)),
            "held after release"
        );
    }
}
