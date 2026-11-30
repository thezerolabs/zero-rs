//! Time, real and simulated.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zr_core::{Nanos, Timestamp};

/// Where the runtime gets time from. State machines never call this; the
/// loop that drives them does, and passes the time in.
pub trait Clock: Send + Sync + 'static {
    /// Monotonic time in nanoseconds since the clock was created.
    fn now(&self) -> Nanos;
    /// Wall-clock time.
    fn wall(&self) -> Timestamp;
}

/// The operating system's clocks.
#[derive(Clone, Debug)]
pub struct SystemClock {
    base: Instant,
}

impl SystemClock {
    /// A clock whose monotonic time starts now.
    pub fn new() -> SystemClock {
        SystemClock {
            base: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> SystemClock {
        SystemClock::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Nanos {
        self.base.elapsed().as_nanos() as Nanos
    }

    fn wall(&self) -> Timestamp {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp(since.as_nanos() as u64)
    }
}

/// A clock that moves only when told to. Clones share the same time.
#[derive(Clone, Debug)]
pub struct SimClock {
    now: Arc<AtomicU64>,
    wall_base: u64,
}

impl SimClock {
    /// A clock at monotonic time zero whose wall-clock time starts at
    /// `wall_base` nanoseconds after the Unix epoch.
    pub fn new(wall_base: u64) -> SimClock {
        SimClock {
            now: Arc::new(AtomicU64::new(0)),
            wall_base,
        }
    }

    /// Moves time forward by `nanos`.
    pub fn advance(&self, nanos: Nanos) {
        self.now.fetch_add(nanos, Ordering::SeqCst);
    }

    /// Moves time forward to `now`. Time never goes back.
    pub fn advance_to(&self, now: Nanos) {
        self.now.fetch_max(now, Ordering::SeqCst);
    }
}

impl Clock for SimClock {
    fn now(&self) -> Nanos {
        self.now.load(Ordering::SeqCst)
    }

    fn wall(&self) -> Timestamp {
        Timestamp(self.wall_base + self.now.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_clock_moves_only_when_told() {
        let c = SimClock::new(1_000);
        let d = c.clone();
        assert_eq!(c.now(), 0);
        assert_eq!(c.wall(), Timestamp(1_000));
        d.advance(5);
        assert_eq!(c.now(), 5);
        c.advance_to(3);
        assert_eq!(c.now(), 5, "time never goes back");
        c.advance_to(9);
        assert_eq!(d.wall(), Timestamp(1_009));
    }

    #[test]
    fn system_clock_is_monotonic() {
        let c = SystemClock::new();
        let a = c.now();
        let b = c.now();
        assert!(b >= a);
        assert!(c.wall().0 > 1_600_000_000_000_000_000);
    }
}
