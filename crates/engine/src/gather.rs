//! Holding the next append back for more commands, when each append waits
//! for a full flush of a device that other logs share (DX0619).
//!
//! Such a flush takes about as long whatever an append carries, and most of
//! the commands an append acknowledges come back as new ones a moment after
//! it ends. An engine that wrote what it had at once would leave them for
//! the append after, and each append would carry about half of what its
//! callers keep on their way. So with no append on its way, a batch that is
//! not full and holds fewer records than the last append carried waits for
//! more, for a share of the time an append takes at most. Nothing waits
//! before an append has been timed.

use zr_core::Timestamp;

/// The share of the time an append takes, smoothed, that the next one may
/// be held back for, as a divisor: a sixteenth (DX0620).
const SHARE: u64 = 16;

/// The longest time an append is taken to have lasted, in nanoseconds. One
/// that seems to last longer saw the wall clock step forward or the machine
/// stop, and counts as this long, so that no wait comes to more than a
/// sixteenth of it.
const LONGEST: u64 = 1_000_000_000;

/// The times of a partition's appends, and the wait before the next one.
#[derive(Debug, Default)]
pub(crate) struct Gather {
    /// Whether the log asked for waits, and nothing has ended them since.
    on: bool,
    /// Whether the driver's last time was earlier than the engine's. The
    /// engine's time then stands still, so nothing waits on it.
    behind: bool,
    /// When the append on its way began.
    began: Timestamp,
    /// How many records the last append carried.
    carried: usize,
    /// How long an append takes, in nanoseconds, smoothed as the time of a
    /// shared full flush is (DX0613); zero until one has been timed.
    took: u64,
    /// When the wait for more commands ends, while there is one.
    until: Option<Timestamp>,
    /// Whether the wait ran out.
    ran_out: bool,
    /// Appends begun after a wait.
    waited: u64,
    /// Of those, the ones whose wait ran out.
    timed_out: u64,
}

impl Gather {
    /// Waits only if `on`: when the log's appends wait for a full flush of a
    /// device that other logs share.
    pub(crate) fn new(on: bool) -> Gather {
        Gather {
            on,
            ..Gather::default()
        }
    }

    /// Notes whether the time the driver gave was earlier than the
    /// engine's.
    pub(crate) fn clock_behind(&mut self, behind: bool) {
        self.behind = behind;
    }

    /// Whether a batch of `records` records, `full` or not, waits at `now`
    /// for more. The wait starts the first time it does.
    pub(crate) fn hold(&mut self, now: Timestamp, records: usize, full: bool) -> bool {
        let wait = self.took / SHARE;
        if !self.on || self.behind || wait == 0 || full || records >= self.carried {
            return false;
        }
        let until = *self
            .until
            .get_or_insert(Timestamp(now.0.saturating_add(wait)));
        if now >= until {
            self.ran_out = true;
            return false;
        }
        true
    }

    /// An append of `records` records began at `now`.
    pub(crate) fn began(&mut self, now: Timestamp, records: usize) {
        if self.until.take().is_some() {
            self.waited += 1;
            if self.ran_out {
                self.timed_out += 1;
            }
        }
        self.ran_out = false;
        self.began = now;
        self.carried = records;
    }

    /// The append on its way ended well at `now`.
    pub(crate) fn ended(&mut self, now: Timestamp) {
        let took = now.0.saturating_sub(self.began.0).min(LONGEST);
        self.took = if self.took == 0 {
            took
        } else {
            // A step of the clock moves the average by a little at most.
            let took = took.min(self.took.saturating_mul(8));
            self.took - self.took / 8 + took / 8
        };
    }

    /// When the wait for more commands ends, while there is one.
    pub(crate) fn until(&self) -> Option<Timestamp> {
        self.until
    }

    /// Ends the wait, if there is one, and every later one.
    pub(crate) fn end(&mut self) {
        self.on = false;
        self.until = None;
        self.ran_out = false;
    }

    /// Appends begun after a wait, and of those the ones whose wait ran
    /// out.
    pub(crate) fn counts(&self) -> (u64, u64) {
        (self.waited, self.timed_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// When the first append ends.
    const END: u64 = 10_000_000 * MS;

    /// A gather that has timed one append of `records` records, `took`
    /// nanoseconds long, ending at `END`.
    fn timed(records: usize, took: u64) -> Gather {
        let mut g = Gather::new(true);
        g.began(Timestamp(END - took), records);
        g.ended(Timestamp(END));
        g
    }

    #[test]
    fn the_wait_is_a_sixteenth_of_the_smoothed_append_time_and_none_before_the_first() {
        let mut g = Gather::new(true);
        assert!(!g.hold(Timestamp(END), 1, false), "nothing is timed yet");
        let mut g = timed(4, 4 * MS);
        assert_eq!(g.took, 4 * MS);
        assert!(g.hold(Timestamp(END), 1, false));
        assert_eq!(g.until(), Some(Timestamp(END + MS / 4)));
        g.began(Timestamp(END + MS / 4), 1);
        g.ended(Timestamp(END + MS / 4 + 12 * MS));
        assert_eq!(g.took, 5 * MS, "each append weighs an eighth");
    }

    #[test]
    fn a_step_of_the_clock_counts_for_little() {
        let mut g = timed(4, 4 * MS);
        g.began(Timestamp(END + MS), 4);
        g.ended(Timestamp(END + MS + 3_600_000 * MS));
        assert_eq!(
            g.took,
            4 * MS - MS / 2 + 4 * MS,
            "eight times the average at most"
        );
        let g = timed(4, 3_600_000 * MS);
        assert_eq!(g.took, LONGEST, "the first is a second at most");
    }

    #[test]
    fn a_clock_that_went_back_neither_starts_a_wait_nor_keeps_one() {
        let mut g = timed(4, 4 * MS);
        g.clock_behind(true);
        assert!(!g.hold(Timestamp(END), 1, false));
        g.clock_behind(false);
        assert!(g.hold(Timestamp(END), 1, false));
        g.clock_behind(true);
        assert!(!g.hold(Timestamp(END), 1, false));
        g.began(Timestamp(END), 1);
        assert_eq!(g.counts(), (1, 0));
    }
}
