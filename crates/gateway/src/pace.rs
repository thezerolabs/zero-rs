//! A deadline for a client that owes bytes, which only bytes move, and only
//! at a minimum rate.

use zr_core::Nanos;

/// Nanoseconds in a second.
const SECOND: u128 = 1_000_000_000;

/// A deadline that only bytes can move, and only at a minimum rate.
///
/// A carrier keeps one while it waits on its client for bytes: while it
/// holds output the client has not taken, in every phase and for whole
/// responses too, and while a body, a frame or a packet is still arriving.
/// A timer that starts again whenever a byte moves is no deadline: a client
/// that moves one byte just inside it holds the connection, and what the
/// connection holds for it, for as long as it likes. A pace moves on only
/// by the time the bytes are worth at the minimum rate, so such a client
/// runs out of time.
///
/// ```
/// use zero_rs_gateway::Pace;
///
/// const SECOND: u64 = 1_000_000_000;
/// let (grace, min_rate) = (30 * SECOND, 1024);
/// // Output starts to wait at time 0.
/// let mut pace = Pace::start(0, grace);
/// // After 29 seconds the client has taken one byte: worth about a
/// // thousandth of a second, not another 30 seconds.
/// pace.moved(29 * SECOND, 1, min_rate, grace);
/// assert!(!pace.expired(29 * SECOND));
/// assert!(pace.expired(31 * SECOND));
/// ```
///
/// How a carrier uses one, where it kept a time that it set again on any
/// progress:
///
/// - when it starts to wait, [`Pace::start`] with the timeout it has
///   today as `grace`;
/// - each time bytes moved, [`Pace::moved`] with how many, the protocol's
///   minimum rate and the same `grace`; for output, the rate
///   [`Pace::rate_to_drain`] asks for what the connection holds;
/// - in `drive`, give the client up once [`Pace::expired`];
/// - report [`Pace::deadline`] from `next_timeout`;
/// - when nothing is owed any more, drop the pace, and start a new one the
///   next time something is.
///
/// What it promises, with `rate` the client's own in bytes per second:
///
/// - a client that keeps to `min_rate` or better never expires, as long as
///   it does not stop for a whole `grace`;
/// - one below `min_rate` expires after about
///   `grace / (1 - rate / min_rate)`;
/// - one that moves a byte now and then expires after about `grace`.
///
/// A pace is 8 bytes, reads no clock and allocates nothing. The times are
/// the monotonic ones a carrier is driven with.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pace {
    deadline: Nanos,
}

impl Pace {
    /// A pace that expires `grace` nanoseconds after `now` if nothing
    /// moves.
    pub const fn start(now: Nanos, grace: Nanos) -> Pace {
        Pace {
            deadline: now.saturating_add(grace),
        }
    }

    /// `moved` bytes went out or came in. The deadline moves on by the time
    /// they are worth at `min_rate` bytes per second, `moved / min_rate`
    /// seconds, and never past `now + grace`: a burst buys no more than one
    /// `grace` of silence after it.
    ///
    /// The time is rounded up to a whole nanosecond, so that a client at
    /// exactly `min_rate` is never short by the rounding. A `min_rate` of
    /// zero asks for no rate: any byte then moves the deadline to
    /// `now + grace`, as a timer that starts again on progress does. No
    /// bytes move nothing.
    ///
    /// Look at [`Pace::expired`] first: bytes that move after the deadline
    /// move it on as well.
    pub fn moved(&mut self, now: Nanos, moved: usize, min_rate: u32, grace: Nanos) {
        if moved == 0 {
            return;
        }
        let latest = now.saturating_add(grace);
        let worth = if min_rate == 0 {
            Nanos::MAX
        } else {
            // At most 2^64 bytes by 10^9: well inside 128 bits.
            let nanos = (moved as u128 * SECOND).div_ceil(u128::from(min_rate));
            Nanos::try_from(nanos).unwrap_or(Nanos::MAX)
        };
        self.deadline = self.deadline.saturating_add(worth).min(latest);
    }

    /// The rate, in bytes a second, at which a client must take the `held`
    /// bytes kept for it for them to drain within `drain` nanoseconds:
    /// `held / drain`, rounded up, and never less than `min_rate`. A
    /// carrier passes it to [`Pace::moved`] in place of `min_rate` for
    /// output it holds, so that the more it holds, the faster the client
    /// must take it: a client at `min_rate` cannot keep a large backlog
    /// for `held / min_rate` seconds, and is given up after about `grace`
    /// once it holds more than `min_rate` is worth in `drain`.
    ///
    /// A `min_rate` of zero asks for no rate and is returned as it is, and
    /// so is `min_rate` where `drain` is zero, which asks for none of this.
    ///
    /// ```
    /// use zero_rs_gateway::Pace;
    ///
    /// const SECOND: u64 = 1_000_000_000;
    /// // 16 MiB to drain in ten minutes asks for about 28 KB a second.
    /// assert_eq!(Pace::rate_to_drain(1024, 16 << 20, 600 * SECOND), 27_963);
    /// // A little held asks for the minimum rate.
    /// assert_eq!(Pace::rate_to_drain(1024, 4096, 600 * SECOND), 1024);
    /// assert_eq!(Pace::rate_to_drain(1024, 16 << 20, 0), 1024);
    /// assert_eq!(Pace::rate_to_drain(0, 16 << 20, 600 * SECOND), 0);
    /// ```
    pub fn rate_to_drain(min_rate: u32, held: usize, drain: Nanos) -> u32 {
        if min_rate == 0 || drain == 0 {
            return min_rate;
        }
        // At most 2^64 bytes by 10^9: well inside 128 bits.
        let rate = (held as u128 * SECOND).div_ceil(u128::from(drain));
        u32::try_from(rate).unwrap_or(u32::MAX).max(min_rate)
    }

    /// Whether the deadline has come.
    pub const fn expired(&self, now: Nanos) -> bool {
        now >= self.deadline
    }

    /// The deadline: when the carrier next needs driving for this pace, for
    /// [`Carrier::next_timeout`](crate::Carrier::next_timeout).
    pub const fn deadline(&self) -> Nanos {
        self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Nanos = 1_000_000_000;
    const GRACE: Nanos = 30 * S;
    /// 16 MiB in an hour, rounded down: about 4.6 KiB a second.
    const MIN_RATE: u32 = 4660;

    /// Runs a client that moves bytes at `rate` bytes a second, `step`
    /// nanoseconds apart, never fewer by any moment than the rate is worth,
    /// until its pace expires or `until` has come. Returns when it expired.
    fn run(rate: u64, step: Nanos, min_rate: u32, until: Nanos) -> Option<Nanos> {
        let mut pace = Pace::start(0, GRACE);
        let (mut now, mut sent) = (0, 0u128);
        while now < until {
            now += step;
            if pace.expired(now) {
                return Some(pace.deadline());
            }
            // What the rate is worth by now, rounded up, less what went.
            let due = (u128::from(now) * u128::from(rate)).div_ceil(SECOND);
            pace.moved(now, (due - sent) as usize, min_rate, GRACE);
            sent = due;
        }
        None
    }

    #[test]
    fn a_client_at_or_above_the_minimum_rate_never_expires() {
        let hour = 3600 * S;
        // One byte at a time at exactly the rate, in larger pieces, in
        // pieces a second short of the grace, and faster than the rate.
        for (rate, step, until) in [
            (u64::from(MIN_RATE), S / u64::from(MIN_RATE), 600 * S),
            (u64::from(MIN_RATE), 7 * S / 1000, hour),
            (u64::from(MIN_RATE), S, hour),
            (u64::from(MIN_RATE), GRACE - S, hour),
            (u64::from(MIN_RATE) + 1, S / 3, hour),
            (1 << 30, S / 10, hour),
        ] {
            assert_eq!(
                run(rate, step, MIN_RATE, until),
                None,
                "{rate} bytes a second, every {step} ns"
            );
        }
        // A rate that does not divide a second: three bytes a second, a
        // byte at a time, each as late as the rate lets it be.
        let mut pace = Pace::start(0, GRACE);
        for byte in 1..=3 * 3600u64 {
            let now = byte * S / 3;
            assert!(!pace.expired(now), "byte {byte}");
            pace.moved(now, 1, 3, GRACE);
            // It never banks more than the grace.
            assert_eq!(pace.deadline(), now + GRACE);
        }
    }

    #[test]
    fn a_client_below_the_minimum_rate_expires_after_the_grace_over_its_shortfall() {
        // (rate as a share of the minimum, in percent; grace / (1 - share))
        for (percent, expected) in [
            (50, 2 * GRACE),
            (90, 10 * GRACE),
            (99, 100 * GRACE),
            (10, GRACE * 10 / 9),
            (0, GRACE),
        ] {
            let min_rate = 100_000;
            let rate = u64::from(min_rate) * percent / 100;
            let at = run(rate, S / 100, min_rate, 200 * GRACE)
                .unwrap_or_else(|| panic!("{percent}% of the minimum rate never expired"));
            let off = at.abs_diff(expected);
            assert!(
                off <= expected / 100,
                "{percent}% of the minimum rate expired at {at}, not about {expected}"
            );
        }
    }

    #[test]
    fn a_byte_every_29_seconds_expires_after_about_the_grace() {
        // A timer that starts again on any progress never fires for such a
        // client.
        let mut restarting = GRACE;
        for byte in 1..=1000u64 {
            let now = byte * 29 * S;
            assert!(now < restarting, "byte {byte}");
            restarting = now + GRACE;
        }
        // A pace does, at the client's second byte.
        let mut pace = Pace::start(0, GRACE);
        let mut expired_at = None;
        for byte in 1..=1000u64 {
            let now = byte * 29 * S;
            if pace.expired(now) {
                expired_at = Some((byte, pace.deadline()));
                break;
            }
            pace.moved(now, 1, MIN_RATE, GRACE);
        }
        // One byte was worth a fraction of a millisecond.
        let (byte, at) = expired_at.expect("a byte every 29 seconds held the pace for ever");
        assert_eq!(byte, 2);
        assert!(
            (GRACE..GRACE + S / 1000).contains(&at),
            "expired at {at}, not just after {GRACE}"
        );
    }

    #[test]
    fn a_burst_buys_no_more_than_one_grace() {
        let mut pace = Pace::start(0, GRACE);
        pace.moved(S, 1 << 30, MIN_RATE, GRACE);
        assert_eq!(pace.deadline(), S + GRACE);
        assert!(!pace.expired(S + GRACE - 1));
        assert!(pace.expired(S + GRACE));
        // A shorter grace on a later call pulls the deadline in.
        pace.moved(2 * S, 1 << 30, MIN_RATE, 5 * S);
        assert_eq!(pace.deadline(), 7 * S);
    }

    #[test]
    fn no_bytes_move_nothing_and_no_rate_starts_the_grace_again() {
        let mut pace = Pace::start(10, GRACE);
        pace.moved(20 * S, 0, MIN_RATE, GRACE);
        assert_eq!(pace.deadline(), 10 + GRACE);
        pace.moved(20 * S, 0, 0, GRACE);
        assert_eq!(pace.deadline(), 10 + GRACE);
        pace.moved(20 * S, 1, 0, GRACE);
        assert_eq!(pace.deadline(), 20 * S + GRACE);
        // One byte at one byte a second is worth a second.
        let mut pace = Pace::start(0, GRACE);
        pace.moved(0, 1, 1, 100 * S);
        assert_eq!(pace.deadline(), GRACE + S);
        // A part of a nanosecond counts as a whole one.
        let mut pace = Pace::start(0, GRACE);
        pace.moved(0, 1, u32::MAX, 100 * S);
        assert_eq!(pace.deadline(), GRACE + 1);
    }

    #[test]
    fn the_ends_of_every_range_neither_wrap_nor_panic() {
        let ends = [0, 1, Nanos::MAX - 1, Nanos::MAX];
        for now in ends {
            for grace in ends {
                let started = Pace::start(now, grace);
                assert_eq!(started.deadline(), now.saturating_add(grace));
                assert!(started.deadline() >= now);
                for moved in [0, 1, usize::MAX - 1, usize::MAX] {
                    for min_rate in [0, 1, 2, u32::MAX - 1, u32::MAX] {
                        for later in ends {
                            let mut pace = started;
                            pace.moved(later, moved, min_rate, grace);
                            let latest = later.saturating_add(grace);
                            if moved == 0 {
                                assert_eq!(pace, started);
                            } else {
                                // It moved on, or was pulled in to the
                                // latest it may be, and never wrapped.
                                assert!(pace.deadline() <= latest);
                                assert!(
                                    pace.deadline() >= started.deadline().min(latest),
                                    "{now} {grace} {moved} {min_rate} {later}"
                                );
                            }
                            let _ = pace.expired(later);
                        }
                    }
                }
            }
        }
        // The most bytes at the least rate: where they are worth more than
        // the clock can say, the deadline stops at the end of time.
        let mut pace = Pace::start(0, 5);
        pace.moved(7, usize::MAX, 1, Nanos::MAX);
        let worth = usize::MAX as u128 * SECOND + 5;
        assert_eq!(
            pace.deadline(),
            Nanos::try_from(worth).unwrap_or(Nanos::MAX)
        );
        assert!(!pace.expired(pace.deadline() - 1));
        // A pace with no end of grace never expires before the end of time.
        let pace = Pace::start(123, Nanos::MAX);
        assert!(!pace.expired(Nanos::MAX - 1));
    }
}
