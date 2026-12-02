//! A count of events over a window of time that slides, at a cost that does
//! not grow with the count.

/// How many slices a window is kept in.
const SLICES: u64 = 8;

/// Counts events over the window of time that ends now. The HTTP/2 and
/// HTTP/3 carriers hold the resets a client brings on against one, and
/// HTTP/2 its SETTINGS frames against another.
///
/// Times are in nanoseconds, from any fixed start, as the carriers are
/// driven with.
///
/// The window is kept as eight slices of equal length with a count for
/// each. No time is kept for an event, so an event costs the same and the
/// count takes the same room whatever the limit is. A slice is forgotten
/// whole, at the moment its first instant is a window old. So no event is
/// counted once it is a window old, and every event is counted until it is
/// seven eighths of a window old. In between it may or may not be: that is
/// the price of not keeping its time.
///
/// The slices are laid out afresh from the first event after a time with
/// nothing to remember, so a burst that follows a quiet time is counted for
/// the whole window from its first event.
///
/// ```
/// use zero_rs_hcodec::SlidingCount;
///
/// const SECOND: u64 = 1_000_000_000;
/// let mut resets = SlidingCount::default();
/// assert_eq!(resets.count(0, 30 * SECOND), 1);
/// assert_eq!(resets.count(10 * SECOND, 30 * SECOND), 2);
/// // A window after the first, the first is forgotten.
/// assert_eq!(resets.count(30 * SECOND, 30 * SECOND), 2);
/// // A window after the last, all of them are.
/// assert_eq!(resets.count(60 * SECOND, 30 * SECOND), 1);
/// ```
#[derive(Clone, Debug, Default)]
pub struct SlidingCount {
    /// The events in each slice that is remembered. Slice `n` is kept at
    /// `n % SLICES`.
    slices: [u32; SLICES as usize],
    /// The sum of `slices`.
    total: u32,
    /// The slice the last event fell in, counted from `since`.
    slice: u64,
    /// When slice 0 began.
    since: u64,
}

impl SlidingCount {
    /// Counts an event at `now` and returns how many are remembered over a
    /// window of `window` nanoseconds, this one among them. A window of
    /// zero is taken as one nanosecond.
    pub fn count(&mut self, now: u64, window: u64) -> u32 {
        // Slice `n` begins `n` eighths of a window after `since`, so eight
        // slices are a window exactly, whatever its length.
        let elapsed = u128::from(now.saturating_sub(self.since));
        let slice = elapsed * u128::from(SLICES) / u128::from(window.max(1));
        let slice = u64::try_from(slice).unwrap_or(u64::MAX);
        let passed = slice.saturating_sub(self.slice);
        if passed >= SLICES {
            self.slices = [0; SLICES as usize];
            self.total = 0;
        } else {
            // Each slice that has begun since the last event takes the place
            // of the one a window before it.
            for step in 1..=passed {
                let at = ((self.slice % SLICES + step) % SLICES) as usize;
                self.total -= self.slices[at];
                self.slices[at] = 0;
            }
            self.slice = self.slice.max(slice);
        }
        if self.total == 0 {
            self.since = now;
            self.slice = 0;
        }
        if self.total < u32::MAX {
            let at = (self.slice % SLICES) as usize;
            self.slices[at] += 1;
            self.total += 1;
        }
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::SlidingCount;

    /// Numbers that look random and are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    #[test]
    fn the_count_holds_all_of_seven_eighths_of_a_window_and_nothing_a_window_old() {
        for window in [1, 2, 3, 7, 8, 9, 13, 64, 1_000, 30_000_000_000_u64] {
            for seed in 1..=40_u64 {
                let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut counted = SlidingCount::default();
                // The time of every event that is younger than a window.
                let mut times: Vec<u64> = Vec::new();
                let mut now = rng.below(1_000);
                for _ in 0..2_000 {
                    // More of a burst, a step within a slice, a step within
                    // the window, a window or a nanosecond less, or a quiet
                    // time.
                    now += match rng.below(10) {
                        0..=3 => 0,
                        4..=5 => rng.below(window / 8 + 2),
                        6..=7 => rng.below(window + 1),
                        8 => window - rng.below(2),
                        _ => rng.below(3 * window + 1),
                    };
                    let got = counted.count(now, window);
                    times.push(now);
                    times.retain(|&at| now - at < window);
                    let whole = times.len() as u32;
                    let most_of_it = times
                        .iter()
                        .filter(|&&at| u128::from(now - at) * 8 <= u128::from(window) * 7)
                        .count() as u32;
                    assert!(
                        most_of_it <= got && got <= whole,
                        "window {window}, seed {seed}, at {now}: counted {got}, with {most_of_it} \
                         events in seven eighths of the window and {whole} in the whole of it"
                    );
                }
            }
        }
    }

    #[test]
    fn two_bursts_seven_eighths_of_a_window_apart_pass_one_short_of_twice_a_limit() {
        let (window, limit) = (8_000, 10);
        // One event, and the rest of a burst at the end of the slice that
        // the first began.
        let burst = |counted: &mut SlidingCount| {
            assert_eq!(counted.count(0, window), 1);
            for n in 2..=limit {
                assert_eq!(counted.count(999, window), n);
            }
        };
        // Seven eighths of a window after the burst, all of it is counted.
        let mut counted = SlidingCount::default();
        burst(&mut counted);
        assert_eq!(counted.count(999 + 7_000, window), limit + 1);
        // A window after its first event the burst is forgotten whole, the
        // nine that are a little younger with the one. Ten more are counted
        // from nothing, and nineteen events lie within the 7,001 nanoseconds
        // from the nine to the ten.
        let mut counted = SlidingCount::default();
        burst(&mut counted);
        for n in 1..=limit {
            assert_eq!(counted.count(8_000, window), n);
        }
    }
}
