//! Non-overflowing Hybrid Logical Clocks (HLC).
//!
//! [`HlcTimestamp`] pairs microsecond physical wall time (`u64`) with a `u32`
//! logical counter and a `u64` tie-breaking node identifier. Using `u32` for
//! the logical counter handles bursts far beyond 65,535 operations per
//! millisecond without overflow; if the counter ever reaches `u32::MAX`, the
//! clock advances `physical_us` by 1 and resets `logical` to `0` so ticks stay
//! strictly monotonic and never panic. At the highest timestamp there is
//! (`physical_us` at `u64::MAX` and `logical` at `u32::MAX`) the clock stays:
//! it never returns a timestamp below one it has returned or merged. Only a
//! merged remote timestamp can bring a clock near there, and a clock with a
//! drift bound refuses such a timestamp.

use std::fmt;

/// A Hybrid Logical Clock timestamp ordered lexicographically by
/// `(physical_us, logical, node_id)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HlcTimestamp {
    /// Physical wall time in microseconds since the Unix epoch.
    pub physical_us: u64,
    /// Logical counter breaking ties within the same microsecond.
    pub logical: u32,
    /// Node tie-breaker for concurrent timestamps on distinct nodes.
    pub node_id: u64,
}

impl HlcTimestamp {
    /// The minimum possible HLC timestamp.
    pub const ZERO: HlcTimestamp = HlcTimestamp {
        physical_us: 0,
        logical: 0,
        node_id: 0,
    };

    /// Exact byte length of the big-endian sortable wire representation.
    pub const ENCODED_LEN: usize = 20;

    /// Constructs a timestamp from explicit components.
    pub const fn new(physical_us: u64, logical: u32, node_id: u64) -> HlcTimestamp {
        HlcTimestamp {
            physical_us,
            logical,
            node_id,
        }
    }

    /// Encodes as 20 big-endian bytes whose lexicographical order matches
    /// [`Ord`].
    pub const fn to_be_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let p = self.physical_us.to_be_bytes();
        let l = self.logical.to_be_bytes();
        let n = self.node_id.to_be_bytes();
        [
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], l[0], l[1], l[2], l[3], n[0], n[1],
            n[2], n[3], n[4], n[5], n[6], n[7],
        ]
    }

    /// Decodes from 20 big-endian bytes.
    pub const fn from_be_bytes(bytes: [u8; Self::ENCODED_LEN]) -> HlcTimestamp {
        let physical_us = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let logical = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let node_id = u64::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ]);
        HlcTimestamp {
            physical_us,
            logical,
            node_id,
        }
    }

    /// Decodes from a byte slice of length exactly [`Self::ENCODED_LEN`].
    pub fn from_slice(bytes: &[u8]) -> Option<HlcTimestamp> {
        let arr: [u8; Self::ENCODED_LEN] = bytes.try_into().ok()?;
        Some(Self::from_be_bytes(arr))
    }
}

impl fmt::Display for HlcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.physical_us, self.logical, self.node_id)
    }
}

/// Failure when observing a remote [`HlcTimestamp`] that exceeds the allowed
/// forward clock drift bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HlcDriftError {
    /// Observed remote physical time in microseconds.
    pub remote_us: u64,
    /// Local physical time in microseconds.
    pub local_us: u64,
    /// Maximum allowed forward drift in microseconds.
    pub max_drift_us: u64,
}

impl fmt::Display for HlcDriftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "remote HLC physical time {}us exceeds local {}us by more than {}us",
            self.remote_us, self.local_us, self.max_drift_us
        )
    }
}

impl std::error::Error for HlcDriftError {}

/// Deterministic, non-overflowing Hybrid Logical Clock state machine.
///
/// The clock never reads the system clock itself; callers supply `now_us` so
/// production and deterministic simulations share the exact same logic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HlcClock {
    node_id: u64,
    last_physical_us: u64,
    last_logical: u32,
    max_drift_us: Option<u64>,
}

impl HlcClock {
    /// Creates a clock for `node_id` with no forward-drift rejection bound.
    pub const fn new(node_id: u64) -> HlcClock {
        HlcClock {
            node_id,
            last_physical_us: 0,
            last_logical: 0,
            max_drift_us: None,
        }
    }

    /// Creates a clock for `node_id` that rejects remote timestamps whose
    /// physical component exceeds `now_us + max_drift_us`.
    pub const fn with_max_drift_us(node_id: u64, max_drift_us: u64) -> HlcClock {
        HlcClock {
            node_id,
            last_physical_us: 0,
            last_logical: 0,
            max_drift_us: Some(max_drift_us),
        }
    }

    /// Creates a clock restored from a persisted timestamp.
    pub const fn from_persisted(node_id: u64, last: HlcTimestamp) -> HlcClock {
        HlcClock {
            node_id,
            last_physical_us: last.physical_us,
            last_logical: last.logical,
            max_drift_us: None,
        }
    }

    /// Returns the last timestamp produced by this clock.
    pub const fn last(&self) -> HlcTimestamp {
        HlcTimestamp {
            physical_us: self.last_physical_us,
            logical: self.last_logical,
            node_id: self.node_id,
        }
    }

    /// The bound this clock was made with, if any: how far ahead of the
    /// wall time a remote timestamp may be for [`Self::observe`] to take it.
    pub const fn max_drift_us(&self) -> Option<u64> {
        self.max_drift_us
    }

    /// Advances the clock for a local event at wall time `now_us`.
    ///
    /// Returns a timestamp strictly greater than [`Self::last`], except at
    /// the highest timestamp there is, where it returns that one again.
    pub fn tick(&mut self, now_us: u64) -> HlcTimestamp {
        if now_us > self.last_physical_us {
            self.last_physical_us = now_us;
            self.last_logical = 0;
        } else {
            self.bump_logical();
        }
        self.last()
    }

    /// Merges a `remote` timestamp received at wall time `now_us`.
    ///
    /// Rejects `remote` with [`HlcDriftError`] if a `max_drift_us` bound is
    /// configured and `remote.physical_us > now_us.saturating_add(max_drift_us)`.
    /// Otherwise returns a timestamp strictly greater than both [`Self::last`]
    /// and `remote` (in `(physical_us, logical)` order), except at the
    /// highest timestamp there is, where it returns that one: never one
    /// below `remote` or [`Self::last`].
    pub fn observe(
        &mut self,
        now_us: u64,
        remote: HlcTimestamp,
    ) -> Result<HlcTimestamp, HlcDriftError> {
        if let Some(max_drift_us) = self.max_drift_us
            && remote.physical_us > now_us.saturating_add(max_drift_us)
        {
            return Err(HlcDriftError {
                remote_us: remote.physical_us,
                local_us: now_us,
                max_drift_us,
            });
        }
        Ok(self.observe_unbounded(now_us, remote))
    }

    /// Merges a `remote` timestamp without checking a forward-drift bound.
    ///
    /// Whatever sends `remote` then decides how far this clock moves ahead,
    /// and every timestamp the clock gives afterwards is at least that far
    /// ahead. Use [`Self::observe`] on a clock made with
    /// [`Self::with_max_drift_us`] for timestamps from a peer.
    pub fn observe_unbounded(&mut self, now_us: u64, remote: HlcTimestamp) -> HlcTimestamp {
        let prev_p = self.last_physical_us;
        let max_p = prev_p.max(remote.physical_us).max(now_us);
        if max_p == prev_p && max_p == remote.physical_us {
            self.last_logical = self.last_logical.max(remote.logical);
            self.bump_logical();
        } else if max_p == prev_p {
            self.bump_logical();
        } else if max_p == remote.physical_us {
            self.last_physical_us = max_p;
            self.last_logical = remote.logical;
            self.bump_logical();
        } else {
            self.last_physical_us = max_p;
            self.last_logical = 0;
        }
        self.last()
    }

    fn bump_logical(&mut self) {
        if let Some(next) = self.last_logical.checked_add(1) {
            self.last_logical = next;
        } else if let Some(next) = self.last_physical_us.checked_add(1) {
            self.last_physical_us = next;
            self.last_logical = 0;
        }
        // Otherwise the clock is at the highest timestamp there is and
        // stays: a counter set back to 0 there would order what comes next
        // before what came last.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_never_returns_a_timestamp_below_the_remote_or_the_last() {
        let edges = [0, 1, 1_000_000, u64::MAX - 1, u64::MAX];
        let logicals = [0, 1, u32::MAX - 1, u32::MAX];
        for &start in &edges {
            for &start_logical in &logicals {
                for &remote_us in &edges {
                    for &remote_logical in &logicals {
                        for &now in &edges {
                            let persisted = HlcTimestamp::new(start, start_logical, 7);
                            let mut clock = HlcClock::from_persisted(7, persisted);
                            let remote = HlcTimestamp::new(remote_us, remote_logical, 9);
                            let seen = clock.observe_unbounded(now, remote);
                            let order = |t: HlcTimestamp| (t.physical_us, t.logical);
                            assert!(
                                order(seen) >= order(remote),
                                "{seen:?} is below the remote {remote:?}"
                            );
                            assert!(
                                order(seen) >= order(persisted),
                                "{seen:?} is below the clock's last {persisted:?}"
                            );
                            let next = clock.tick(now);
                            assert!(order(next) >= order(seen), "{next:?} is below {seen:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_clock_stays_at_the_highest_timestamp_once_it_is_there() {
        let top = HlcTimestamp::new(u64::MAX, u32::MAX, 7);
        let mut clock = HlcClock::from_persisted(7, HlcTimestamp::new(u64::MAX, u32::MAX - 1, 7));
        assert_eq!(clock.tick(5), top);
        assert_eq!(clock.tick(5), top);
        assert_eq!(
            clock.observe_unbounded(5, HlcTimestamp::new(u64::MAX, 3, 9)),
            top
        );
        assert_eq!(clock.last(), top);
    }

    #[test]
    fn strictly_monotonic_under_100k_burst_and_backward_skew() {
        let mut clock = HlcClock::new(7);
        let mut prev = clock.tick(1_000_000);
        // 120,000 events within a single millisecond (and same microsecond)
        // plus backward clock jumps never overflow or move backwards.
        for i in 0..120_000u64 {
            let now = if i % 3 == 0 {
                1_000_000 - (i % 500)
            } else {
                1_000_000 + (i / 1000)
            };
            let ts = clock.tick(now);
            assert!(ts > prev, "non-monotonic at i={i}: prev={prev} ts={ts}");
            assert!(ts.to_be_bytes() > prev.to_be_bytes());
            assert_eq!(HlcTimestamp::from_slice(&ts.to_be_bytes()), Some(ts));
            prev = ts;
        }
    }

    #[test]
    fn logical_u32_max_rolls_into_physical_us_without_panic() {
        let mut clock = HlcClock::from_persisted(1, HlcTimestamp::new(500, u32::MAX, 1));
        let next = clock.tick(500);
        assert_eq!(next, HlcTimestamp::new(501, 0, 1));
    }

    #[test]
    fn observe_advances_past_remote_and_enforces_drift_bound() {
        let mut clock = HlcClock::with_max_drift_us(2, 10_000);
        let remote = HlcTimestamp::new(1_005_000, 9, 1);
        let merged = clock.observe(1_000_000, remote).unwrap();
        assert!(merged > remote);
        assert_eq!(merged.physical_us, 1_005_000);
        assert_eq!(merged.logical, 10);

        let too_far = HlcTimestamp::new(1_050_000, 0, 1);
        assert!(clock.observe(1_000_000, too_far).is_err());
    }

    #[test]
    fn observe_under_backward_wall_skew_checks_current_wall_and_preserves_state_on_rejection() {
        let base_us: u64 = 1_700_000_000_000;
        let max_drift_us: u64 = 50_000;
        let mut clock = HlcClock::with_max_drift_us(7, max_drift_us);
        let initial = clock.tick(base_us + 500);
        let remote = HlcTimestamp::new(base_us + 250, 99, 99);

        // Exact boundary: remote_us - local_us == 50_000 is accepted.
        let at_limit = base_us + 250 - max_drift_us;
        let ok = clock.observe(at_limit, remote).unwrap();
        assert_eq!(ok.physical_us, initial.physical_us);
        assert_eq!(ok.logical, initial.logical + 1);
        assert_eq!(clock.last(), ok);

        // One microsecond past the boundary: diff == 50_001 is rejected and preserves state.
        let past_one = at_limit - 1;
        assert_eq!(
            clock.observe(past_one, remote),
            Err(HlcDriftError {
                remote_us: remote.physical_us,
                local_us: past_one,
                max_drift_us,
            })
        );
        assert_eq!(clock.last(), ok);

        // Deep backward skew (diff == 55_750) is rejected and preserves state.
        let skewed_wall = base_us - 55_500;
        assert_eq!(remote.physical_us - skewed_wall, 55_750);
        assert_eq!(
            clock.observe(skewed_wall, remote),
            Err(HlcDriftError {
                remote_us: remote.physical_us,
                local_us: skewed_wall,
                max_drift_us,
            })
        );
        assert_eq!(clock.last(), ok);
    }
}
