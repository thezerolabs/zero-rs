//! A small seeded random number generator for simulation and tests.
//!
//! Not for secrets. The same seed always gives the same sequence, on every
//! platform, which is what makes a simulated run repeatable.

/// xoshiro256** seeded through SplitMix64.
#[derive(Clone, Debug)]
pub struct Rng {
    s: [u64; 4],
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Rng {
    /// A generator for `seed`.
    pub fn new(seed: u64) -> Rng {
        let mut sm = seed;
        let s = [
            splitmix(&mut sm),
            splitmix(&mut sm),
            splitmix(&mut sm),
            splitmix(&mut sm),
        ];
        Rng { s }
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// A number in `0..n`. Returns 0 when `n` is 0.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        // Multiply-shift; the bias is far below anything a test can see.
        ((self.next_u64() as u128 * n as u128) >> 64) as u64
    }

    /// A number in `lo..=hi`, for any bounds, the whole of `u64` included.
    /// Bounds the wrong way round (`lo > hi`) give `lo` and draw nothing.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if lo > hi {
            return lo;
        }
        match (hi - lo).checked_add(1) {
            Some(span) => lo + self.below(span),
            // The span is 2^64, so every draw is in bounds (and `lo` is 0).
            None => self.next_u64(),
        }
    }

    /// True `num` times out of `den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    /// Fills `buf` with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    /// A generator split off from this one, for a part of a simulation that
    /// should not disturb the main sequence.
    pub fn fork(&mut self) -> Rng {
        Rng::new(self.next_u64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_sequence() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        let mut c = Rng::new(43);
        let xs: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        let ys: Vec<u64> = (0..16).map(|_| b.next_u64()).collect();
        let zs: Vec<u64> = (0..16).map(|_| c.next_u64()).collect();
        assert_eq!(xs, ys);
        assert_ne!(xs, zs);
    }

    #[test]
    fn below_and_range_stay_in_bounds() {
        let mut r = Rng::new(7);
        assert_eq!(r.below(0), 0);
        let mut seen = [false; 10];
        for _ in 0..10_000 {
            let v = r.below(10);
            assert!(v < 10);
            seen[v as usize] = true;
            let w = r.range(5, 8);
            assert!((5..=8).contains(&w));
        }
        assert!(seen.iter().all(|s| *s));
        assert!(!r.chance(0, 10));
        assert!(r.chance(10, 10));
    }

    #[test]
    fn fill_covers_odd_lengths() {
        let mut r = Rng::new(1);
        let mut buf = [0u8; 13];
        r.fill(&mut buf);
        assert!(buf.iter().any(|b| *b != 0));
    }

    #[test]
    fn range_covers_the_whole_of_u64() {
        let mut r = Rng::new(9);
        let mut high = false;
        for _ in 0..64 {
            let v = r.range(0, u64::MAX);
            high |= v > u64::MAX / 2;
            let w = r.range(5, u64::MAX);
            assert!(w >= 5);
            assert_eq!(r.range(u64::MAX, u64::MAX), u64::MAX);
            assert_eq!(r.range(0, 0), 0);
        }
        assert!(high, "the upper half of the range is reached");
    }

    #[test]
    fn range_with_bounds_the_wrong_way_round_gives_the_lower_bound() {
        let mut r = Rng::new(9);
        let mut same = Rng::new(9);
        assert_eq!(r.range(8, 3), 8);
        assert_eq!(r.next_u64(), same.next_u64(), "no number was drawn");
    }

    #[test]
    fn range_draws_the_values_it_drew_before_the_ends_were_made_total() {
        let bounds = [
            (1, 6),
            (0, 999),
            (10, 1_000_000_007),
            (3, 3),
            (0, u64::MAX - 1),
            (7, 1 << 63),
        ];
        let mut r = Rng::new(2024);
        let mut fold = 0xcbf2_9ce4_8422_2325u64;
        let mut first = Vec::new();
        for i in 0..300 {
            let (lo, hi) = bounds[i % bounds.len()];
            let v = r.range(lo, hi);
            if i < 6 {
                first.push(v);
            }
            fold = (fold ^ v).wrapping_mul(0x0000_0100_0000_01b3);
        }
        assert_eq!(
            first,
            vec![
                1,
                782,
                72_054_949,
                3,
                14_271_330_741_670_775_462,
                2_258_546_705_306_200_704
            ]
        );
        assert_eq!(fold, 0x56c5_090a_cb64_8dc5);
    }
}
