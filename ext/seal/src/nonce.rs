//! Nonces: the numbers that must never be used twice with one key.
//!
//! Both ciphers take a 96-bit nonce with every item they seal, and both
//! fail badly if one key ever seals two items with the same nonce: the two
//! plaintexts can be compared with each other and forgeries become
//! possible. Everything this crate seals therefore takes its nonce from a
//! [`NonceSource`], whose one promise is that it never returns the same
//! nonce twice.
//!
//! # Why [`CounterNonces`] does not repeat
//!
//! [`CounterNonces`] is built from twelve random bytes, the seed, drawn from
//! the operating system once each time the process starts:
//! [`seeded_by_os`](CounterNonces::seeded_by_os) draws them. A test that
//! must give the same nonces each time hands a seed or RNG to `Sealed::new`,
//! `Sealed::seeded_by`, or `CounterNonces::seeded_by`, which are built only
//! for tests: those of this crate, and with the `testing` feature those of
//! others. The first four bytes
//! of the seed are a prefix that stays the same for the life of the source.
//! The last eight are where a 64-bit counter starts. Each nonce is the prefix
//! followed by the counter, big-endian, and the counter then goes up by one,
//! wrapping from its largest value to zero.
//!
//! * **Within one source** no nonce repeats: the source counts the nonces
//!   it has given in an atomic 64-bit number, each call takes the next
//!   number, and the source stops for good after `2^64 - 1` nonces, before
//!   the counter could come round to where it started.
//! * **Between two sources** with different seeds, which is the case for
//!   two starts of one process and for two processes sharing a key, a nonce
//!   repeats only if the prefixes are equal and the two runs of counter
//!   values overlap. For seeds drawn at random the chance is about
//!   `(a + b) / 2^96`, where `a` and `b` are the numbers of nonces the two
//!   sources gave. Over `r` starts that each give `n` nonces under one key,
//!   the chance of any repeat is about `r * r * n / 2^96`: ten thousand
//!   starts that each seal a thousand million items come to about one
//!   chance in a million million. Changing to a new key starts the sum
//!   again, because a repeat only matters under one key.
//!
//! # The limits of that argument
//!
//! * The seed must be fresh random bytes at every start, as
//!   [`seeded_by_os`](CounterNonces::seeded_by_os) gives. A seed that is
//!   fixed, derived from the time or a process id, or restored from a
//!   saved configuration repeats nonces from the first item on.
//! * A copy of a running process, such as a restored memory image of a
//!   virtual machine, carries the seed and the count with it, and the copy
//!   and the original then give the same nonces. Start a new process
//!   instead.
//! * One source must serve everything that seals under a key in a process.
//!   Two sources are safe together only if their seeds were drawn
//!   separately; two built from the same seed give the same nonces. Several
//!   [`Sealed`](crate::Sealed) applications can share one source through
//!   an [`Arc`].
//! * The count is kept in memory only. Nothing here survives a restart, and
//!   nothing needs to: the next start has a new seed.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_base::{Entropy, OsEntropy};

/// The length of a nonce, in bytes.
pub const NONCE_LEN: usize = 12;

/// A source of nonces that never gives the same one twice.
///
/// An implementation must return a different value from every call for as
/// long as any key it is used with is in use, across threads and across
/// restarts of the process. See the [module documentation](self) for how
/// [`CounterNonces`] does it.
pub trait NonceSource: Send + Sync + 'static {
    /// The next nonce, or `None` if the source can give no more without
    /// repeating itself. Once it has returned `None` it must keep doing so.
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]>;
}

impl<N: NonceSource + ?Sized> NonceSource for Arc<N> {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        (**self).next_nonce()
    }
}

/// The provided [`NonceSource`]: a random starting point, the seed, and a
/// counter.
///
/// See the [module documentation](self) for why it does not repeat and for
/// what the caller must do to keep it so.
#[derive(Debug)]
pub struct CounterNonces {
    prefix: [u8; 4],
    start: u64,
    issued: AtomicU64,
}

impl CounterNonces {
    /// A source that starts at `seed`: twelve bytes drawn from the
    /// operating system's random number generator, drawn again every time
    /// the process starts and used for one source only, or nonces repeat
    /// under one key. Outside this crate a source is made by
    /// [`seeded_by_os`](CounterNonces::seeded_by_os), which does all of
    /// that, so that no program can give a seed of its own by mistake; a
    /// test that must repeat gives one to `Sealed::new`, which is built only
    /// for tests.
    pub(crate) fn new(seed: [u8; NONCE_LEN]) -> CounterNonces {
        let [p0, p1, p2, p3, start @ ..] = seed;
        CounterNonces {
            prefix: [p0, p1, p2, p3],
            start: u64::from_be_bytes(start),
            issued: AtomicU64::new(0),
        }
    }

    /// A source that starts at twelve bytes drawn from `entropy`.
    ///
    /// Built only under `cfg(test)` or the `testing` feature so production
    /// callers cannot pass a weak or fixed entropy source by mistake. Use
    /// [`CounterNonces::seeded_by_os`] in production. Deterministic tests pass
    /// `zr_base::SimRng` so sealed outputs repeat bit-for-bit for a given
    /// seed without calling the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// [`SeedError`] if `entropy` fails to produce twelve random bytes.
    #[cfg(any(test, feature = "testing"))]
    pub fn seeded_by(entropy: &dyn Entropy) -> Result<CounterNonces, SeedError> {
        CounterNonces::seed_from(entropy)
    }

    fn seed_from(entropy: &dyn Entropy) -> Result<CounterNonces, SeedError> {
        let mut seed = [0u8; NONCE_LEN];
        entropy.fill_bytes(&mut seed).map_err(|_| SeedError)?;
        Ok(CounterNonces::new(seed))
    }

    /// A source that starts at twelve bytes drawn from the operating
    /// system's random number generator. Make one each time the process
    /// starts.
    ///
    /// # Errors
    ///
    /// [`SeedError`] if the generator cannot be read.
    pub fn seeded_by_os() -> Result<CounterNonces, SeedError> {
        CounterNonces::seed_from(&OsEntropy::new())
    }

    /// The number of nonces given so far.
    pub fn issued(&self) -> u64 {
        self.issued.load(Ordering::Relaxed)
    }
}

/// The operating system's random number generator could not be read, so no
/// seed was drawn.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SeedError;

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system's random number generator could not be read")
    }
}

impl std::error::Error for SeedError {}

impl NonceSource for CounterNonces {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        // Each number is taken by exactly one caller, whatever the threads
        // do: the exchange succeeds only for the caller that saw the count
        // it replaces. Once the count is at its largest value no caller
        // gets a number again.
        let mut issued = self.issued.load(Ordering::Relaxed);
        let number = loop {
            let next = issued.checked_add(1)?;
            match self.issued.compare_exchange_weak(
                issued,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break issued,
                Err(current) => issued = current,
            }
        };
        let counter = self.start.wrapping_add(number);
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.prefix);
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        Some(nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source that has already given `issued` nonces.
    fn after(seed: [u8; NONCE_LEN], issued: u64) -> CounterNonces {
        let source = CounterNonces::new(seed);
        source.issued.store(issued, Ordering::Relaxed);
        source
    }

    #[test]
    fn nonces_are_the_prefix_and_a_rising_counter() {
        let source = CounterNonces::new([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0xFE]);
        assert_eq!(
            source.next_nonce(),
            Some([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0xFE])
        );
        assert_eq!(
            source.next_nonce(),
            Some([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0xFF])
        );
        assert_eq!(
            source.next_nonce(),
            Some([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 1, 0x00])
        );
        assert_eq!(source.issued(), 3);
    }

    #[test]
    fn the_counter_wraps_without_touching_the_prefix() {
        let source =
            CounterNonces::new([9, 9, 9, 9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            source.next_nonce(),
            Some([9, 9, 9, 9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(
            source.next_nonce(),
            Some([9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            source.next_nonce(),
            Some([9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 1])
        );
    }

    #[test]
    fn the_source_stops_before_it_could_repeat() {
        let seed = [7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 5];
        let first = CounterNonces::new(seed).next_nonce().unwrap();

        assert_eq!(&first[4..], &5u64.to_be_bytes());

        // The last two nonces the source gives. The counter has wrapped and
        // stops short of 5, where it started.
        let source = after(seed, u64::MAX - 2);
        let a = source.next_nonce().unwrap();
        let b = source.next_nonce().unwrap();
        assert_eq!(&a[4..], &2u64.to_be_bytes());
        assert_eq!(&b[4..], &3u64.to_be_bytes());
        assert_eq!(source.next_nonce(), None);
        assert_eq!(source.next_nonce(), None);
        assert_eq!(source.issued(), u64::MAX);
    }

    #[test]
    fn a_long_run_never_repeats() {
        let source = CounterNonces::new([0xAB; NONCE_LEN]);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100_000 {
            assert!(seen.insert(source.next_nonce().unwrap()));
        }
    }

    #[test]
    fn holders_of_one_source_never_get_the_same_nonce() {
        let source = Arc::new(CounterNonces::new([0x5C; NONCE_LEN]));
        let holders: Vec<Arc<CounterNonces>> = (0..8).map(|_| Arc::clone(&source)).collect();
        let per_holder = 20_000;
        let mut all = Vec::new();
        // The holders take turns, each asking the one source it shares.
        for _ in 0..per_holder {
            for holder in &holders {
                all.push(holder.next_nonce().unwrap());
            }
        }
        let total = all.len();
        assert_eq!(total, 8 * per_holder);
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), total);
        assert_eq!(source.issued(), total as u64);
    }

    #[test]
    fn sources_with_different_seeds_start_apart() {
        let a = CounterNonces::new([1; NONCE_LEN]);
        let b = CounterNonces::new([2; NONCE_LEN]);
        assert_ne!(a.next_nonce(), b.next_nonce());
    }

    #[test]
    fn sources_seeded_by_the_system_start_apart() {
        let a = CounterNonces::seeded_by_os().unwrap();
        let b = CounterNonces::seeded_by_os().unwrap();
        let (first_a, first_b) = (a.next_nonce().unwrap(), b.next_nonce().unwrap());
        assert_ne!(first_a, first_b);
        assert_ne!(first_a, [0; NONCE_LEN]);
        // Each goes on counting from its own seed.
        assert_eq!(a.issued(), 1);
        assert_ne!(a.next_nonce(), Some(first_a));
    }

    #[test]
    fn a_shared_source_counts_once() {
        let shared = Arc::new(CounterNonces::new([3; NONCE_LEN]));
        let other = Arc::clone(&shared);
        let a = shared.next_nonce().unwrap();
        let b = other.next_nonce().unwrap();
        assert_ne!(a, b);
        assert_eq!(shared.issued(), 2);
        let dynamic: Arc<dyn NonceSource> = shared;
        assert_ne!(dynamic.next_nonce(), Some(b));
    }
}
