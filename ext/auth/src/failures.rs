//! The count of failed credentials: a token bucket for each source.
//!
//! A source is the host a connection comes from: all of an IPv4 address, or
//! the first 64 bits of an IPv6 address, since one host can take any number
//! of addresses within its /64. An IPv4 address written as IPv6 counts as
//! IPv4. The port is not part of it.
//!
//! # The arithmetic
//!
//! A source may fail `burst` times at once, and gets one failure back every
//! `1 / per_second` seconds. The count is a token bucket that holds up to
//! `burst` tokens and starts full; every failed credential takes one token,
//! and a source whose bucket holds less than one whole token has its next
//! credential turned away unread. Levels are kept as whole numbers of a
//! billionth of a token and the refill is worked out in 128 bits, so nothing
//! is lost to rounding and no gap between messages can overflow.
//!
//! # The table
//!
//! Only a source that has failed has a place in the table, so a source that
//! never fails costs nothing and is never turned away. The table is made
//! once, when the first failure is counted, with room for every source it
//! may hold; after that, counting and looking up allocate nothing.
//!
//! Sources are found through a tree that branches on one bit of the source
//! at each fork, the highest bit first. Its depth is at most the 65 bits a
//! source has, whatever addresses are sent from, so no choice of addresses
//! makes a lookup slow, and it needs no hash and no secret.

use std::net::IpAddr;

use zr_core::Nanos;

/// The number of sources a [`TokenAuth`](crate::TokenAuth) counts failed
/// credentials for unless told otherwise.
pub const DEFAULT_MAX_SOURCES: usize = 16_384;

/// The most sources a [`TokenAuth`](crate::TokenAuth) can be told to count
/// failed credentials for.
pub const MAX_SOURCES: usize = 1 << 20;

/// The failed credentials a [`TokenAuth`](crate::TokenAuth) lets one source
/// present unless told otherwise: 100 at once, and 10 a second after that.
pub const DEFAULT_FAILURE_LIMIT: FailureLimit = FailureLimit::new(10, 100);

/// One token, in the unit bucket levels are kept in.
const TOKEN: u64 = 1_000_000_000;

const NANOS_PER_MILLI: u64 = 1_000_000;

/// Marks a place in the tree that holds an entry, not a fork.
const LEAF: u32 = 1 << 31;

/// Stands for "nothing": the root of an empty tree, and no spare fork.
const NIL: u32 = u32::MAX;

/// How many entries are looked at for one whose source has all its failures
/// back, when a new source needs a place in a full table.
const LOOK_AT: usize = 8;

/// How many failed credentials one source may present.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FailureLimit {
    /// Failures a source gets back each second: the rate at which it may go
    /// on failing for ever. Zero means it gets none back.
    pub per_second: u32,
    /// The most failures a source may have in hand: how many credentials in
    /// a row may fail after a quiet spell. Zero means no credential is ever
    /// read.
    pub burst: u32,
}

impl FailureLimit {
    /// A limit of `per_second` failed credentials a second with bursts of up
    /// to `burst`.
    pub const fn new(per_second: u32, burst: u32) -> FailureLimit {
        FailureLimit { per_second, burst }
    }

    /// The level of a full bucket.
    const fn capacity(self) -> u64 {
        self.burst as u64 * TOKEN
    }

    /// The whole milliseconds, rounded up, until a bucket that is `deficit`
    /// short of a token has one. Zero if that never happens.
    fn wait_ms(self, deficit: u64) -> u32 {
        if self.per_second == 0 || self.burst == 0 {
            return 0;
        }
        let nanos = deficit.div_ceil(self.per_second as u64);
        let millis = nanos.div_ceil(NANOS_PER_MILLI).max(1);
        u32::try_from(millis).unwrap_or(u32::MAX)
    }
}

/// The host a connection comes from. Bit 64 says whether it is an IPv6
/// host, and the 64 bits below it are the address bits that name it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Source(u128);

impl Source {
    /// The source that `ip` belongs to.
    pub(crate) fn of(ip: IpAddr) -> Source {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Source(u32::from(ip) as u128),
            IpAddr::V6(ip) => {
                let octets = ip.octets();
                let mut network = [0u8; 8];
                network.copy_from_slice(&octets[..8]);
                Source((1 << 64) | u64::from_be_bytes(network) as u128)
            }
        }
    }

    /// Which way this source goes at a fork that looks at `bit`.
    fn side(self, bit: u8) -> usize {
        ((self.0 >> bit) & 1) as usize
    }
}

/// What is kept for a source that has failed.
#[derive(Copy, Clone, Debug)]
struct Entry {
    source: Source,
    /// Billionths of a token.
    level: u64,
    /// The latest time a failure of this source was counted.
    seen: Nanos,
}

impl Entry {
    /// The level at `now`, with what came back since the last failure and
    /// never more than a full bucket. A clock that goes backwards adds
    /// nothing.
    fn level_at(&self, limit: FailureLimit, now: Nanos) -> u64 {
        let elapsed = now.saturating_sub(self.seen);
        let refilled = self.level as u128 + elapsed as u128 * limit.per_second as u128;
        let capacity = limit.capacity();
        if refilled >= capacity as u128 {
            capacity
        } else {
            refilled as u64
        }
    }
}

/// A place in the tree where sources part ways: those whose bit `bit` is
/// zero are below `child[0]`, the others below `child[1]`. A child is the
/// index of another fork, which looks at a lower bit, or [`LEAF`] and the
/// index of an entry.
#[derive(Copy, Clone, Debug)]
struct Fork {
    bit: u8,
    child: [u32; 2],
}

/// The failed credentials of each source, for a bounded number of sources.
#[derive(Clone, Debug)]
pub(crate) struct Failures {
    /// `None` if failures are not counted.
    limit: Option<FailureLimit>,
    max: usize,
    entries: Vec<Entry>,
    /// The tree the entries are found through. A tree of `n` entries has
    /// `n - 1` forks.
    forks: Vec<Fork>,
    /// The top of the tree: a fork, an entry marked [`LEAF`], or [`NIL`].
    root: u32,
    /// A fork that is not part of the tree and may be used again, or
    /// [`NIL`].
    spare: u32,
    /// The entry looked at next when a new source needs a place in a full
    /// table.
    hand: u32,
}

impl Failures {
    /// An empty table that holds `limit` against each of up to `max`
    /// sources, where `max` is brought into the range 1 to [`MAX_SOURCES`].
    pub(crate) fn new(limit: Option<FailureLimit>, max: usize) -> Failures {
        Failures {
            limit,
            max: max.clamp(1, MAX_SOURCES),
            entries: Vec::new(),
            forks: Vec::new(),
            root: NIL,
            spare: NIL,
            hand: 0,
        }
    }

    /// The limit held against each source, if failures are counted.
    pub(crate) fn limit(&self) -> Option<FailureLimit> {
        self.limit
    }

    /// The most sources held at once.
    pub(crate) fn max(&self) -> usize {
        self.max
    }

    /// The number of sources held right now.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether a credential from `source` is to be turned away unread at
    /// `now`. `Some` holds the hint for the sender: the milliseconds until
    /// the source has a failure in hand again, or zero if it never will.
    ///
    /// A source the table does not hold has every failure in hand. Nothing
    /// is changed by asking.
    pub(crate) fn turned_away(&self, source: Source, now: Nanos) -> Option<u32> {
        let limit = self.limit?;
        if limit.burst == 0 {
            return Some(0);
        }
        let entry = &self.entries[self.find(source)? as usize];
        let level = entry.level_at(limit, now);
        if level >= TOKEN {
            None
        } else {
            Some(limit.wait_ms(TOKEN - level))
        }
    }

    /// Counts one failed credential from `source` at `now`.
    ///
    /// A source that is new to a full table takes the place of a source that
    /// has every failure back, as [`Failures::reclaim`] finds one. If it
    /// finds none, the failure is not counted.
    pub(crate) fn count(&mut self, source: Source, now: Nanos) {
        let Some(limit) = self.limit else {
            return;
        };
        if let Some(at) = self.find(source) {
            let entry = &mut self.entries[at as usize];
            entry.level = entry.level_at(limit, now).saturating_sub(TOKEN);
            entry.seen = entry.seen.max(now);
            return;
        }
        let entry = Entry {
            source,
            level: limit.capacity().saturating_sub(TOKEN),
            seen: now,
        };
        if self.entries.len() < self.max {
            if self.entries.capacity() < self.max {
                // The one allocation: room for every entry and every fork
                // the table may ever hold.
                self.entries.reserve_exact(self.max - self.entries.len());
                self.forks
                    .reserve_exact((self.max - 1).saturating_sub(self.forks.len()));
            }
            self.entries.push(entry);
            self.link((self.entries.len() - 1) as u32);
        } else if let Some(at) = self.reclaim(limit, now) {
            self.unlink(at);
            self.entries[at as usize] = entry;
            self.link(at);
        }
    }

    /// Finds an entry whose source has every failure back. Such an entry
    /// says nothing that a source without one is not also taken to have, so
    /// giving it up lets nobody off anything. Up to [`LOOK_AT`] entries are
    /// looked at, going round the table from where the last search stopped,
    /// so that the next search looks at others.
    fn reclaim(&mut self, limit: FailureLimit, now: Nanos) -> Option<u32> {
        for _ in 0..self.entries.len().min(LOOK_AT) {
            let at = self.hand;
            self.hand = (at + 1) % self.entries.len() as u32;
            if self.entries[at as usize].level_at(limit, now) == limit.capacity() {
                return Some(at);
            }
        }
        None
    }

    /// Where the entry for `source` is, if there is one.
    fn find(&self, source: Source) -> Option<u32> {
        if self.root == NIL {
            return None;
        }
        let at = self.nearest(source);
        (self.entries[at as usize].source == source).then_some(at)
    }

    /// The entry the forks lead to for `source`. It is the entry for
    /// `source` if there is one; otherwise it agrees with `source` in every
    /// bit above the highest one in which any entry differs from it. The
    /// tree must not be empty.
    fn nearest(&self, source: Source) -> u32 {
        let mut at = self.root;
        while at & LEAF == 0 {
            let fork = &self.forks[at as usize];
            at = fork.child[source.side(fork.bit)];
        }
        at & !LEAF
    }

    /// Puts the entry at `at`, whose source is not in the tree, into the
    /// tree.
    fn link(&mut self, at: u32) {
        let source = self.entries[at as usize].source;
        if self.root == NIL {
            self.root = at | LEAF;
            return;
        }
        // The new fork looks at the highest bit in which the source differs
        // from the entry nearest to it, and goes where the forks above it
        // look at higher bits and whatever is below it looks at lower ones.
        let near = self.entries[self.nearest(source) as usize].source;
        let bit = (127 - (source.0 ^ near.0).leading_zeros()) as u8;
        let mut above = None;
        let mut below = self.root;
        while below & LEAF == 0 && self.forks[below as usize].bit > bit {
            let fork = &self.forks[below as usize];
            let side = source.side(fork.bit);
            above = Some((below, side));
            below = fork.child[side];
        }
        let mut child = [below; 2];
        child[source.side(bit)] = at | LEAF;
        let fork = Fork { bit, child };
        let fork = if self.spare == NIL {
            self.forks.push(fork);
            (self.forks.len() - 1) as u32
        } else {
            let spare = std::mem::replace(&mut self.spare, NIL);
            self.forks[spare as usize] = fork;
            spare
        };
        match above {
            None => self.root = fork,
            Some((parent, side)) => self.forks[parent as usize].child[side] = fork,
        }
    }

    /// Takes the entry at `at` out of the tree. The fork above it goes with
    /// it and is kept as the spare, and what hung beside the entry takes the
    /// fork's place.
    fn unlink(&mut self, at: u32) {
        let source = self.entries[at as usize].source;
        let mut above = None;
        let mut parent = None;
        let mut below = self.root;
        while below & LEAF == 0 {
            let fork = &self.forks[below as usize];
            let side = source.side(fork.bit);
            above = parent;
            parent = Some((below, side));
            below = fork.child[side];
        }
        debug_assert_eq!(below, at | LEAF);
        let Some((fork, side)) = parent else {
            self.root = NIL;
            return;
        };
        let beside = self.forks[fork as usize].child[1 - side];
        match above {
            None => self.root = beside,
            Some((up, side)) => self.forks[up as usize].child[side] = beside,
        }
        debug_assert_eq!(self.spare, NIL);
        self.spare = fork;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use zr_base::Rng;

    use super::*;

    const SECOND: u64 = 1_000_000_000;
    const MILLI: u64 = 1_000_000;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Source {
        Source::of(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
    }

    fn table(per_second: u32, burst: u32, max: usize) -> Failures {
        Failures::new(Some(FailureLimit::new(per_second, burst)), max)
    }

    /// Counts failures of `source` at `now` until it is turned away;
    /// returns how many were counted and the hint.
    fn drain(failures: &mut Failures, source: Source, now: Nanos) -> (u64, u32) {
        let mut counted = 0;
        loop {
            if let Some(hint) = failures.turned_away(source, now) {
                return (counted, hint);
            }
            failures.count(source, now);
            counted += 1;
        }
    }

    /// Checks the tree: every entry is found where it is, each fork looks
    /// at a lower bit than the one above it, every source below a fork is on
    /// its own side of it, and no fork is left over.
    fn check(failures: &Failures) {
        fn walk(failures: &Failures, at: u32, above: Option<u8>, seen: &mut Vec<u32>) -> usize {
            if at & LEAF != 0 {
                seen.push(at & !LEAF);
                return 0;
            }
            let fork = failures.forks[at as usize];
            assert!(above.is_none_or(|above| fork.bit < above));
            let mut forks = 1;
            for (side, &child) in fork.child.iter().enumerate() {
                let from = seen.len();
                forks += walk(failures, child, Some(fork.bit), seen);
                assert!(seen.len() > from);
                for &entry in &seen[from..] {
                    assert_eq!(failures.entries[entry as usize].source.side(fork.bit), side);
                }
            }
            forks
        }
        let mut seen = Vec::new();
        let forks = match failures.root {
            NIL => 0,
            root => walk(failures, root, None, &mut seen),
        };
        seen.sort_unstable();
        let all: Vec<u32> = (0..failures.entries.len() as u32).collect();
        assert_eq!(seen, all);
        assert_eq!(forks, failures.entries.len().saturating_sub(1));
        let spare = usize::from(failures.spare != NIL);
        assert_eq!(failures.forks.len(), forks + spare);
        for (at, entry) in failures.entries.iter().enumerate() {
            assert_eq!(failures.find(entry.source), Some(at as u32));
        }
        assert!(failures.entries.len() <= failures.max);
    }

    #[test]
    fn a_source_takes_forty_four_bytes() {
        assert_eq!(size_of::<Entry>() + size_of::<Fork>(), 44);
    }

    #[test]
    fn a_source_is_the_host_part_of_an_address() {
        let of = |text: &str| Source::of(text.parse().unwrap());
        assert_eq!(of("192.0.2.1"), v4(192, 0, 2, 1));
        assert_ne!(of("192.0.2.1"), of("192.0.2.2"));
        // An IPv4 address seen through an IPv6 socket is the same host.
        assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
        // The addresses of one IPv6 /64 are one host.
        assert_eq!(of("2001:db8:0:1::1"), of("2001:db8:0:1:ffff::2"));
        assert_ne!(of("2001:db8:0:1::1"), of("2001:db8:0:2::1"));
        // An IPv6 network is never taken for an IPv4 address with the same
        // bits.
        assert_ne!(of("0:0:c000:201::"), of("192.0.2.1"));
        assert_ne!(
            Source::of(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            Source::of(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
    }

    #[test]
    fn a_source_may_fail_a_burst_and_is_then_turned_away() {
        let mut failures = table(10, 5, 4);
        let a = v4(192, 0, 2, 1);
        assert_eq!(failures.turned_away(a, 0), None);
        assert_eq!(failures.len(), 0);
        assert_eq!(drain(&mut failures, a, 0), (5, 100));
        assert_eq!(failures.len(), 1);
        // Another source is not held back by it.
        assert_eq!(failures.turned_away(v4(192, 0, 2, 2), 0), None);
    }

    #[test]
    fn failures_come_back_at_the_rate() {
        let mut failures = table(10, 5, 4);
        let a = v4(192, 0, 2, 1);
        drain(&mut failures, a, 0);
        // One every 100 ms.
        assert_eq!(failures.turned_away(a, 99 * MILLI), Some(1));
        assert_eq!(failures.turned_away(a, 100 * MILLI - 1), Some(1));
        assert_eq!(failures.turned_away(a, 100 * MILLI), None);
        failures.count(a, 100 * MILLI);
        assert_eq!(failures.turned_away(a, 100 * MILLI), Some(100));
        assert_eq!(failures.turned_away(a, 150 * MILLI), Some(50));
        assert_eq!(drain(&mut failures, a, 350 * MILLI), (2, 50));
        // A quiet spell gives back no more than the burst.
        assert_eq!(drain(&mut failures, a, 3_600 * SECOND), (5, 100));
    }

    #[test]
    fn asking_changes_nothing() {
        let mut failures = table(1, 1, 4);
        let a = v4(192, 0, 2, 1);
        failures.count(a, 0);
        for _ in 0..1_000 {
            assert_eq!(failures.turned_away(a, SECOND / 2), Some(500));
        }
        assert_eq!(failures.entries[0].level, 0);
        assert_eq!(failures.entries[0].seen, 0);
        assert_eq!(failures.turned_away(a, SECOND), None);
    }

    #[test]
    fn waiting_for_the_hint_is_enough_and_one_millisecond_less_is_not() {
        for per_second in [1, 2, 3, 7, 10, 60, 999, 1_000, 1_001, 12_345, 1_000_000] {
            for elapsed in [0, 1, 999, MILLI, 7 * MILLI + 13, 250 * MILLI] {
                let mut failures = table(per_second, 1, 1);
                let a = v4(192, 0, 2, 1);
                failures.count(a, 0);
                let Some(hint) = failures.turned_away(a, elapsed) else {
                    continue;
                };
                assert!(hint >= 1);
                if hint > 1 {
                    let early = elapsed + (hint as u64 - 1) * MILLI;
                    assert!(
                        failures.turned_away(a, early).is_some(),
                        "{per_second}/s after {elapsed} ns: let through before the hint"
                    );
                }
                assert_eq!(
                    failures.turned_away(a, elapsed + hint as u64 * MILLI),
                    None,
                    "{per_second}/s after {elapsed} ns: turned away at the hint {hint}"
                );
            }
        }
    }

    #[test]
    fn a_rate_of_zero_gives_nothing_back_and_no_hint() {
        let mut failures = table(0, 3, 4);
        let a = v4(192, 0, 2, 1);
        assert_eq!(drain(&mut failures, a, 0), (3, 0));
        assert_eq!(failures.turned_away(a, u64::MAX), Some(0));
    }

    #[test]
    fn a_burst_of_zero_turns_every_credential_away_and_holds_no_source() {
        let failures = table(1_000, 0, 4);
        assert_eq!(failures.turned_away(v4(192, 0, 2, 1), 0), Some(0));
        assert_eq!(failures.turned_away(v4(192, 0, 2, 2), u64::MAX), Some(0));
        assert_eq!(failures.len(), 0);
    }

    #[test]
    fn without_a_limit_nothing_is_counted_and_nobody_is_turned_away() {
        let mut failures = Failures::new(None, 4);
        let a = v4(192, 0, 2, 1);
        for _ in 0..1_000 {
            assert_eq!(failures.turned_away(a, 0), None);
            failures.count(a, 0);
        }
        assert_eq!(failures.len(), 0);
        assert_eq!(failures.entries.capacity(), 0);
    }

    #[test]
    fn the_longest_gap_and_the_largest_limit_do_not_overflow() {
        let a = v4(192, 0, 2, 1);
        let mut failures = table(u32::MAX, u32::MAX, 1);
        failures.count(a, 0);
        assert_eq!(failures.entries[0].level, (u32::MAX as u64 - 1) * TOKEN);
        failures.count(a, u64::MAX);
        assert_eq!(failures.entries[0].level, (u32::MAX as u64 - 1) * TOKEN);

        let mut failures = table(u32::MAX, 2, 1);
        assert_eq!(drain(&mut failures, a, 0), (2, 1));
        assert_eq!(drain(&mut failures, a, u64::MAX), (2, 1));

        let mut failures = table(1, 3, 1);
        assert_eq!(drain(&mut failures, a, 5), (3, 1_000));
        assert_eq!(drain(&mut failures, a, u64::MAX), (3, 1_000));
    }

    #[test]
    fn a_clock_that_goes_backwards_adds_nothing() {
        let mut failures = table(10, 1, 1);
        let a = v4(192, 0, 2, 1);
        failures.count(a, 10 * SECOND);
        assert_eq!(failures.turned_away(a, SECOND), Some(100));
        assert_eq!(failures.turned_away(a, 0), Some(100));
        // A failure counted at an earlier time does not move the clock back.
        failures.count(a, 0);
        assert_eq!(failures.entries[0].seen, 10 * SECOND);
        assert_eq!(failures.turned_away(a, 10 * SECOND + 50 * MILLI), Some(50));
        assert_eq!(failures.turned_away(a, 10 * SECOND + 100 * MILLI), None);
    }

    #[test]
    fn the_table_size_is_brought_into_range() {
        assert_eq!(Failures::new(None, 0).max(), 1);
        assert_eq!(Failures::new(None, 7).max(), 7);
        assert_eq!(Failures::new(None, usize::MAX).max(), MAX_SOURCES);
    }

    #[test]
    fn the_table_is_made_once_and_never_grows() {
        let mut failures = table(1, 1, 64);
        assert_eq!(failures.entries.capacity(), 0);
        failures.count(v4(10, 0, 0, 0), 0);
        let (entries, forks) = (failures.entries.capacity(), failures.forks.capacity());
        assert!(entries >= 64 && forks >= 63);
        let (at, tree) = (failures.entries.as_ptr(), failures.forks.as_ptr());
        // Far more sources than places, over a long time, so that places
        // are given up and taken again.
        for step in 1..10_000u64 {
            let source = v4(10, (step >> 16) as u8, (step >> 8) as u8, step as u8);
            failures.count(source, step * 50 * MILLI);
            assert!(failures.len() <= 64);
        }
        assert_eq!(failures.len(), 64);
        assert_eq!(failures.entries.capacity(), entries);
        assert_eq!(failures.forks.capacity(), forks);
        assert_eq!(failures.entries.as_ptr(), at);
        assert_eq!(failures.forks.as_ptr(), tree);
        check(&failures);
    }

    #[test]
    fn a_table_of_one_source_works() {
        let mut failures = table(1, 1, 1);
        let (a, b) = (v4(192, 0, 2, 1), v4(192, 0, 2, 2));
        failures.count(a, 0);
        check(&failures);
        assert_eq!(failures.turned_away(a, 0), Some(1_000));
        // "a" has nothing back yet, so "b" finds no place and goes
        // uncounted.
        failures.count(b, 0);
        assert_eq!(failures.turned_away(b, 0), None);
        assert_eq!(failures.turned_away(a, 0), Some(1_000));
        // A second later "a" has its failure back and "b" takes its place.
        failures.count(b, SECOND);
        check(&failures);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures.turned_away(b, SECOND), Some(1_000));
        assert_eq!(failures.turned_away(a, SECOND), None);
    }

    #[test]
    fn a_place_is_given_up_only_once_its_source_has_every_failure_back() {
        let mut failures = table(1, 2, 2);
        let (a, b, c) = (v4(192, 0, 2, 1), v4(192, 0, 2, 2), v4(192, 0, 2, 3));
        failures.count(a, 0);
        failures.count(a, 0);
        failures.count(b, 0);
        // "a" has both failures back at two seconds and "b" its one at one
        // second. Until then "c" finds no place: it is not counted, and it
        // is not turned away either.
        for _ in 0..10 {
            failures.count(c, SECOND / 2);
            assert_eq!(failures.turned_away(c, SECOND / 2), None);
        }
        assert_eq!(failures.len(), 2);
        // Nothing of "a" or "b" was forgotten.
        assert_eq!(failures.turned_away(a, SECOND / 2), Some(500));
        assert_eq!(failures.turned_away(b, SECOND / 2), None);
        // At one second "b" may go, and "c" is counted from then on.
        assert_eq!(drain(&mut failures, c, SECOND), (2, 1_000));
        assert_eq!(failures.len(), 2);
        assert_eq!(failures.find(b), None);
        assert_eq!(failures.turned_away(a, SECOND), None);
        failures.count(a, SECOND);
        assert_eq!(failures.turned_away(a, SECOND), Some(1_000));
        check(&failures);
    }

    #[test]
    fn the_search_for_a_place_is_bounded_and_moves_on() {
        let mut failures = table(1, 1, 10);
        let source = |i: u8| v4(192, 0, 2, i);
        // Ten sources fail, two of them a second before the others.
        failures.count(source(8), 0);
        failures.count(source(9), 0);
        for i in 0..8 {
            failures.count(source(i), SECOND);
        }
        // The entries are looked at in the order they were made, and the
        // first eight after the two early ones still owe a failure: wherever
        // the hand stands, a search that sees only those finds nothing.
        failures.hand = 2;
        failures.count(source(100), SECOND);
        assert_eq!(failures.find(source(100)), None);
        assert_eq!(failures.hand, 0);
        // The next search starts where that one stopped, and finds an early
        // one at once.
        failures.count(source(100), SECOND);
        assert_eq!(failures.find(source(100)), Some(0));
        assert_eq!(failures.find(source(8)), None);
        assert_eq!(failures.hand, 1);
        assert_eq!(failures.len(), 10);
        check(&failures);
    }

    /// A second, plainer statement of what the table should do, to compare
    /// it with: the levels in a map, and the order the places were made in a
    /// list. These tables hold at most seven sources, so a search for a
    /// place that looks at eight looks at them all.
    struct Model {
        limit: FailureLimit,
        max: usize,
        /// Level and the latest time seen.
        levels: BTreeMap<u128, (u128, u64)>,
        /// The source in each place.
        places: Vec<u128>,
        hand: usize,
    }

    impl Model {
        fn level(&self, source: u128, now: Nanos) -> Option<u128> {
            let (level, seen) = *self.levels.get(&source)?;
            let gained = now.saturating_sub(seen) as u128 * self.limit.per_second as u128;
            Some((level + gained).min(self.limit.burst as u128 * TOKEN as u128))
        }

        fn turned_away(&self, source: u128, now: Nanos) -> Option<u32> {
            if self.limit.burst == 0 {
                return Some(0);
            }
            let level = self.level(source, now)?;
            if level >= TOKEN as u128 {
                return None;
            }
            if self.limit.per_second == 0 {
                return Some(0);
            }
            let per_milli = self.limit.per_second as u128 * MILLI as u128;
            Some((TOKEN as u128 - level).div_ceil(per_milli).max(1) as u32)
        }

        fn count(&mut self, source: u128, now: Nanos) {
            let full = self.limit.burst as u128 * TOKEN as u128;
            if let Some(level) = self.level(source, now) {
                let seen = self.levels[&source].1.max(now);
                self.levels
                    .insert(source, (level.saturating_sub(TOKEN as u128), seen));
                return;
            }
            if self.places.len() < self.max {
                self.places.push(source);
            } else {
                let mut found = None;
                for _ in 0..self.places.len() {
                    let at = self.hand;
                    self.hand = (at + 1) % self.places.len();
                    if self.level(self.places[at], now) == Some(full) {
                        found = Some(at);
                        break;
                    }
                }
                let Some(at) = found else {
                    return;
                };
                self.levels.remove(&self.places[at]);
                self.places[at] = source;
            }
            self.levels
                .insert(source, (full.saturating_sub(TOKEN as u128), now));
        }
    }

    #[test]
    fn the_table_agrees_with_a_plain_model_over_random_traffic() {
        let mut rng = Rng::new(0xFA11_0001);
        for round in 0..300 {
            let limit = FailureLimit::new(rng.below(50) as u32, rng.below(6) as u32);
            let max = rng.range(1, 7) as usize;
            let mut failures = Failures::new(Some(limit), max);
            let mut model = Model {
                limit,
                max,
                levels: BTreeMap::new(),
                places: Vec::new(),
                hand: 0,
            };
            // Ten sources whose bits differ high and low, of both kinds.
            let sources: Vec<Source> = (0..10)
                .map(|i| {
                    let bits = (rng.below(4) << 62) | (rng.below(4) << 30) | i;
                    Source(((rng.below(2) as u128) << 64) | bits as u128)
                })
                .collect();
            let mut now = rng.below(1_000);
            for step in 0..400 {
                let source = sources[rng.below(10) as usize];
                now = match rng.below(20) {
                    // Now and then the clock stands still, leaps, or slips
                    // back.
                    0 => now,
                    1 => now.saturating_add(rng.below(1 << 50)),
                    2 => now.saturating_sub(rng.below(SECOND)),
                    _ => now + rng.below(300 * MILLI),
                };
                let what = format!("round {round} step {step}: {limit:?}, {max} places, at {now}");
                assert_eq!(
                    failures.turned_away(source, now),
                    model.turned_away(source.0, now),
                    "{what}"
                );
                if rng.chance(3, 4) {
                    failures.count(source, now);
                    model.count(source.0, now);
                }
                assert_eq!(failures.len(), model.places.len(), "{what}");
            }
            check(&failures);
            let held: Vec<u128> = failures.entries.iter().map(|e| e.source.0).collect();
            assert_eq!(held, model.places);
        }
    }

    #[test]
    fn the_tree_finds_every_source_whatever_the_addresses() {
        // Sources that share long runs of bits, taken out and put back in
        // every order a full table of them goes through.
        let mut rng = Rng::new(0xFA11_0002);
        for round in 0..50 {
            let max = rng.range(1, 40) as usize;
            let mut failures = table(1_000, 1, max);
            let mut now = 0;
            for _ in 0..600 {
                let bits = match rng.below(4) {
                    // All in one /48, or one IPv4 /24.
                    0 => 0x2001_0db8_0000_0000 | rng.below(64),
                    1 => 0xc000_0200 | rng.below(64),
                    // One bit set, anywhere.
                    2 => 1 << rng.below(64),
                    _ => rng.below(u64::MAX),
                };
                let source = Source(((rng.below(2) as u128) << 64) | bits as u128);
                now += rng.below(3 * MILLI);
                failures.count(source, now);
                if rng.chance(1, 50) {
                    check(&failures);
                }
            }
            check(&failures);
            assert!(failures.len() <= max, "round {round}");
        }
    }

    #[test]
    fn a_tree_as_deep_as_it_can_be_is_still_right() {
        // Each source differs from the one before in one bit lower down, so
        // the forks make one line, 65 long.
        let mut failures = table(1, 1, 128);
        let mut sources = vec![Source(0)];
        for bit in (0..=64).rev() {
            sources.push(Source(1 << bit));
        }
        for &source in &sources {
            failures.count(source, 0);
        }
        check(&failures);
        assert_eq!(failures.len(), 66);
        let mut depth = 0;
        let mut at = failures.root;
        while at & LEAF == 0 {
            depth += 1;
            at = failures.forks[at as usize].child[0];
        }
        assert_eq!(depth, 65);
        for &source in &sources {
            assert_eq!(failures.turned_away(source, 0), Some(1_000));
        }
        assert_eq!(failures.turned_away(Source(3), 0), None);
    }
}
