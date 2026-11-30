//! Identifiers, positions and time.

use std::fmt;

/// Monotonic time in nanoseconds since the runtime started.
///
/// It is passed in to every state machine. No state machine reads a clock.
pub type Nanos = u64;

/// Wall-clock time in nanoseconds since the Unix epoch, as stamped on a log
/// record when its command was decided.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

/// Index of a partition. A partition is the unit of ordering and has exactly
/// one writer.
pub type PartitionId = u32;

/// Position of a record in one partition's log.
///
/// The first record is 1. Zero means "nothing yet".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(pub u64);

impl Lsn {
    /// The position before the first record.
    pub const ZERO: Lsn = Lsn(0);

    /// The position after this one.
    #[inline]
    pub fn next(self) -> Lsn {
        Lsn(self.0 + 1)
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A point in the whole log: a partition and a position in it.
///
/// Replies carry one, and a later read can ask to wait for it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Position {
    /// The partition.
    pub partition: PartitionId,
    /// The position in that partition's log.
    pub lsn: Lsn,
}

/// A client-chosen key that makes a command safe to repeat.
///
/// The engine remembers recent keys with their replies. A repeat gets the
/// stored reply and writes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdemKey(pub u128);

/// A stable 64-bit hash of a routing key (FNV-1a followed by a finalizer).
///
/// This function is part of the on-disk contract. It decides which partition
/// owns a key, so it must never change for a log that already has data.
#[inline]
pub fn hash64(key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

/// The partition that owns `key` when there are `partitions` partitions.
#[inline]
pub fn partition_of(key: &[u8], partitions: u32) -> PartitionId {
    debug_assert!(partitions > 0);
    (hash64(key) % partitions as u64) as PartitionId
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable() {
        // These values are part of the on-disk contract.
        assert_eq!(hash64(b""), 0xefd01f60ba992926);
        assert_eq!(hash64(b"account-1"), 0x4ea96e947d43b847);
        assert_ne!(hash64(b"account-1"), hash64(b"account-2"));
    }

    #[test]
    fn partitions_are_in_range_and_spread() {
        let mut seen = [0u32; 8];
        for i in 0..8000u32 {
            let p = partition_of(format!("key-{i}").as_bytes(), 8);
            seen[p as usize] += 1;
        }
        assert!(seen.iter().all(|&n| n > 700), "uneven spread: {seen:?}");
    }
}
