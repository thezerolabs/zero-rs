//! The CRC-32C of two runs of bytes put together, worked out from the
//! CRC-32C of each.
//!
//! Appending a zero bit to what a CRC-32C covers changes the checksum by a
//! fixed linear map of its 32 bits, so appending a run of zero bytes does
//! too, and the map for a run of any length comes from the map for one bit
//! by repeated squaring. The checksum of `a` followed by `b` is then the
//! checksum of `a` taken through the map for a run as long as `b`, combined
//! by exclusive or with the checksum of `b`.

/// The polynomial of CRC-32C, its bits in the order the checksum keeps
/// them.
const POLY: u32 = 0x82f6_3b78;

/// A linear map of the 32 bits of a checksum: the word at `n` is what the
/// bit `n` alone is taken to.
type Map = [u32; 32];

fn apply(map: &Map, mut bits: u32) -> u32 {
    let mut sum = 0;
    let mut n = 0;
    while bits != 0 {
        if bits & 1 != 0 {
            sum ^= map[n];
        }
        bits >>= 1;
        n += 1;
    }
    sum
}

/// The map that is `second` and then `first`.
fn after(first: &Map, second: &Map) -> Map {
    let mut out = [0u32; 32];
    for (to, bit) in out.iter_mut().zip(second) {
        *to = apply(first, *bit);
    }
    out
}

/// What appending a run of zero bytes does to a CRC-32C.
pub(crate) struct Zeros(Map);

impl Zeros {
    /// For a run of `len` zero bytes.
    pub(crate) fn of(len: u64) -> Zeros {
        // One zero bit: the lowest bit falls off and brings in the
        // polynomial, and every other bit moves down one place.
        let mut power: Map = [0; 32];
        power[0] = POLY;
        for (n, to) in power.iter_mut().enumerate().skip(1) {
            *to = 1 << (n - 1);
        }
        // Two bits, four, eight: one byte.
        for _ in 0..3 {
            power = after(&power, &power);
        }
        let mut map: Map = [0; 32];
        for (n, to) in map.iter_mut().enumerate() {
            *to = 1 << n;
        }
        let mut left = len;
        while left != 0 {
            if left & 1 != 0 {
                map = after(&power, &map);
            }
            left >>= 1;
            if left != 0 {
                power = after(&power, &power);
            }
        }
        Zeros(map)
    }

    /// The CRC-32C of `a` followed by `b`, where `first` is the CRC-32C of
    /// `a`, `second` is that of `b`, and `b` is as long as the run.
    pub(crate) fn join(&self, first: u32, second: u32) -> u32 {
        apply(&self.0, first) ^ second
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;
    use zr_base::crc::crc32c_append;
    use zr_base::crc32c;

    #[test]
    fn the_checksum_of_two_runs_is_worked_out_from_the_checksum_of_each() {
        let mut bytes = vec![0u8; 200_000];
        Rng::new(77).fill(&mut bytes);
        let lengths = [
            0usize, 1, 2, 7, 8, 12, 255, 256, 4096, 65_535, 65_536, 65_537, 131_072,
        ];
        for first in [0usize, 1, 12, 13, 1000, 65_536] {
            for second in lengths {
                let (a, rest) = bytes.split_at(first);
                let b = &rest[..second];
                let joined = Zeros::of(second as u64).join(crc32c(a), crc32c(b));
                assert_eq!(
                    joined,
                    crc32c_append(crc32c(a), b),
                    "{first} bytes followed by {second}"
                );
                assert_eq!(joined, crc32c(&bytes[..first + second]));
            }
        }
    }

    #[test]
    fn a_run_of_no_bytes_changes_nothing() {
        let none = Zeros::of(0);
        for crc in [0u32, 1, 0xdead_beef, u32::MAX] {
            assert_eq!(none.join(crc, crc32c(b"")), crc);
        }
    }

    #[test]
    fn the_map_for_a_run_is_the_map_for_its_parts_one_after_the_other() {
        let whole = Zeros::of(65_536 + 1234);
        let (first, second) = (Zeros::of(65_536), Zeros::of(1234));
        for crc in [1u32, 0x8000_0000, 0x1234_5678, u32::MAX] {
            assert_eq!(
                whole.join(crc, 0),
                second.join(first.join(crc, 0), 0),
                "{crc:#x}"
            );
        }
    }
}
