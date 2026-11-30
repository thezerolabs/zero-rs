//! CRC-32C (Castagnoli), the checksum on everything zero-rs writes to disk.
//!
//! Uses the processor's CRC instructions where it has them (SSE 4.2 on
//! x86-64, the CRC extension on arm64) and a table otherwise. All paths give
//! the same result.

/// The reflected Castagnoli polynomial.
const POLY: u32 = 0x82f6_3b78;

const fn make_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut k = 1;
        while k < 8 {
            let prev = t[k - 1][i];
            t[k][i] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            k += 1;
        }
        i += 1;
    }
    t
}

static TABLES: [[u32; 256]; 8] = make_tables();

fn update_table(mut crc: u32, data: &[u8]) -> u32 {
    let (chunks, rest) = data.as_chunks::<8>();
    for c in chunks {
        let lo = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) ^ crc;
        let hi = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        crc = TABLES[7][(lo & 0xff) as usize]
            ^ TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ TABLES[4][(lo >> 24) as usize]
            ^ TABLES[3][(hi & 0xff) as usize]
            ^ TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ TABLES[0][(hi >> 24) as usize];
    }
    for b in rest {
        crc = (crc >> 8) ^ TABLES[0][((crc ^ *b as u32) & 0xff) as usize];
    }
    crc
}

/// The processor's CRC instructions: SSE 4.2 on x86-64, the CRC extension on
/// arm64.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod hw {
    use super::POLY;

    /// The length of each of the three lanes of a block, by the size of
    /// block. Powers of two, as [`zeros_op`] needs.
    const LONG: usize = 8192;
    const SHORT: usize = 256;
    const TINY: usize = 64;

    /// The product of a 32 by 32 matrix over GF(2), one column per entry,
    /// and a vector.
    const fn gf2_times(mat: &[u32; 32], mut vec: u32) -> u32 {
        let mut sum = 0;
        let mut i = 0;
        while vec != 0 {
            if vec & 1 != 0 {
                sum ^= mat[i];
            }
            vec >>= 1;
            i += 1;
        }
        sum
    }

    const fn gf2_square(mat: &[u32; 32]) -> [u32; 32] {
        let mut square = [0u32; 32];
        let mut n = 0;
        while n < 32 {
            square[n] = gf2_times(mat, mat[n]);
            n += 1;
        }
        square
    }

    /// The operator that feeds `len` zero bytes to a CRC register, built by
    /// squaring the operator for one zero bit. `len` must be a power of two.
    const fn zeros_op(mut len: usize) -> [u32; 32] {
        let mut odd = [0u32; 32];
        odd[0] = POLY;
        let mut n = 1;
        while n < 32 {
            odd[n] = 1 << (n - 1);
            n += 1;
        }
        let mut even = gf2_square(&odd);
        odd = gf2_square(&even);
        loop {
            even = gf2_square(&odd);
            len >>= 1;
            if len == 0 {
                return even;
            }
            odd = gf2_square(&even);
            len >>= 1;
            if len == 0 {
                return odd;
            }
        }
    }

    /// [`zeros_op`] for `len` bytes as four tables, one per byte of the
    /// register.
    const fn zeros_tables(len: usize) -> [[u32; 256]; 4] {
        let op = zeros_op(len);
        let mut t = [[0u32; 256]; 4];
        let mut n = 0;
        while n < 256 {
            let v = n as u32;
            t[0][n] = gf2_times(&op, v);
            t[1][n] = gf2_times(&op, v << 8);
            t[2][n] = gf2_times(&op, v << 16);
            t[3][n] = gf2_times(&op, v << 24);
            n += 1;
        }
        t
    }

    static LONG_ZEROS: [[u32; 256]; 4] = zeros_tables(LONG);
    static SHORT_ZEROS: [[u32; 256]; 4] = zeros_tables(SHORT);
    static TINY_ZEROS: [[u32; 256]; 4] = zeros_tables(TINY);

    /// A CRC register after the zero bytes that `zeros` stands for.
    fn shift(zeros: &[[u32; 256]; 4], crc: u32) -> u32 {
        zeros[0][(crc & 0xff) as usize]
            ^ zeros[1][((crc >> 8) & 0xff) as usize]
            ^ zeros[2][((crc >> 16) & 0xff) as usize]
            ^ zeros[3][(crc >> 24) as usize]
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sse4.2")]
    fn word(crc: u32, v: u64) -> u32 {
        std::arch::x86_64::_mm_crc32_u64(u64::from(crc), v) as u32
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sse4.2")]
    fn byte(crc: u32, b: u8) -> u32 {
        std::arch::x86_64::_mm_crc32_u8(crc, b)
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "crc")]
    fn word(crc: u32, v: u64) -> u32 {
        std::arch::aarch64::__crc32cd(crc, v)
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "crc")]
    fn byte(crc: u32, b: u8) -> u32 {
        std::arch::aarch64::__crc32cb(crc, b)
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn detected() -> bool {
        std::arch::is_x86_feature_detected!("sse4.2")
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn detected() -> bool {
        std::arch::is_aarch64_feature_detected!("crc")
    }

    /// Folds `$data` into the register `$c` in blocks of three lanes of
    /// `$lane` bytes, while a whole block is left. The CRC instruction can
    /// start a new fold every cycle but takes three to finish one, so three
    /// independent lanes keep it busy where one would wait on itself. The
    /// lanes of a block are then joined: the register of the first is moved
    /// past the second lane's bytes with `$zeros`, and the register of the
    /// second, begun from zero, is added to it; the third joins the same way.
    macro_rules! three_lanes {
        ($c:ident, $data:ident, $lane:expr, $zeros:expr) => {
            while $data.len() >= 3 * $lane {
                let (block, rest) = $data.split_at(3 * $lane);
                let (a, bc) = block.split_at($lane);
                let (b, c) = bc.split_at($lane);
                let (mut c0, mut c1, mut c2) = ($c, 0u32, 0u32);
                let lanes = a.as_chunks::<8>().0.iter();
                let lanes = lanes.zip(b.as_chunks::<8>().0).zip(c.as_chunks::<8>().0);
                for ((x, y), z) in lanes {
                    c0 = word(c0, u64::from_le_bytes(*x));
                    c1 = word(c1, u64::from_le_bytes(*y));
                    c2 = word(c2, u64::from_le_bytes(*z));
                }
                $c = shift($zeros, c0) ^ c1;
                $c = shift($zeros, $c) ^ c2;
                $data = rest;
            }
        };
    }

    /// Folds `data` into the register `c`.
    ///
    /// # Safety
    ///
    /// The processor must have the instructions: see [`detected`].
    #[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse4.2"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
    pub(super) unsafe fn update(mut c: u32, mut data: &[u8]) -> u32 {
        if data.len() >= 3 * TINY {
            (c, data) = lanes(c, data);
        }
        let (words, rest) = data.as_chunks::<8>();
        for w in words {
            c = word(c, u64::from_le_bytes(*w));
        }
        for b in rest {
            c = byte(c, *b);
        }
        c
    }

    /// Folds all it can of `data` three lanes at a time, in blocks of the
    /// largest size that fits. Returns the register and the rest, less than
    /// three tiny lanes. Kept out of line, so that a short buffer does not
    /// pay for the registers the lanes need.
    #[inline(never)]
    #[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse4.2"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
    fn lanes(mut c: u32, mut data: &[u8]) -> (u32, &[u8]) {
        three_lanes!(c, data, LONG, &LONG_ZEROS);
        three_lanes!(c, data, SHORT, &SHORT_ZEROS);
        three_lanes!(c, data, TINY, &TINY_ZEROS);
        (c, data)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_shift_tables_feed_zero_bytes() {
            let mut r = 0x9e37_79b9u32;
            for _ in 0..64 {
                r = r.rotate_left(7).wrapping_mul(0x0100_0193) ^ 0x5bd1_e995;
                assert_eq!(
                    shift(&SHORT_ZEROS, r),
                    super::super::update_table(r, &[0u8; SHORT])
                );
                assert_eq!(
                    shift(&LONG_ZEROS, r),
                    super::super::update_table(r, &[0u8; LONG])
                );
                assert_eq!(
                    shift(&TINY_ZEROS, r),
                    super::super::update_table(r, &[0u8; TINY])
                );
            }
        }
    }
}

/// Continues a checksum over more data. Start from 0.
///
/// `crc32c_append(crc32c(a), b)` equals `crc32c` of `a` followed by `b`.
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    let state = !crc;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        if hw::detected() {
            // SAFETY: the instructions the function needs were just detected.
            return !unsafe { hw::update(state, data) };
        }
    }
    !update_table(state, data)
}

/// The CRC-32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// The table-driven implementation, exposed so tests can compare it with the
/// hardware one.
pub fn crc32c_portable(data: &[u8]) -> u32 {
    !update_table(!0, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        // The check value of the CRC catalogue, and the vectors of RFC 3720
        // appendix B.4.
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8a91_36aa);
        assert_eq!(crc32c(&[0xffu8; 32]), 0x62a8_ab43);
        let up: Vec<u8> = (0..32).collect();
        assert_eq!(crc32c(&up), 0x46dd_794e);
        let down: Vec<u8> = (0..32).rev().collect();
        assert_eq!(crc32c(&down), 0x113f_db5c);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn hardware_and_table_agree() {
        let mut data = vec![0u8; 4099];
        let mut x = 0x1234_5678u32;
        for b in data.iter_mut() {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        for len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1000, 4099] {
            assert_eq!(
                crc32c(&data[..len]),
                crc32c_portable(&data[..len]),
                "length {len}"
            );
        }
    }

    #[test]
    fn long_buffers_agree_with_the_table() {
        let mut data = vec![0u8; 3 * (3 * 8192) + 3 * 256 + 100];
        let mut x = 0x0bad_cafeu32;
        for b in data.iter_mut() {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        let ends = [
            191,
            192,
            193,
            575,
            576,
            767,
            768,
            769,
            776,
            1535,
            1536,
            24_575,
            24_576,
            24_577,
            24_576 + 768,
            49_152 + 767,
            data.len(),
        ];
        for end in ends {
            assert_eq!(
                crc32c(&data[..end]),
                crc32c_portable(&data[..end]),
                "length {end}"
            );
            assert_eq!(
                crc32c_append(0x1234_5678, &data[1..end]),
                !update_table(!0x1234_5678, &data[1..end]),
                "from offset 1 to {end}, continuing a checksum"
            );
        }
    }

    #[test]
    fn append_continues_a_checksum() {
        let data = b"the quick brown fox jumps over the lazy dog";
        for split in 0..data.len() {
            let (a, b) = data.split_at(split);
            assert_eq!(crc32c_append(crc32c(a), b), crc32c(data));
        }
    }
}
