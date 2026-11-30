//! The chain hash that links each batch of the log to the batch before it.
//!
//! It is SipHash-2-4 (Aumasson and Bernstein, 2012) under a fixed key, so it
//! is the same on every machine and in every version: the values are part of
//! the format on disk, and the tests pin them.
//!
//! The key is public, so the chain is not a signature. It finds a batch that
//! is out of place or that belongs to another history, and damage that a
//! checksum would let through. It does not stop someone who means to forge a
//! log: anyone can compute it.

/// SipHash-2-4 of `data` under `key`, as the reference implementation
/// computes it: the key is read as two little-endian 64-bit words, and the
/// result is the 64-bit output.
pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let (k0, k1) = key.split_at(8);
    let k0 = u64::from_le_bytes(k0.try_into().expect("eight bytes"));
    let k1 = u64::from_le_bytes(k1.try_into().expect("eight bytes"));
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (words, rest) = data.as_chunks::<8>();
    for word in words {
        compress(&mut v, u64::from_le_bytes(*word));
    }
    // The last word holds what is left, and the length of the whole message
    // modulo 256 in its top byte.
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = data.len() as u8;
    compress(&mut v, u64::from_le_bytes(last));
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Takes in one word of the message with two rounds.
fn compress(v: &mut [u64; 4], m: u64) {
    v[3] ^= m;
    round(v);
    round(v);
    v[0] ^= m;
}

fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// The key of the chain hash: the eight bytes `ZRCHAIN2`, twice.
const CHAIN_KEY: [u8; 16] = *b"ZRCHAIN2ZRCHAIN2";

/// The chain hash of a batch of the log.
///
/// It covers the chain hash of the batch before (`parent_hash`, 0 before the
/// first batch), the view the batch was written in, the position of its
/// first record, how many records it holds and the CRC-32C of its body: the
/// 32 bytes of those five fields in that order, each little-endian.
///
/// The body enters only through its checksum. Two bodies with the same
/// CRC-32C give the same chain hash, so the chain shows that a batch is the
/// one that belongs in its place, while that its body is whole rests on the
/// checksum.
pub fn batch_chain_hash(parent_hash: u64, view: u64, first: u64, count: u32, body_crc: u32) -> u64 {
    let mut message = [0u8; 32];
    message[0..8].copy_from_slice(&parent_hash.to_le_bytes());
    message[8..16].copy_from_slice(&view.to_le_bytes());
    message[16..24].copy_from_slice(&first.to_le_bytes());
    message[24..28].copy_from_slice(&count.to_le_bytes());
    message[28..32].copy_from_slice(&body_crc.to_le_bytes());
    siphash24(&CHAIN_KEY, &message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of the reference vectors: the bytes 0 to 15.
    fn reference_key() -> [u8; 16] {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn siphash_gives_the_values_of_the_reference_vectors() {
        // The 64-bit vectors of the reference implementation: the message
        // of length n is the bytes 0 to n - 1. The one of length 15 is the
        // example worked in the appendix of the paper.
        let expected: [(usize, u64); 20] = [
            (0, 0x726f_db47_dd0e_0e31),
            (1, 0x74f8_39c5_93dc_67fd),
            (2, 0x0d6c_8009_d9a9_4f5a),
            (3, 0x8567_6696_d7fb_7e2d),
            (4, 0xcf27_94e0_2771_87b7),
            (5, 0x1876_5564_cd99_a68d),
            (6, 0xcbc9_466e_58fe_e3ce),
            (7, 0xab02_00f5_8b01_d137),
            (8, 0x93f5_f579_9a93_2462),
            (9, 0x9e00_82df_0ba9_e4b0),
            (10, 0x7a5d_bbc5_94dd_b9f3),
            (11, 0xf4b3_2f46_226b_ada7),
            (12, 0x751e_8fbc_860e_e5fb),
            (13, 0x14ea_5627_c084_3d90),
            (14, 0xf723_ca90_8e7a_f2ee),
            (15, 0xa129_ca61_49be_45e5),
            (31, 0x32d8_92fa_d841_c342),
            (32, 0x7127_512f_72f2_7cce),
            (33, 0xa7f3_2346_f959_78e3),
            (63, 0x958a_324c_eb06_4572),
        ];
        let key = reference_key();
        let message: Vec<u8> = (0..64).collect();
        for (len, value) in expected {
            assert_eq!(siphash24(&key, &message[..len]), value, "length {len}");
        }
    }

    #[test]
    fn the_chain_hash_is_stable() {
        // These values are part of the format on disk.
        assert_eq!(batch_chain_hash(0, 0, 1, 1, 0), 0xc7e5_acf3_dcf8_29bf);
        assert_eq!(
            batch_chain_hash(0x0123_4567_89ab_cdef, 7, 1_000_001, 42, 0xe306_9283),
            0x3f60_cf7f_ea68_19c1
        );
        assert_eq!(
            batch_chain_hash(u64::MAX, u64::MAX, u64::MAX, u32::MAX, u32::MAX),
            0x8113_89dd_0ca4_2db5
        );
    }

    #[test]
    fn the_chain_hash_is_siphash_of_the_five_fields() {
        let mut message = Vec::new();
        message.extend_from_slice(&5u64.to_le_bytes());
        message.extend_from_slice(&6u64.to_le_bytes());
        message.extend_from_slice(&7u64.to_le_bytes());
        message.extend_from_slice(&8u32.to_le_bytes());
        message.extend_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            batch_chain_hash(5, 6, 7, 8, 9),
            siphash24(b"ZRCHAIN2ZRCHAIN2", &message)
        );
    }

    #[test]
    fn every_field_changes_the_chain_hash() {
        let base = batch_chain_hash(11, 3, 100, 4, 0xdead_beef);
        for bit in 0..64 {
            let flip = 1u64 << bit;
            assert_ne!(batch_chain_hash(11 ^ flip, 3, 100, 4, 0xdead_beef), base);
            assert_ne!(batch_chain_hash(11, 3 ^ flip, 100, 4, 0xdead_beef), base);
            assert_ne!(batch_chain_hash(11, 3, 100 ^ flip, 4, 0xdead_beef), base);
        }
        for bit in 0..32 {
            let flip = 1u32 << bit;
            assert_ne!(batch_chain_hash(11, 3, 100, 4 ^ flip, 0xdead_beef), base);
            assert_ne!(batch_chain_hash(11, 3, 100, 4, 0xdead_beef ^ flip), base);
        }
    }
}
