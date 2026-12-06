//! Per-run Bloom filter for disk-backed view store run files.
//!
//! Each index block of a run carries one filter block built over all keys in
//! the data blocks that index block covers. Keys are hashed once with keyed
//! SipHash-2-4 and mapped to `probes` bit positions with enhanced double
//! hashing.

use zr_base::chain::siphash24;

use super::block::BlockError;
use crate::util::le_u32;

/// Default number of filter bits allocated per key.
pub const DEFAULT_FILTER_BITS: u32 = 10;

/// Default number of probes per key at [`DEFAULT_FILTER_BITS`].
pub const DEFAULT_FILTER_PROBES: u8 = 7;

/// Maximum configurable bits per key accepted by run settings.
pub const MAX_FILTER_BITS: u32 = 64;

/// Minimum bitset length of a non-empty filter, in bytes (64 bits).
pub const MIN_FILTER_BYTES: usize = 8;

/// Maximum probe count accepted in an encoded filter payload.
pub const MAX_FILTER_PROBES: u8 = 30;

/// Length in bytes of the fixed header at the start of a filter block payload:
/// `probes (u8) | reserved ([u8; 3]) | bit_len (u32)`.
pub const FILTER_PAYLOAD_HEADER_BYTES: usize = 8;

/// Computes the 64-bit keyed SipHash-2-4 digest of `key` under `filter_key`.
#[inline]
pub fn key_hash(filter_key: &[u8; 16], key: &[u8]) -> u64 {
    siphash24(filter_key, key)
}

/// Computes the deterministic probe count for `bits_per_key` (`round(bits * ln 2)`),
/// clamped to `1..=MAX_FILTER_PROBES`.
#[inline]
pub fn probes_for_bits(bits_per_key: u32) -> u8 {
    // 693 / 1000 approximates ln(2) = 0.693147... using pure integer arithmetic
    // so every platform picks the exact same probe count (7 for 10 bits/key).
    let raw = (u64::from(bits_per_key).saturating_mul(693) + 500) / 1000;
    raw.clamp(1, u64::from(MAX_FILTER_PROBES)) as u8
}

/// Returns the encoded payload length in bytes (including the 8-byte payload
/// header) for a filter holding `key_count` keys at `bits_per_key`, or `0`
/// when filters are disabled or empty.
pub fn encoded_payload_len(key_count: usize, bits_per_key: u32) -> Option<usize> {
    if bits_per_key == 0 || key_count == 0 {
        return Some(0);
    }
    let bitset_bytes = bitset_byte_len(key_count, bits_per_key)?;
    FILTER_PAYLOAD_HEADER_BYTES.checked_add(bitset_bytes)
}

/// Computes the bitset length in bytes for `key_count` keys at `bits_per_key`,
/// verifying that `bitset_bytes * 8` fits in `u32`.
fn bitset_byte_len(key_count: usize, bits_per_key: u32) -> Option<usize> {
    let total_bits = (key_count as u128).checked_mul(u128::from(bits_per_key))?;
    let raw_bytes = total_bits.div_ceil(8).max(MIN_FILTER_BYTES as u128);
    let bit_len = raw_bytes.checked_mul(8)?;
    u32::try_from(bit_len).ok()?;
    usize::try_from(raw_bytes).ok()
}

/// A Bloom filter over keys hashed with keyed SipHash-2-4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BloomFilter {
    probes: u8,
    bit_len: u32,
    bits: Vec<u8>,
}

impl BloomFilter {
    /// Builds a filter covering `keys` using `filter_key` and `bits_per_key`.
    ///
    /// Returns `None` if `bits_per_key == 0`, `keys` is empty, or the resulting
    /// bit array exceeds the `u32` bit-length limit.
    pub fn build(keys: &[&[u8]], filter_key: &[u8; 16], bits_per_key: u32) -> Option<Self> {
        if bits_per_key == 0 || keys.is_empty() {
            return None;
        }
        let bitset_bytes = bitset_byte_len(keys.len(), bits_per_key)?;
        let bit_len = (bitset_bytes * 8) as u32;
        let probes = probes_for_bits(bits_per_key);
        let mut bits = Vec::new();
        bits.try_reserve_exact(bitset_bytes).ok()?;
        bits.resize(bitset_bytes, 0);
        for key in keys {
            insert_hash(&mut bits, bit_len, probes, key_hash(filter_key, key));
        }
        Some(Self {
            probes,
            bit_len,
            bits,
        })
    }

    /// Builds a filter from precomputed [`key_hash`] digests.
    ///
    /// Returns `None` if `bits_per_key == 0`, `hashes` is empty, or the
    /// resulting bit array exceeds the `u32` bit-length limit.
    pub fn from_hashes(hashes: &[u64], bits_per_key: u32) -> Option<Self> {
        if bits_per_key == 0 || hashes.is_empty() {
            return None;
        }
        let bitset_bytes = bitset_byte_len(hashes.len(), bits_per_key)?;
        let bit_len = (bitset_bytes * 8) as u32;
        let probes = probes_for_bits(bits_per_key);
        let mut bits = Vec::new();
        bits.try_reserve_exact(bitset_bytes).ok()?;
        bits.resize(bitset_bytes, 0);
        for &hash in hashes {
            insert_hash(&mut bits, bit_len, probes, hash);
        }
        Some(Self {
            probes,
            bit_len,
            bits,
        })
    }

    /// Number of hash probes checked per key.
    #[inline]
    pub fn probes(&self) -> u8 {
        self.probes
    }

    /// Length of the bitset in bits (always a multiple of 8 and at least 64).
    #[inline]
    pub fn bit_len(&self) -> u32 {
        self.bit_len
    }

    /// Raw bitset bytes without the 8-byte payload header.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// Total encoded payload length in bytes, including the 8-byte header.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        FILTER_PAYLOAD_HEADER_BYTES + self.bits.len()
    }

    /// Appends the filter payload (`probes | reserved | bit_len | bits`) to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.probes);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.bit_len.to_le_bytes());
        out.extend_from_slice(&self.bits);
    }

    /// Validates and decodes an encoded filter payload into an owned [`BloomFilter`].
    pub fn decode(payload: &[u8]) -> Result<Self, BlockError> {
        let (probes, bit_len) = validate_payload(payload)?;
        Ok(Self {
            probes,
            bit_len,
            bits: payload[FILTER_PAYLOAD_HEADER_BYTES..].to_vec(),
        })
    }

    /// Returns `true` if `key` may be present in the filter, or `false` if it
    /// is definitely absent.
    #[inline]
    pub fn may_contain(&self, filter_key: &[u8; 16], key: &[u8]) -> bool {
        self.may_contain_hash(key_hash(filter_key, key))
    }

    /// Returns `true` if a key with digest `hash` may be present in the filter.
    #[inline]
    pub fn may_contain_hash(&self, hash: u64) -> bool {
        query_hash(&self.bits, self.bit_len, self.probes, hash)
    }
}

/// Validates a filter block payload slice, returning `(probes, bit_len)`.
pub(crate) fn validate_payload(payload: &[u8]) -> Result<(u8, u32), BlockError> {
    if payload.len() < FILTER_PAYLOAD_HEADER_BYTES {
        return Err(BlockError::new("filter payload shorter than 8-byte header"));
    }
    let probes = payload[0];
    if probes == 0 || probes > MAX_FILTER_PROBES {
        return Err(BlockError::new("filter probe count out of range"));
    }
    if payload[1..4] != [0, 0, 0] {
        return Err(BlockError::new("nonzero reserved bytes in filter payload"));
    }
    let bit_len = le_u32(payload, 4);
    let min_bits = (MIN_FILTER_BYTES * 8) as u32;
    if bit_len < min_bits || !bit_len.is_multiple_of(8) {
        return Err(BlockError::new("filter bit length is invalid"));
    }
    let expected_bytes = (bit_len / 8) as usize;
    if payload.len() - FILTER_PAYLOAD_HEADER_BYTES != expected_bytes {
        return Err(BlockError::new("filter bit length does not match payload"));
    }
    Ok((probes, bit_len))
}

/// Checks membership directly against an already-validated filter payload slice.
#[inline]
pub(crate) fn query_validated_payload(payload: &[u8], probes: u8, bit_len: u32, hash: u64) -> bool {
    query_hash(
        &payload[FILTER_PAYLOAD_HEADER_BYTES..],
        bit_len,
        probes,
        hash,
    )
}

#[inline]
fn insert_hash(bits: &mut [u8], bit_len: u32, probes: u8, hash: u64) {
    let num_bits = u64::from(bit_len);
    let mut a = u64::from(hash as u32);
    let mut b = hash >> 32;
    for i in 0..probes {
        let bit = (a % num_bits) as usize;
        bits[bit >> 3] |= 1u8 << (bit & 7);
        a = a.wrapping_add(b);
        b = b.wrapping_add(u64::from(i) + 1);
    }
}

#[inline]
fn query_hash(bits: &[u8], bit_len: u32, probes: u8, hash: u64) -> bool {
    let num_bits = u64::from(bit_len);
    let mut a = u64::from(hash as u32);
    let mut b = hash >> 32;
    for i in 0..probes {
        let bit = (a % num_bits) as usize;
        if (bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
            return false;
        }
        a = a.wrapping_add(b);
        b = b.wrapping_add(u64::from(i) + 1);
    }
    true
}
