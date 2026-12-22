//! TTL-bounded idempotency store with a bounded hot RAM ring, partitioned
//! counting Bloom filter, and automatic `zr-state` spillover.
//!
//! Instead of growing an unbounded in-RAM idempotency map, [`TtlIdempotencyStore`]
//! holds the most recent `ram_capacity` entries in a fixed-capacity ring buffer
//! backed by a zero-allocation open-addressing index and a fixed-size
//! partitioned counting Bloom filter ([`CountingBloomFilter`]) for O(1) negative
//! lookups.
//!
//! When the hot RAM ring rotates over an unexpired entry, that entry spills
//! automatically into `zr-state` under:
//! - Primary entry key: `idem:<namespace_id: 16 BE><key_32: 32 bytes>` (53 bytes)
//! - Expiry index key:  `idem_exp:<expires_at_ms: 8 BE><key_32: 32 bytes><namespace_id: 16 BE>` (65 bytes)
//!
//! Expired entries are reclaimed both lazily on lookup and in bounded batches
//! via [`TtlIdempotencyStore::expire_batch`].

use std::collections::{HashMap, HashSet};
use std::ops::Bound;

use sha2::{Digest, Sha256};
use zr_base::NamespaceId;
use zr_core::{IdemKey, KeyRange, Lsn, StateStore, StoreError, TableId, TableSpec};

/// Sentinel value for unoccupied slots in the RAM ring hash index.
const NONE: u32 = u32::MAX;

/// Default dedicated `zr-state` [`TableId`] for spilled idempotency entries.
pub const IDEM_TABLE_ID: TableId = TableId(0xFF02);

/// Key prefix for spilled idempotency entries: `idem:`.
pub const IDEM_KEY_PREFIX: &[u8] = b"idem:";

/// Fixed byte length of a primary idempotency key: `5 + 16 + 32 = 53` bytes.
pub const IDEM_KEY_LEN: usize = 53;

/// Key prefix for idempotency expiry index entries: `idem_exp:`.
pub const IDEM_EXP_PREFIX: &[u8] = b"idem_exp:";

/// Exclusive upper bound immediately following [`IDEM_EXP_PREFIX`].
pub const IDEM_EXP_END: &[u8] = b"idem_exp;";

/// Fixed byte length of an expiry index key: `9 + 8 + 32 + 16 = 65` bytes.
pub const IDEM_EXP_KEY_LEN: usize = 65;

/// Key prefix for persisted hot-RAM-ring idempotency entries: `idem_ram:`.
const IDEM_RAM_PREFIX: &[u8] = b"idem_ram:";

/// Exclusive upper bound immediately following [`IDEM_RAM_PREFIX`].
const IDEM_RAM_END: &[u8] = b"idem_ram;";

/// Fixed byte length of a persisted RAM-ring key: `9 + 16 + 32 = 57` bytes.
const IDEM_RAM_KEY_LEN: usize = 57;

/// Default idempotency TTL: 24 hours (`86_400_000` ms).
pub const DEFAULT_IDEM_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Default capacity of the hot RAM ring in entries.
pub const DEFAULT_IDEM_RAM_CAPACITY: usize = 4_096;

/// Default maximum total cached reply bytes held inside the hot RAM ring (64 MiB).
pub const DEFAULT_IDEM_RAM_MAX_BYTES: usize = 64 << 20;

/// Default maximum reply size eligible for idempotency storage (256 MiB, D147).
pub const DEFAULT_IDEM_MAX_REPLY_BYTES: usize = 256 << 20;

/// Default number of disjoint partitions in [`CountingBloomFilter`].
pub const DEFAULT_BLOOM_PARTITIONS: usize = 4;

/// Default number of 1-byte counters per Bloom partition (64 KiB total across
/// 4 partitions).
pub const DEFAULT_BLOOM_SLICE_COUNTERS: usize = 16_384;

/// Default number of primary idempotency entries purged per durable batch
/// during [`TtlIdempotencyStore::purge_namespace`].
pub const DEFAULT_IDEM_PURGE_BATCH: usize = 512;

/// Binary value version for spilled idempotency entries.
const VALUE_VERSION: u8 = 1;

/// Fixed value header length: `1 (version) + 8 (expires_at_ms) + 8 (lsn) + 4 (reply len)`.
const VALUE_HEADER_LEN: usize = 21;

/// Maximum retained capacity for a reused reply buffer inside a RAM ring slot
/// before shrinking back down after an unusually large reply.
const REPLY_BUF_SHRINK_THRESHOLD: usize = 4_096;

/// Returns a recommended [`TableSpec`] for storing spilled idempotency entries
/// in `zr-state`.
pub fn idem_table_spec(table: TableId) -> TableSpec {
    TableSpec::records(table, "idempotency").filter_bits(10)
}

/// Derives a deterministic 32-byte key from `(idem_key, routing_key, scope)`
/// using SHA-256, suitable for [`TtlIdempotencyStore`].
pub fn derive_idem_key_32(idem_key: IdemKey, routing_key: &[u8], scope: Option<&[u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zr-idem-v1:");
    hasher.update(idem_key.0.to_be_bytes());
    hasher.update((routing_key.len() as u64).to_be_bytes());
    hasher.update(routing_key);
    match scope {
        Some(s) => {
            hasher.update([1u8]);
            hasher.update((s.len() as u64).to_be_bytes());
            hasher.update(s);
        }
        None => {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Encodes `(namespace_id, key_32)` into the 53-byte spillover key
/// `idem:<namespace_id: 16 BE><key_32: 32 bytes>`.
#[inline]
pub fn encode_idem_key(namespace_id: NamespaceId, key_32: &[u8; 32]) -> [u8; IDEM_KEY_LEN] {
    let mut out = [0u8; IDEM_KEY_LEN];
    out[..5].copy_from_slice(IDEM_KEY_PREFIX);
    out[5..21].copy_from_slice(&namespace_id.to_be_bytes());
    out[21..53].copy_from_slice(key_32);
    out
}

/// Decodes a 53-byte primary idempotency key into `(namespace_id, key_32)`.
#[inline]
pub fn decode_idem_key(key: &[u8]) -> Option<(NamespaceId, [u8; 32])> {
    if key.len() != IDEM_KEY_LEN || &key[..5] != IDEM_KEY_PREFIX {
        return None;
    }
    let ns = NamespaceId::from_slice(&key[5..21])?;
    let mut k32 = [0u8; 32];
    k32.copy_from_slice(&key[21..53]);
    Some((ns, k32))
}

/// Encodes `(expires_at_ms, key_32, namespace_id)` into the 65-byte expiry
/// index key `idem_exp:<expires_at_ms: 8 BE><key_32: 32 bytes><namespace_id: 16 BE>`.
#[inline]
pub fn encode_idem_exp_key(
    expires_at_ms: u64,
    key_32: &[u8; 32],
    namespace_id: NamespaceId,
) -> [u8; IDEM_EXP_KEY_LEN] {
    let mut out = [0u8; IDEM_EXP_KEY_LEN];
    out[..9].copy_from_slice(IDEM_EXP_PREFIX);
    out[9..17].copy_from_slice(&expires_at_ms.to_be_bytes());
    out[17..49].copy_from_slice(key_32);
    out[49..65].copy_from_slice(&namespace_id.to_be_bytes());
    out
}

/// Decodes a 65-byte expiry index key into `(expires_at_ms, key_32, namespace_id)`.
#[inline]
pub fn decode_idem_exp_key(key: &[u8]) -> Option<(u64, [u8; 32], NamespaceId)> {
    if key.len() != IDEM_EXP_KEY_LEN || &key[..9] != IDEM_EXP_PREFIX {
        return None;
    }
    let mut exp = [0u8; 8];
    exp.copy_from_slice(&key[9..17]);
    let mut k32 = [0u8; 32];
    k32.copy_from_slice(&key[17..49]);
    let ns = NamespaceId::from_slice(&key[49..65])?;
    Some((u64::from_be_bytes(exp), k32, ns))
}

#[inline]
fn encode_idem_ram_key(namespace_id: NamespaceId, key_32: &[u8; 32]) -> [u8; IDEM_RAM_KEY_LEN] {
    let mut out = [0u8; IDEM_RAM_KEY_LEN];
    out[..9].copy_from_slice(IDEM_RAM_PREFIX);
    out[9..25].copy_from_slice(&namespace_id.to_be_bytes());
    out[25..57].copy_from_slice(key_32);
    out
}

#[inline]
fn decode_idem_ram_key(key: &[u8]) -> Option<(NamespaceId, [u8; 32])> {
    if key.len() != IDEM_RAM_KEY_LEN || &key[..9] != IDEM_RAM_PREFIX {
        return None;
    }
    let ns = NamespaceId::from_slice(&key[9..25])?;
    let mut k32 = [0u8; 32];
    k32.copy_from_slice(&key[25..57]);
    Some((ns, k32))
}

fn encode_value_into(
    expires_at_ms: u64,
    lsn: Lsn,
    reply: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), StoreError> {
    let rlen = u32::try_from(reply.len())
        .map_err(|_| StoreError::Invalid("idempotency reply exceeds u32::MAX bytes".into()))?;
    out.clear();
    out.reserve(VALUE_HEADER_LEN + reply.len());
    out.push(VALUE_VERSION);
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(&lsn.0.to_be_bytes());
    out.extend_from_slice(&rlen.to_be_bytes());
    out.extend_from_slice(reply);
    Ok(())
}

pub(crate) fn decode_value(bytes: &[u8]) -> Result<(u64, Lsn, Vec<u8>), StoreError> {
    if bytes.len() < VALUE_HEADER_LEN {
        return Err(StoreError::Corrupt(
            "truncated idempotency spillover value".into(),
        ));
    }
    if bytes[0] != VALUE_VERSION {
        return Err(StoreError::Corrupt(format!(
            "unsupported idempotency spillover value version {}",
            bytes[0]
        )));
    }
    let expires_at_ms = u64::from_be_bytes([
        bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
    ]);
    let lsn = Lsn(u64::from_be_bytes([
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16],
    ]));
    let rlen = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
    let expected = VALUE_HEADER_LEN
        .checked_add(rlen)
        .ok_or_else(|| StoreError::Corrupt("idempotency spillover reply length overflow".into()))?;
    if bytes.len() != expected {
        return Err(StoreError::Corrupt(
            "idempotency spillover reply length mismatch".into(),
        ));
    }
    Ok((
        expires_at_ms,
        lsn,
        bytes[VALUE_HEADER_LEN..expected].to_vec(),
    ))
}

pub(crate) fn decode_value_expiry(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < VALUE_HEADER_LEN || bytes[0] != VALUE_VERSION {
        return None;
    }
    Some(u64::from_be_bytes([
        bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
    ]))
}

fn bloom_params(expected_keys: usize, target_fp_rate: f64) -> (usize, usize) {
    let fp = target_fp_rate.clamp(1e-6, 0.5);
    let n = expected_keys.max(1) as f64;
    let partitions = ((-fp.ln() / std::f64::consts::LN_2).ceil() as usize).clamp(2, 16);
    let p_slice = fp.powf(1.0 / partitions as f64);
    let raw_slice = (-n / (1.0 - p_slice).ln()).ceil() as usize;
    let mut slice_counters = raw_slice.max(64).next_power_of_two();
    let est_fp = |m: usize| (1.0 - (-n / m as f64).exp()).powi(partitions as i32);
    if est_fp(slice_counters) > fp {
        slice_counters = slice_counters.saturating_mul(2);
    }
    (partitions, slice_counters)
}

/// Fixed-size partitioned counting Bloom filter using 1-byte counters with a
/// sparse overflow map for slots reaching `255`.
///
/// Each key hashes into one slot per disjoint partition (`0..partitions`).
/// Slots below `255` live inline in the byte array; slots reaching `255` spill
/// their exact `u32` count into an auxiliary map so removals decrement back
/// cleanly without permanent saturation.
#[derive(Clone, Debug)]
pub struct CountingBloomFilter {
    partitions: usize,
    slice_len: usize,
    slice_mask: usize,
    counters: Box<[u8]>,
    overflow: HashMap<usize, u32>,
}

impl CountingBloomFilter {
    /// Creates a new zeroed partitioned counting Bloom filter.
    ///
    /// `partitions` is clamped to at least `1`; `slice_counters` is rounded up
    /// to a power of two (minimum `64`).
    pub fn new(partitions: usize, slice_counters: usize) -> Self {
        let partitions = partitions.max(1);
        let slice_len = slice_counters.max(64).next_power_of_two();
        let counters = vec![0u8; partitions.saturating_mul(slice_len)].into_boxed_slice();
        Self {
            partitions,
            slice_len,
            slice_mask: slice_len - 1,
            counters,
            overflow: HashMap::new(),
        }
    }

    /// Creates a counting Bloom filter sized for `expected_keys` at or below
    /// `target_fp_rate` (clamped to `1e-6..=0.5`, partitions clamped to `2..=16`).
    pub fn for_expected_keys(expected_keys: usize, target_fp_rate: f64) -> Self {
        let (partitions, slice_counters) = bloom_params(expected_keys, target_fp_rate);
        Self::new(partitions, slice_counters)
    }

    /// Total heap bytes occupied by the counter array and overflow map storage.
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.counters.len()
            + self.overflow.capacity() * (std::mem::size_of::<usize>() + std::mem::size_of::<u32>())
    }

    /// Number of disjoint hash partitions.
    #[inline]
    pub const fn partitions(&self) -> usize {
        self.partitions
    }

    /// Resets every counter and overflow entry back to zero.
    pub fn clear(&mut self) {
        self.counters.fill(0);
        self.overflow.clear();
    }

    /// Increments the filter's counters for `(namespace_id, key_32)`.
    pub fn insert(&mut self, namespace_id: NamespaceId, key_32: &[u8; 32]) {
        let (h1, h2) = hash_pair(namespace_id, key_32);
        for p in 0..self.partitions {
            let offset = (h1.wrapping_add((p as u64).wrapping_mul(h2)) as usize) & self.slice_mask;
            let idx = p * self.slice_len + offset;
            let c = self.counters[idx];
            if c < u8::MAX - 1 {
                self.counters[idx] = c + 1;
            } else if c == u8::MAX - 1 {
                self.counters[idx] = u8::MAX;
                self.overflow.insert(idx, u32::from(u8::MAX));
            } else {
                let entry = self.overflow.entry(idx).or_insert(u32::from(u8::MAX));
                *entry = entry.saturating_add(1);
            }
        }
    }

    /// Decrements the filter's counters for `(namespace_id, key_32)`, using the
    /// overflow map when a slot count is at or above `255`.
    pub fn remove(&mut self, namespace_id: NamespaceId, key_32: &[u8; 32]) {
        let (h1, h2) = hash_pair(namespace_id, key_32);
        for p in 0..self.partitions {
            let offset = (h1.wrapping_add((p as u64).wrapping_mul(h2)) as usize) & self.slice_mask;
            let idx = p * self.slice_len + offset;
            let c = self.counters[idx];
            if c > 0 && c < u8::MAX {
                self.counters[idx] = c - 1;
            } else if c == u8::MAX
                && let Some(count) = self.overflow.get_mut(&idx)
            {
                if *count > u32::from(u8::MAX) {
                    *count -= 1;
                } else {
                    self.overflow.remove(&idx);
                    self.counters[idx] = u8::MAX - 1;
                }
            }
        }
    }

    /// Returns `false` if `(namespace_id, key_32)` is definitely absent, or
    /// `true` if it may be present in RAM or spillover.
    #[inline]
    pub fn may_contain(&self, namespace_id: NamespaceId, key_32: &[u8; 32]) -> bool {
        let (h1, h2) = hash_pair(namespace_id, key_32);
        for p in 0..self.partitions {
            let offset = (h1.wrapping_add((p as u64).wrapping_mul(h2)) as usize) & self.slice_mask;
            if self.counters[p * self.slice_len + offset] == 0 {
                return false;
            }
        }
        true
    }
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hash_pair(namespace_id: NamespaceId, key_32: &[u8; 32]) -> (u64, u64) {
    let ns_lo = namespace_id.get() as u64;
    let ns_hi = (namespace_id.get() >> 64) as u64;
    let k0 = u64::from_le_bytes([
        key_32[0], key_32[1], key_32[2], key_32[3], key_32[4], key_32[5], key_32[6], key_32[7],
    ]);
    let k1 = u64::from_le_bytes([
        key_32[8], key_32[9], key_32[10], key_32[11], key_32[12], key_32[13], key_32[14],
        key_32[15],
    ]);
    let k2 = u64::from_le_bytes([
        key_32[16], key_32[17], key_32[18], key_32[19], key_32[20], key_32[21], key_32[22],
        key_32[23],
    ]);
    let k3 = u64::from_le_bytes([
        key_32[24], key_32[25], key_32[26], key_32[27], key_32[28], key_32[29], key_32[30],
        key_32[31],
    ]);
    let h1 = mix64(ns_lo ^ k0 ^ k2.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15);
    let h2 =
        mix64(ns_hi ^ k1 ^ k3.rotate_left(29) ^ h1.rotate_left(31) ^ 0x517c_c1b7_2722_0a95) | 1;
    (h1, h2)
}

/// Configuration for [`TtlIdempotencyStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlIdemConfig {
    /// Dedicated `zr-state` table storing spilled entries and expiry keys.
    pub table: TableId,
    /// Maximum number of recent entries kept in the bounded hot RAM ring.
    pub ram_capacity: usize,
    /// Maximum total cached reply bytes held inside the hot RAM ring.
    pub ram_max_bytes: usize,
    /// Maximum reply size eligible for idempotency storage (D147).
    pub max_reply_bytes: usize,
    /// Default entry time-to-live in milliseconds (default 24 hours).
    pub ttl_ms: u64,
    /// Number of disjoint hash partitions in the counting Bloom filter.
    pub bloom_partitions: usize,
    /// Number of 1-byte counters per Bloom partition.
    pub bloom_slice_counters: usize,
}

impl TtlIdemConfig {
    /// Returns a default configuration whose counting Bloom filter is sized for
    /// `expected_keys` at or below `target_fp_rate`.
    pub fn for_expected_keys(expected_keys: usize, target_fp_rate: f64) -> Self {
        Self::default().with_expected_keys(expected_keys, target_fp_rate)
    }

    /// Resizes `bloom_partitions` and `bloom_slice_counters` for
    /// `expected_keys` at or below `target_fp_rate`.
    pub fn with_expected_keys(mut self, expected_keys: usize, target_fp_rate: f64) -> Self {
        let (partitions, slice_counters) = bloom_params(expected_keys, target_fp_rate);
        self.bloom_partitions = partitions;
        self.bloom_slice_counters = slice_counters;
        self
    }

    /// Sets the maximum total cached reply bytes kept in the hot RAM ring.
    pub const fn with_ram_max_bytes(mut self, ram_max_bytes: usize) -> Self {
        self.ram_max_bytes = ram_max_bytes;
        self
    }

    /// Sets the maximum reply size eligible for idempotency storage (D147).
    pub const fn with_max_reply_bytes(mut self, max_reply_bytes: usize) -> Self {
        self.max_reply_bytes = max_reply_bytes;
        self
    }
}

impl Default for TtlIdemConfig {
    fn default() -> Self {
        Self {
            table: IDEM_TABLE_ID,
            ram_capacity: DEFAULT_IDEM_RAM_CAPACITY,
            ram_max_bytes: DEFAULT_IDEM_RAM_MAX_BYTES,
            max_reply_bytes: DEFAULT_IDEM_MAX_REPLY_BYTES,
            ttl_ms: DEFAULT_IDEM_TTL_MS,
            bloom_partitions: DEFAULT_BLOOM_PARTITIONS,
            bloom_slice_counters: DEFAULT_BLOOM_SLICE_COUNTERS,
        }
    }
}

/// Cached duplicate entry returned by [`TtlIdempotencyStore::get`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemHit {
    /// Log sequence number of the original recorded command.
    pub lsn: Lsn,
    /// Millisecond timestamp when this entry expires.
    pub expires_at_ms: u64,
    /// Cached encoded reply bytes.
    pub reply: Vec<u8>,
    /// `true` when satisfied from `zr-state` spillover rather than the hot RAM
    /// ring.
    pub from_spillover: bool,
}

/// Owned unexpired idempotency record used for per-namespace snapshot export
/// and import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemRecord {
    /// Owning namespace identifier.
    pub namespace_id: NamespaceId,
    /// 256-bit caller idempotency key.
    pub key_32: [u8; 32],
    /// Log sequence number of the original recorded command.
    pub lsn: Lsn,
    /// Millisecond timestamp when this entry expires.
    pub expires_at_ms: u64,
    /// Cached encoded reply bytes.
    pub reply: Vec<u8>,
}

/// Cumulative observability counters for [`TtlIdempotencyStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TtlIdemStats {
    /// Duplicate hits served directly from the hot RAM ring.
    pub ram_hits: u64,
    /// Duplicate hits served from `zr-state` spillover.
    pub spillover_hits: u64,
    /// Negative lookups filtered in O(1) by the counting Bloom filter without
    /// touching `zr-state`.
    pub bloom_negatives: u64,
    /// Bloom filter false positives that checked `zr-state` and found no entry.
    pub bloom_false_positives: u64,
    /// Entries spilled from the hot RAM ring into `zr-state`.
    pub spilled_total: u64,
    /// Expired entries reclaimed lazily during [`TtlIdempotencyStore::get`].
    pub lazy_expirations: u64,
    /// Expired spillover entries reclaimed by [`TtlIdempotencyStore::expire_batch`].
    pub batch_expirations: u64,
    /// Expired hot RAM entries dropped on ring rotation without touching disk.
    pub ram_expirations: u64,
}

/// One pre-allocated slot in the hot RAM ring.
#[derive(Debug, Default)]
struct RamSlot {
    occupied: bool,
    namespace_id: NamespaceId,
    key: [u8; 32],
    expires_at_ms: u64,
    lsn: Lsn,
    reply: Vec<u8>,
}

/// TTL-bounded idempotency store combining a fixed-capacity hot RAM ring, a
/// partitioned counting Bloom filter, and automatic `zr-state` spillover.
#[derive(Debug)]
pub struct TtlIdempotencyStore {
    config: TtlIdemConfig,
    bloom: CountingBloomFilter,
    /// Fixed-capacity hot RAM ring slots (`len == config.ram_capacity`).
    ring: Vec<RamSlot>,
    /// Fixed-capacity open-addressing index (`(ns, key_32) -> ring slot index`),
    /// always a power of two with load factor `<= 0.5` and backward-shift delete.
    index_table: Box<[u32]>,
    index_mask: usize,
    ring_cursor: usize,
    evict_cursor: usize,
    ram_live: usize,
    ram_reply_bytes: usize,
    /// Number of expiry index keys currently live in `zr-state` spillover.
    spilled_count: u64,
    /// Number of persisted `idem_ram:` entries left outside `ring` on recovery
    /// (for example when reopened with a smaller `ram_capacity` or already expired).
    ram_overflow_count: u64,
    stats: TtlIdemStats,
    /// Reusable scratch buffer for encoding and decoding `zr-state` values.
    scratch_val: Vec<u8>,
}

impl TtlIdempotencyStore {
    /// Creates a new TTL-bounded idempotency store with pre-allocated hot RAM
    /// ring, fixed open-addressing index, and partitioned counting Bloom filter.
    pub fn new(mut config: TtlIdemConfig) -> Self {
        config.ram_capacity = config.ram_capacity.min(NONE as usize - 1);
        let bloom = CountingBloomFilter::new(config.bloom_partitions, config.bloom_slice_counters);
        let mut ring = Vec::with_capacity(config.ram_capacity);
        for _ in 0..config.ram_capacity {
            ring.push(RamSlot::default());
        }
        let index_len = config
            .ram_capacity
            .saturating_mul(2)
            .max(4)
            .next_power_of_two();
        let index_table = vec![NONE; index_len].into_boxed_slice();
        Self {
            config,
            bloom,
            ring,
            index_table,
            index_mask: index_len - 1,
            ring_cursor: 0,
            evict_cursor: 0,
            ram_live: 0,
            ram_reply_bytes: 0,
            spilled_count: 0,
            ram_overflow_count: 0,
            stats: TtlIdemStats::default(),
            scratch_val: Vec::with_capacity(256),
        }
    }

    /// Rebuilds the hot RAM ring, in-RAM counting Bloom filter, and
    /// `spilled_count` by scanning persisted `idem_exp:` spillover keys and
    /// `idem_ram:` hot-ring keys in `store` (used after crash or restart).
    /// Returns the total number of unexpired entries discovered in `store`.
    pub fn recover<S: StateStore>(&mut self, store: &S, now_ms: u64) -> Result<usize, StoreError> {
        self.clear_ram();
        self.bloom.clear();
        self.spilled_count = 0;
        self.ram_overflow_count = 0;

        let version = store.version();
        let mut unexpired = 0usize;
        let range = KeyRange::between(IDEM_EXP_PREFIX, IDEM_EXP_END);
        let _ = version.range(self.config.table, range, usize::MAX, &mut |k, _| {
            if let Some((expires_at_ms, key_32, ns)) = decode_idem_exp_key(k) {
                self.bloom.insert(ns, &key_32);
                self.spilled_count += 1;
                if expires_at_ms > now_ms {
                    unexpired += 1;
                }
            }
        })?;

        type PersistedRamRow = (NamespaceId, [u8; 32], u64, Lsn, Vec<u8>);
        let mut persisted_ram: Vec<PersistedRamRow> = Vec::new();
        let mut decode_err: Option<StoreError> = None;
        let ram_range = KeyRange::between(IDEM_RAM_PREFIX, IDEM_RAM_END);
        let _ = version.range(self.config.table, ram_range, usize::MAX, &mut |k, v| {
            if decode_err.is_some() {
                return;
            }
            if let Some((ns, key_32)) = decode_idem_ram_key(k) {
                match decode_value(v) {
                    Ok((expires_at_ms, lsn, reply)) => {
                        persisted_ram.push((ns, key_32, expires_at_ms, lsn, reply));
                    }
                    Err(err) => decode_err = Some(err),
                }
            }
        })?;
        if let Some(err) = decode_err {
            return Err(err);
        }
        persisted_ram.sort_by_key(|(_, _, _, lsn, _)| lsn.0);

        let mut live_candidates: Vec<PersistedRamRow> = Vec::with_capacity(persisted_ram.len());
        for row in persisted_ram {
            if row.2 > now_ms {
                unexpired += 1;
                if row.4.len() <= self.config.max_reply_bytes {
                    live_candidates.push(row);
                } else {
                    self.bloom.insert(row.0, &row.1);
                    self.ram_overflow_count += 1;
                }
            } else {
                self.bloom.insert(row.0, &row.1);
                self.ram_overflow_count += 1;
            }
        }

        // Load only the newest contiguous suffix that fits within both
        // `ram_capacity` and `ram_max_bytes`.
        let mut keep_from = live_candidates.len();
        let mut suffix_bytes = 0usize;
        if self.config.ram_capacity > 0 && self.config.ram_max_bytes > 0 {
            for (suffix_count, idx) in (0..live_candidates.len()).rev().enumerate() {
                let rlen = live_candidates[idx].4.len();
                if suffix_count >= self.config.ram_capacity
                    || suffix_bytes.saturating_add(rlen) > self.config.ram_max_bytes
                {
                    break;
                }
                suffix_bytes = suffix_bytes.saturating_add(rlen);
                keep_from = idx;
            }
        }

        let mut iter = live_candidates.into_iter();
        for _ in 0..keep_from {
            if let Some((ns, key_32, _, _, _)) = iter.next() {
                self.bloom.insert(ns, &key_32);
                self.ram_overflow_count += 1;
            }
        }
        for (ns, key_32, expires_at_ms, lsn, reply) in iter {
            let cursor = self.ring_cursor;
            let empty_pos = match self.find_ram_probe(ns, &key_32) {
                Err(pos) => pos,
                Ok((pos, _)) => pos,
            };
            let slot = &mut self.ring[cursor];
            slot.occupied = true;
            slot.namespace_id = ns;
            slot.key = key_32;
            slot.expires_at_ms = expires_at_ms;
            slot.lsn = lsn;
            write_reusable_reply(&mut slot.reply, &reply);
            self.index_table[empty_pos] = cursor as u32;
            self.ram_live += 1;
            self.ram_reply_bytes = self.ram_reply_bytes.saturating_add(slot.reply.len());
            self.bloom.insert(ns, &key_32);
            self.ring_cursor = (cursor + 1) % self.config.ram_capacity;
        }
        self.evict_cursor = 0;
        Ok(unexpired)
    }

    /// Returns the store's active configuration.
    #[inline]
    pub const fn config(&self) -> TtlIdemConfig {
        self.config
    }

    /// Number of currently live entries held in the hot RAM ring.
    #[inline]
    pub const fn ram_len(&self) -> usize {
        self.ram_live
    }

    /// Configured maximum capacity of the hot RAM ring.
    #[inline]
    pub const fn ram_capacity(&self) -> usize {
        self.config.ram_capacity
    }

    /// Number of spilled expiry records currently tracked in `zr-state`.
    #[inline]
    pub const fn spilled_count(&self) -> u64 {
        self.spilled_count
    }

    /// Fixed byte size of the partitioned counting Bloom filter.
    #[inline]
    pub fn bloom_bytes(&self) -> usize {
        self.bloom.byte_len()
    }

    /// Total cached reply bytes currently held inside the hot RAM ring.
    #[inline]
    pub const fn ram_reply_bytes(&self) -> usize {
        self.ram_reply_bytes
    }

    /// Estimated total RAM footprint in bytes across the hot RAM ring, index
    /// table, reply buffers, and counting Bloom filter.
    pub fn estimated_ram_bytes(&self) -> usize {
        let ring_struct_bytes = self.ring.capacity() * std::mem::size_of::<RamSlot>();
        let index_bytes = self.index_table.len() * std::mem::size_of::<u32>();
        let reply_cap_bytes: usize = self.ring.iter().map(|s| s.reply.capacity()).sum();
        ring_struct_bytes
            .saturating_add(index_bytes)
            .saturating_add(reply_cap_bytes)
            .saturating_add(self.bloom.byte_len())
            .saturating_add(self.scratch_val.capacity())
    }

    /// Returns cumulative observability counters.
    #[inline]
    pub const fn stats(&self) -> TtlIdemStats {
        self.stats
    }

    /// Records `(namespace_id, key_32) -> reply` using the configured default
    /// [`TtlIdemConfig::ttl_ms`].
    pub fn record<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        lsn: Lsn,
        reply: &[u8],
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.record_with_ttl(
            store,
            namespace_id,
            key_32,
            lsn,
            reply,
            now_ms,
            self.config.ttl_ms,
        )
    }

    /// Records `(namespace_id, key_32) -> reply` with an explicit `ttl_ms`.
    ///
    /// Entries with `ttl_ms == 0` are immediately expired and ignored. When the
    /// hot RAM ring rotates over an existing unexpired entry, that entry spills
    /// automatically into `zr-state`.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit key, namespace, LSN, reply, timestamp, and TTL"
    )]
    pub fn record_with_ttl<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        lsn: Lsn,
        reply: &[u8],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), StoreError> {
        if ttl_ms == 0 {
            return Ok(());
        }
        // D147: replies larger than `max_reply_bytes` are never remembered,
        // remove any stale same-key copy, and never evict any other entry.
        if reply.len() > self.config.max_reply_bytes {
            self.forget_entry(store, namespace_id, &key_32)?;
            return Ok(());
        }
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        // If RAM caching is disabled or this reply alone exceeds `ram_max_bytes`,
        // spill directly to `zr-state` without evicting hot RAM ring entries.
        if self.config.ram_capacity == 0
            || self.config.ram_max_bytes == 0
            || reply.len() > self.config.ram_max_bytes
        {
            let removed_from_ring = if self.config.ram_capacity > 0
                && let Ok((pos, slot_idx)) = self.find_ram_probe(namespace_id, &key_32)
            {
                let idx = slot_idx as usize;
                self.delete_ram_hash_at(pos);
                self.ram_reply_bytes = self
                    .ram_reply_bytes
                    .saturating_sub(self.ring[idx].reply.len());
                self.ring[idx].occupied = false;
                release_slot_reply(&mut self.ring[idx].reply);
                self.ram_live -= 1;
                self.bloom.remove(namespace_id, &key_32);
                self.advance_evict_cursor();
                true
            } else {
                false
            };
            if self.ram_overflow_count > 0 && !removed_from_ring {
                let _ = self.delete_overflow_ram_entry(store, namespace_id, &key_32)?;
            }
            let replaced =
                self.spill_to_store(store, namespace_id, &key_32, expires_at_ms, lsn, reply)?;
            if !replaced {
                self.bloom.insert(namespace_id, &key_32);
            }
            return Ok(());
        }

        // Update in place if this key is already resident in the hot RAM ring.
        if let Ok((_, slot_idx)) = self.find_ram_probe(namespace_id, &key_32) {
            let idx = slot_idx as usize;
            let old_exp = self.ring[idx].expires_at_ms;
            let old_len = self.ring[idx].reply.len();
            if expires_at_ms < old_exp && self.spilled_count > 0 {
                let _ = self.delete_shadowed_spilled_entry(store, namespace_id, &key_32)?;
            }
            let mut projected = self
                .ram_reply_bytes
                .saturating_sub(old_len)
                .saturating_add(reply.len());
            if projected <= self.config.ram_max_bytes {
                self.persist_ram_slot_to_store(
                    store,
                    namespace_id,
                    &key_32,
                    expires_at_ms,
                    lsn,
                    reply,
                )?;
                let slot = &mut self.ring[idx];
                self.ram_reply_bytes = self.ram_reply_bytes.saturating_sub(old_len);
                slot.expires_at_ms = expires_at_ms;
                slot.lsn = lsn;
                write_reusable_reply(&mut slot.reply, reply);
                self.ram_reply_bytes = self.ram_reply_bytes.saturating_add(slot.reply.len());
                return Ok(());
            }

            // Evict oldest occupied slots (excluding `idx`) in FIFO order until
            // the updated reply fits inside `ram_max_bytes`.
            let cap = self.config.ram_capacity;
            let mut evict_slots: Vec<usize> = Vec::new();
            let mut ev = self.evict_cursor;
            for _ in 0..cap {
                if projected <= self.config.ram_max_bytes {
                    break;
                }
                if ev != idx && self.ring[ev].occupied {
                    projected = projected.saturating_sub(self.ring[ev].reply.len());
                    evict_slots.push(ev);
                }
                ev = (ev + 1) % cap;
            }
            type EvictedSlotMeta = (usize, NamespaceId, [u8; 32], u64, Vec<u8>);
            let mut evicted_meta: Vec<EvictedSlotMeta> = Vec::with_capacity(evict_slots.len());
            for sidx in evict_slots {
                let s = &self.ring[sidx];
                let mut val_buf = Vec::new();
                if s.expires_at_ms > now_ms {
                    encode_value_into(s.expires_at_ms, s.lsn, &s.reply, &mut val_buf)?;
                }
                evicted_meta.push((sidx, s.namespace_id, s.key, s.expires_at_ms, val_buf));
            }
            for &(_, old_ns, old_key, old_exp, _) in &evicted_meta {
                if old_exp <= now_ms {
                    let _ = self.delete_shadowed_spilled_entry(store, old_ns, &old_key)?;
                }
            }
            encode_value_into(expires_at_ms, lsn, reply, &mut self.scratch_val)?;
            let new_ram_key = encode_idem_ram_key(namespace_id, &key_32);
            let next_lsn = Lsn(store.position().0.saturating_add(1));
            let Some(writer) = store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "state store refused RAM-ring idempotency persistence write".into(),
                ));
            };
            for &(_, old_ns, old_key, old_exp, ref old_val_buf) in &evicted_meta {
                writer.delete(self.config.table, &encode_idem_ram_key(old_ns, &old_key));
                if old_exp > now_ms {
                    writer.put(
                        self.config.table,
                        &encode_idem_key(old_ns, &old_key),
                        old_val_buf,
                    );
                    writer.put(
                        self.config.table,
                        &encode_idem_exp_key(old_exp, &old_key, old_ns),
                        &[],
                    );
                }
            }
            writer.put(self.config.table, &new_ram_key, &self.scratch_val);
            store.commit_durable()?;

            for &(sidx, old_ns, old_key, old_exp, _) in &evicted_meta {
                if let Ok((pos, _)) = self.find_ram_probe(old_ns, &old_key) {
                    self.delete_ram_hash_at(pos);
                }
                self.ram_reply_bytes = self
                    .ram_reply_bytes
                    .saturating_sub(self.ring[sidx].reply.len());
                self.ring[sidx].occupied = false;
                release_slot_reply(&mut self.ring[sidx].reply);
                self.ram_live -= 1;
                if old_exp > now_ms {
                    self.spilled_count += 1;
                    self.stats.spilled_total += 1;
                } else {
                    self.bloom.remove(old_ns, &old_key);
                    self.stats.ram_expirations += 1;
                }
            }
            let slot = &mut self.ring[idx];
            self.ram_reply_bytes = self.ram_reply_bytes.saturating_sub(old_len);
            slot.expires_at_ms = expires_at_ms;
            slot.lsn = lsn;
            write_reusable_reply(&mut slot.reply, reply);
            self.ram_reply_bytes = self.ram_reply_bytes.saturating_add(slot.reply.len());
            self.advance_evict_cursor();
            return Ok(());
        }

        if self.ram_overflow_count > 0 {
            let _ = self.delete_overflow_ram_entry(store, namespace_id, &key_32)?;
        }

        // Delete any older shadowed spillover entry for this key so a shorter-TTL
        // RAM entry can never later resurrect a stale longer-TTL spillover copy.
        let _ = self.delete_shadowed_spilled_entry(store, namespace_id, &key_32)?;

        // Collect the slot being rotated at `ring_cursor` (if occupied) plus any
        // additional FIFO slots from `evict_cursor` needed to keep
        // `ram_reply_bytes <= ram_max_bytes`.
        let cap = self.config.ram_capacity;
        let cursor = self.ring_cursor;
        let mut projected = self.ram_reply_bytes;
        let mut evict_slots: Vec<usize> = Vec::new();
        if self.ring[cursor].occupied {
            projected = projected.saturating_sub(self.ring[cursor].reply.len());
            evict_slots.push(cursor);
        }
        let mut ev = self.evict_cursor;
        for _ in 0..cap {
            if projected.saturating_add(reply.len()) <= self.config.ram_max_bytes {
                break;
            }
            if ev != cursor && self.ring[ev].occupied {
                projected = projected.saturating_sub(self.ring[ev].reply.len());
                evict_slots.push(ev);
            }
            ev = (ev + 1) % cap;
        }

        type EvictedSlotMeta = (usize, NamespaceId, [u8; 32], u64, Vec<u8>);
        let mut evicted_meta: Vec<EvictedSlotMeta> = Vec::with_capacity(evict_slots.len());
        for sidx in evict_slots {
            let s = &self.ring[sidx];
            let mut val_buf = Vec::new();
            if s.expires_at_ms > now_ms {
                encode_value_into(s.expires_at_ms, s.lsn, &s.reply, &mut val_buf)?;
            }
            evicted_meta.push((sidx, s.namespace_id, s.key, s.expires_at_ms, val_buf));
        }
        for &(_, old_ns, old_key, old_exp, _) in &evicted_meta {
            if old_exp <= now_ms {
                let _ = self.delete_shadowed_spilled_entry(store, old_ns, &old_key)?;
            }
        }

        encode_value_into(expires_at_ms, lsn, reply, &mut self.scratch_val)?;
        let new_ram_key = encode_idem_ram_key(namespace_id, &key_32);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused RAM-ring idempotency persistence write".into(),
            ));
        };
        for &(_, old_ns, old_key, old_exp, ref old_val_buf) in &evicted_meta {
            writer.delete(self.config.table, &encode_idem_ram_key(old_ns, &old_key));
            if old_exp > now_ms {
                writer.put(
                    self.config.table,
                    &encode_idem_key(old_ns, &old_key),
                    old_val_buf,
                );
                writer.put(
                    self.config.table,
                    &encode_idem_exp_key(old_exp, &old_key, old_ns),
                    &[],
                );
            }
        }
        writer.put(self.config.table, &new_ram_key, &self.scratch_val);
        store.commit_durable()?;

        for &(sidx, old_ns, old_key, old_exp, _) in &evicted_meta {
            if let Ok((pos, _)) = self.find_ram_probe(old_ns, &old_key) {
                self.delete_ram_hash_at(pos);
            }
            self.ram_reply_bytes = self
                .ram_reply_bytes
                .saturating_sub(self.ring[sidx].reply.len());
            self.ring[sidx].occupied = false;
            release_slot_reply(&mut self.ring[sidx].reply);
            self.ram_live -= 1;
            if old_exp > now_ms {
                self.spilled_count += 1;
                self.stats.spilled_total += 1;
            } else {
                self.bloom.remove(old_ns, &old_key);
                self.stats.ram_expirations += 1;
            }
        }

        let empty_pos = match self.find_ram_probe(namespace_id, &key_32) {
            Err(pos) => pos,
            Ok((pos, _)) => pos,
        };
        let slot = &mut self.ring[cursor];
        slot.occupied = true;
        slot.namespace_id = namespace_id;
        slot.key = key_32;
        slot.expires_at_ms = expires_at_ms;
        slot.lsn = lsn;
        write_reusable_reply(&mut slot.reply, reply);
        self.index_table[empty_pos] = cursor as u32;
        self.ram_live += 1;
        self.ram_reply_bytes = self.ram_reply_bytes.saturating_add(slot.reply.len());
        self.bloom.insert(namespace_id, &key_32);

        self.ring_cursor = (cursor + 1) % cap;
        self.advance_evict_cursor();
        Ok(())
    }

    /// Records a batch of `(namespace_id, key_32, lsn, reply)` entries at
    /// `now_ms` using the configured default TTL, coalescing consecutive unseen
    /// keys into single durable `zr-state` records of up to `ram_capacity`
    /// entries while preserving exact [`Self::record_with_ttl`] semantics for
    /// duplicates and overwrites.
    pub fn record_batch<'a, S, I>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        entries: I,
    ) -> Result<usize, StoreError>
    where
        S: StateStore,
        I: IntoIterator<Item = (NamespaceId, [u8; 32], Lsn, &'a [u8])>,
    {
        let ttl_ms = self.config.ttl_ms;
        if ttl_ms == 0 {
            return Ok(entries.into_iter().count());
        }
        let ram_cap = self.config.ram_capacity;
        if ram_cap == 0 || self.config.ram_max_bytes == 0 {
            let mut total = 0usize;
            for (ns, key_32, lsn, reply) in entries {
                self.record_with_ttl(store, ns, key_32, lsn, reply, now_ms, ttl_ms)?;
                total += 1;
            }
            return Ok(total);
        }

        let expires_at_ms = now_ms.saturating_add(ttl_ms);
        let chunk_limit = ram_cap.min(2_048);
        let mut staged: Vec<(NamespaceId, [u8; 32], Lsn, &'a [u8])> =
            Vec::with_capacity(chunk_limit);
        let mut staged_bytes = 0usize;
        let mut old_val_buf = Vec::new();
        let mut total = 0usize;

        let flush_staged = |this: &mut Self,
                            store: &mut S,
                            staged: &mut Vec<(NamespaceId, [u8; 32], Lsn, &'a [u8])>,
                            staged_bytes: &mut usize,
                            old_val_buf: &mut Vec<u8>|
         -> Result<(), StoreError> {
            if staged.is_empty() {
                return Ok(());
            }
            // If any about-to-expire slot could have a shadowed spilled copy,
            // clean those up before opening the coalesced durable batch.
            for j in 0..staged.len() {
                let slot_idx = (this.ring_cursor + j) % ram_cap;
                if this.ring[slot_idx].occupied && this.ring[slot_idx].expires_at_ms <= now_ms {
                    let old_ns = this.ring[slot_idx].namespace_id;
                    let old_key = this.ring[slot_idx].key;
                    let _ = this.delete_shadowed_spilled_entry(store, old_ns, &old_key)?;
                }
            }

            let next_lsn = Lsn(store.position().0.saturating_add(1));
            {
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused batched idempotency write".into(),
                    ));
                };
                for (j, &(ns, ref key_32, lsn, reply)) in staged.iter().enumerate() {
                    let slot_idx = (this.ring_cursor + j) % ram_cap;
                    if this.ring[slot_idx].occupied {
                        let old_ns = this.ring[slot_idx].namespace_id;
                        let old_key = this.ring[slot_idx].key;
                        let old_exp = this.ring[slot_idx].expires_at_ms;
                        let old_lsn = this.ring[slot_idx].lsn;
                        writer.delete(this.config.table, &encode_idem_ram_key(old_ns, &old_key));
                        if old_exp > now_ms {
                            encode_value_into(
                                old_exp,
                                old_lsn,
                                &this.ring[slot_idx].reply,
                                old_val_buf,
                            )?;
                            writer.put(
                                this.config.table,
                                &encode_idem_key(old_ns, &old_key),
                                old_val_buf,
                            );
                            writer.put(
                                this.config.table,
                                &encode_idem_exp_key(old_exp, &old_key, old_ns),
                                &[],
                            );
                        }
                    }
                    encode_value_into(expires_at_ms, lsn, reply, &mut this.scratch_val)?;
                    writer.put(
                        this.config.table,
                        &encode_idem_ram_key(ns, key_32),
                        &this.scratch_val,
                    );
                }
            }
            store.commit_durable()?;

            for &(ns, key_32, lsn, reply) in staged.iter() {
                let cursor = this.ring_cursor;
                if this.ring[cursor].occupied {
                    let old_ns = this.ring[cursor].namespace_id;
                    let old_key = this.ring[cursor].key;
                    let old_exp = this.ring[cursor].expires_at_ms;
                    if let Ok((pos, _)) = this.find_ram_probe(old_ns, &old_key) {
                        this.delete_ram_hash_at(pos);
                    }
                    this.ram_reply_bytes = this
                        .ram_reply_bytes
                        .saturating_sub(this.ring[cursor].reply.len());
                    this.ring[cursor].occupied = false;
                    release_slot_reply(&mut this.ring[cursor].reply);
                    this.ram_live -= 1;
                    if old_exp > now_ms {
                        this.spilled_count += 1;
                        this.stats.spilled_total += 1;
                    } else {
                        this.bloom.remove(old_ns, &old_key);
                        this.stats.ram_expirations += 1;
                    }
                }
                let empty_pos = match this.find_ram_probe(ns, &key_32) {
                    Err(pos) => pos,
                    Ok((pos, _)) => pos,
                };
                let slot = &mut this.ring[cursor];
                slot.occupied = true;
                slot.namespace_id = ns;
                slot.key = key_32;
                slot.expires_at_ms = expires_at_ms;
                slot.lsn = lsn;
                write_reusable_reply(&mut slot.reply, reply);
                this.index_table[empty_pos] = cursor as u32;
                this.ram_live += 1;
                this.ram_reply_bytes = this.ram_reply_bytes.saturating_add(slot.reply.len());
                this.bloom.insert(ns, &key_32);
                this.ring_cursor = (cursor + 1) % ram_cap;
            }
            this.advance_evict_cursor();
            staged.clear();
            *staged_bytes = 0;
            Ok(())
        };

        let mut staged_hashes: std::collections::HashSet<(NamespaceId, [u8; 32])> =
            std::collections::HashSet::with_capacity(chunk_limit);
        for (ns, key_32, lsn, reply) in entries {
            let exceeds_limits = reply.len() > self.config.max_reply_bytes
                || reply.len() > self.config.ram_max_bytes
                || self
                    .ram_reply_bytes
                    .saturating_add(staged_bytes)
                    .saturating_add(reply.len())
                    > self.config.ram_max_bytes;
            if exceeds_limits {
                flush_staged(
                    self,
                    store,
                    &mut staged,
                    &mut staged_bytes,
                    &mut old_val_buf,
                )?;
                staged_hashes.clear();
                self.record_with_ttl(store, ns, key_32, lsn, reply, now_ms, ttl_ms)?;
                total += 1;
                continue;
            }
            let collides_in_staged = staged_hashes.contains(&(ns, key_32));
            let existing_in_store = !collides_in_staged
                && self.bloom.may_contain(ns, &key_32)
                && (self.find_ram_probe(ns, &key_32).is_ok()
                    || (self.ram_overflow_count > 0 && {
                        let ram_k = encode_idem_ram_key(ns, &key_32);
                        self.scratch_val.clear();
                        store
                            .version()
                            .get(self.config.table, &ram_k, &mut self.scratch_val)?
                    })
                    || (self.spilled_count > 0 && {
                        let idem_k = encode_idem_key(ns, &key_32);
                        self.scratch_val.clear();
                        store
                            .version()
                            .get(self.config.table, &idem_k, &mut self.scratch_val)?
                    }));
            if collides_in_staged || existing_in_store {
                flush_staged(
                    self,
                    store,
                    &mut staged,
                    &mut staged_bytes,
                    &mut old_val_buf,
                )?;
                staged_hashes.clear();
                self.record_with_ttl(store, ns, key_32, lsn, reply, now_ms, ttl_ms)?;
            } else {
                staged_hashes.insert((ns, key_32));
                staged_bytes = staged_bytes.saturating_add(reply.len());
                staged.push((ns, key_32, lsn, reply));
                if staged.len() >= chunk_limit {
                    flush_staged(
                        self,
                        store,
                        &mut staged,
                        &mut staged_bytes,
                        &mut old_val_buf,
                    )?;
                    staged_hashes.clear();
                }
            }
            total += 1;
        }
        flush_staged(
            self,
            store,
            &mut staged,
            &mut staged_bytes,
            &mut old_val_buf,
        )?;
        Ok(total)
    }

    /// Looks up `(namespace_id, key_32)` at `now_ms`.
    ///
    /// Checks the counting Bloom filter first (O(1) negative fast path), then
    /// the hot RAM ring, and finally `zr-state` spillover. Lazily expires and
    /// reclaims any entry whose `expires_at_ms <= now_ms`.
    pub fn get<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<IdemHit>, StoreError> {
        if !self.bloom.may_contain(namespace_id, &key_32) {
            self.stats.bloom_negatives += 1;
            return Ok(None);
        }

        // 1. Hot RAM ring lookup.
        if self.config.ram_capacity > 0
            && let Ok((pos, slot_idx)) = self.find_ram_probe(namespace_id, &key_32)
        {
            let idx = slot_idx as usize;
            if self.ring[idx].expires_at_ms > now_ms {
                self.stats.ram_hits += 1;
                return Ok(Some(IdemHit {
                    lsn: self.ring[idx].lsn,
                    expires_at_ms: self.ring[idx].expires_at_ms,
                    reply: self.ring[idx].reply.clone(),
                    from_spillover: false,
                }));
            }
            // Lazy expiration in RAM (also clean up any shadowed spillover entry).
            self.delete_ram_hash_at(pos);
            self.ram_reply_bytes = self
                .ram_reply_bytes
                .saturating_sub(self.ring[idx].reply.len());
            self.ring[idx].occupied = false;
            release_slot_reply(&mut self.ring[idx].reply);
            self.ram_live -= 1;
            self.advance_evict_cursor();
            self.bloom.remove(namespace_id, &key_32);
            self.stats.lazy_expirations += 1;
            self.delete_ram_slot_from_store(store, namespace_id, &key_32)?;
            let _ = self.delete_shadowed_spilled_entry(store, namespace_id, &key_32)?;
            return Ok(None);
        }

        if self.ram_overflow_count > 0 {
            let ram_key = encode_idem_ram_key(namespace_id, &key_32);
            self.scratch_val.clear();
            if store
                .version()
                .get(self.config.table, &ram_key, &mut self.scratch_val)?
            {
                let (expires_at_ms, lsn, reply) = decode_value(&self.scratch_val)?;
                if expires_at_ms > now_ms {
                    self.stats.ram_hits += 1;
                    return Ok(Some(IdemHit {
                        lsn,
                        expires_at_ms,
                        reply,
                        from_spillover: false,
                    }));
                }
                self.delete_ram_slot_from_store(store, namespace_id, &key_32)?;
                self.ram_overflow_count = self.ram_overflow_count.saturating_sub(1);
                self.bloom.remove(namespace_id, &key_32);
                self.stats.lazy_expirations += 1;
                let _ = self.delete_shadowed_spilled_entry(store, namespace_id, &key_32)?;
                return Ok(None);
            }
        }

        // 2. Spillover lookup in `zr-state` (only if anything has spilled).
        if self.spilled_count == 0 {
            self.stats.bloom_false_positives += 1;
            return Ok(None);
        }

        let idem_key = encode_idem_key(namespace_id, &key_32);
        self.scratch_val.clear();
        let found = store
            .version()
            .get(self.config.table, &idem_key, &mut self.scratch_val)?;
        if !found {
            self.stats.bloom_false_positives += 1;
            return Ok(None);
        }

        let (expires_at_ms, lsn, reply) = decode_value(&self.scratch_val)?;
        if expires_at_ms > now_ms {
            self.stats.spillover_hits += 1;
            return Ok(Some(IdemHit {
                lsn,
                expires_at_ms,
                reply,
                from_spillover: true,
            }));
        }

        // Lazy expiration in spillover: delete both primary and expiry index keys.
        let exp_key = encode_idem_exp_key(expires_at_ms, &key_32, namespace_id);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused lazy idempotency expiry deletion".into(),
            ));
        };
        writer.delete(self.config.table, &idem_key);
        writer.delete(self.config.table, &exp_key);
        store.commit_durable()?;

        self.bloom.remove(namespace_id, &key_32);
        self.spilled_count = self.spilled_count.saturating_sub(1);
        self.stats.lazy_expirations += 1;
        Ok(None)
    }

    /// Read-only lookup of `(namespace_id, key_32)` at `now_ms` without
    /// mutating RAM or `zr-state` (expired entries return `Ok(None)`).
    pub fn peek<S: StateStore>(
        &self,
        store: &S,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<IdemHit>, StoreError> {
        if !self.bloom.may_contain(namespace_id, &key_32) {
            return Ok(None);
        }
        if self.config.ram_capacity > 0
            && let Ok((_, slot_idx)) = self.find_ram_probe(namespace_id, &key_32)
        {
            let slot = &self.ring[slot_idx as usize];
            return Ok((slot.expires_at_ms > now_ms).then(|| IdemHit {
                lsn: slot.lsn,
                expires_at_ms: slot.expires_at_ms,
                reply: slot.reply.clone(),
                from_spillover: false,
            }));
        }
        if self.ram_overflow_count > 0 {
            let ram_key = encode_idem_ram_key(namespace_id, &key_32);
            let mut buf = Vec::new();
            if store.version().get(self.config.table, &ram_key, &mut buf)? {
                let (expires_at_ms, lsn, reply) = decode_value(&buf)?;
                return Ok((expires_at_ms > now_ms).then_some(IdemHit {
                    lsn,
                    expires_at_ms,
                    reply,
                    from_spillover: false,
                }));
            }
        }
        if self.spilled_count == 0 {
            return Ok(None);
        }
        let idem_key = encode_idem_key(namespace_id, &key_32);
        let mut buf = Vec::new();
        if !store
            .version()
            .get(self.config.table, &idem_key, &mut buf)?
        {
            return Ok(None);
        }
        let (expires_at_ms, lsn, reply) = decode_value(&buf)?;
        Ok((expires_at_ms > now_ms).then_some(IdemHit {
            lsn,
            expires_at_ms,
            reply,
            from_spillover: true,
        }))
    }

    /// Reclaims up to `max_entries` expired spillover entries (`expires_at_ms <= now_ms`)
    /// from `zr-state` using the time-ordered `idem_exp:` index.
    ///
    /// Returns the number of expiry index entries reclaimed in this batch.
    pub fn expire_batch<S: StateStore>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        max_entries: usize,
    ) -> Result<usize, StoreError> {
        if max_entries == 0 || self.spilled_count == 0 {
            return Ok(0);
        }
        let lo = encode_idem_exp_key(0, &[0u8; 32], NamespaceId::ZERO);
        let hi = encode_idem_exp_key(now_ms, &[0xFFu8; 32], NamespaceId::new(u128::MAX));

        let mut to_reclaim: Vec<(u64, [u8; 32], NamespaceId)> = Vec::new();
        let version = store.version();
        let _ = version.range(
            self.config.table,
            KeyRange::new(
                Bound::Included(lo.as_slice()),
                Bound::Included(hi.as_slice()),
            ),
            max_entries,
            &mut |k, _| {
                if let Some(parsed) = decode_idem_exp_key(k) {
                    to_reclaim.push(parsed);
                }
            },
        )?;
        if to_reclaim.is_empty() {
            return Ok(0);
        }

        // Check each primary `idem:` key before deleting it so a newer
        // unexpired overwrite for the same `(ns, key_32)` is never removed by
        // an older stale `idem_exp:` index entry.
        let mut delete_primary: Vec<[u8; IDEM_KEY_LEN]> = Vec::with_capacity(to_reclaim.len());
        for &(_, ref key_32, ns) in &to_reclaim {
            let pk = encode_idem_key(ns, key_32);
            self.scratch_val.clear();
            if version.get(self.config.table, &pk, &mut self.scratch_val)?
                && decode_value_expiry(&self.scratch_val).is_some_and(|exp| exp <= now_ms)
            {
                delete_primary.push(pk);
            }
        }
        drop(version);

        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused batch idempotency expiration".into(),
            ));
        };
        for &(exp_ms, ref key_32, ns) in &to_reclaim {
            writer.delete(self.config.table, &encode_idem_exp_key(exp_ms, key_32, ns));
        }
        for pk in &delete_primary {
            writer.delete(self.config.table, pk);
        }
        store.commit_durable()?;

        let reclaimed = to_reclaim.len();
        for &(_, ref key_32, ns) in &to_reclaim {
            self.bloom.remove(ns, key_32);
        }
        self.spilled_count = self.spilled_count.saturating_sub(reclaimed as u64);
        self.stats.batch_expirations = self
            .stats
            .batch_expirations
            .saturating_add(reclaimed as u64);
        Ok(reclaimed)
    }

    /// Lists all unexpired idempotency entries belonging strictly to
    /// `namespace_id` across both `zr-state` spillover and the hot RAM ring,
    /// sorted deterministically by `key_32`.
    pub fn list_by_namespace<S: StateStore>(
        &self,
        store: &S,
        namespace_id: NamespaceId,
        now_ms: u64,
    ) -> Result<Vec<IdemRecord>, StoreError> {
        let mut by_key: std::collections::BTreeMap<[u8; 32], IdemRecord> =
            std::collections::BTreeMap::new();

        // 1. Scan only this namespace's spillover prefix `idem:<ns><0..=ff>`.
        let lo = encode_idem_key(namespace_id, &[0u8; 32]);
        let hi = encode_idem_key(namespace_id, &[0xFFu8; 32]);
        let mut decode_err: Option<StoreError> = None;
        let version = store.version();
        let _ = version.range(
            self.config.table,
            KeyRange::new(
                Bound::Included(lo.as_slice()),
                Bound::Included(hi.as_slice()),
            ),
            usize::MAX,
            &mut |k, v| {
                if decode_err.is_some() {
                    return;
                }
                let Some((ns, key_32)) = decode_idem_key(k) else {
                    return;
                };
                if ns != namespace_id {
                    return;
                }
                match decode_value(v) {
                    Ok((expires_at_ms, lsn, reply)) => {
                        if expires_at_ms > now_ms {
                            by_key.insert(
                                key_32,
                                IdemRecord {
                                    namespace_id,
                                    key_32,
                                    lsn,
                                    expires_at_ms,
                                    reply,
                                },
                            );
                        }
                    }
                    Err(err) => decode_err = Some(err),
                }
            },
        )?;
        if let Some(err) = decode_err {
            return Err(err);
        }

        // 2. Overlay live entries from the hot RAM ring (newer than any older
        //    spilled copy for the same key).
        for slot in &self.ring {
            if slot.occupied && slot.namespace_id == namespace_id {
                if slot.expires_at_ms > now_ms {
                    by_key.insert(
                        slot.key,
                        IdemRecord {
                            namespace_id,
                            key_32: slot.key,
                            lsn: slot.lsn,
                            expires_at_ms: slot.expires_at_ms,
                            reply: slot.reply.clone(),
                        },
                    );
                } else {
                    by_key.remove(&slot.key);
                }
            }
        }

        Ok(by_key.into_values().collect())
    }

    /// Returns sorted `(key_32, slot_idx)` references for every occupied RAM
    /// ring slot belonging to `namespace_id` without cloning cached replies.
    pub(crate) fn ring_entries_for_namespace_sorted(
        &self,
        namespace_id: NamespaceId,
    ) -> Vec<([u8; 32], usize)> {
        let mut refs: Vec<([u8; 32], usize)> = self
            .ring
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                (slot.occupied && slot.namespace_id == namespace_id).then_some((slot.key, idx))
            })
            .collect();
        refs.sort_unstable_by_key(|&(key, _)| key);
        refs
    }

    #[inline]
    pub(crate) fn ring_entry_expiry_at(&self, slot_idx: usize) -> Option<u64> {
        self.ring
            .get(slot_idx)
            .filter(|s| s.occupied)
            .map(|s| s.expires_at_ms)
    }

    #[inline]
    pub(crate) fn ring_entry_at(&self, slot_idx: usize) -> Option<IdemRecord> {
        self.ring
            .get(slot_idx)
            .filter(|s| s.occupied)
            .map(|s| IdemRecord {
                namespace_id: s.namespace_id,
                key_32: s.key,
                lsn: s.lsn,
                expires_at_ms: s.expires_at_ms,
                reply: s.reply.clone(),
            })
    }

    /// Imports a single [`IdemRecord`] preserving its exact `expires_at_ms` and
    /// `lsn` relative to `now_ms`.
    ///
    /// Returns `Ok(false)` without mutating state when the record is already
    /// expired (`record.expires_at_ms <= now_ms`).
    pub fn import_entry<S: StateStore>(
        &mut self,
        store: &mut S,
        record: IdemRecord,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if record.expires_at_ms <= now_ms {
            return Ok(false);
        }
        let ttl_ms = record.expires_at_ms - now_ms;
        self.record_with_ttl(
            store,
            record.namespace_id,
            record.key_32,
            record.lsn,
            &record.reply,
            now_ms,
            ttl_ms,
        )?;
        Ok(true)
    }

    /// Imports a batch of [`IdemRecord`]s into spillover in bounded durable
    /// `zr-state` records, preserving each unexpired record's exact
    /// `expires_at_ms` and `lsn` while keeping the counting Bloom filter and
    /// expiry index strictly consistent.
    ///
    /// Already-expired records (`expires_at_ms <= now_ms`) are skipped. Returns
    /// the number of unexpired records written.
    pub fn import_batch<S: StateStore>(
        &mut self,
        store: &mut S,
        records: &[IdemRecord],
        now_ms: u64,
    ) -> Result<usize, StoreError> {
        if records.is_empty() {
            return Ok(0);
        }
        let max_entries = (zr_core::limits::RECORD_ENTRIES / 4).max(1);
        let max_bytes = (zr_core::limits::RECORD_BYTES / 2).max(1);
        let table = self.config.table;
        let mut imported = 0usize;
        let mut start = 0usize;

        while start < records.len() {
            let mut end = start;
            let mut batch_entries = 0usize;
            let mut batch_bytes = 0usize;
            while end < records.len() {
                let rec = &records[end];
                let est_bytes =
                    IDEM_KEY_LEN + IDEM_EXP_KEY_LEN + VALUE_HEADER_LEN + rec.reply.len();
                if batch_entries > 0
                    && (batch_entries >= max_entries
                        || batch_bytes.saturating_add(est_bytes) > max_bytes)
                {
                    break;
                }
                if rec.expires_at_ms > now_ms {
                    batch_entries += 1;
                    batch_bytes = batch_bytes.saturating_add(est_bytes);
                }
                end += 1;
            }

            let slice = &records[start..end];
            start = end;

            // Keep only the last occurrence of each `(namespace_id, key_32)` in this sub-batch.
            let mut last_idx: HashMap<(NamespaceId, [u8; 32]), usize> =
                HashMap::with_capacity(batch_entries);
            for (i, rec) in slice.iter().enumerate() {
                if rec.expires_at_ms > now_ms {
                    last_idx.insert((rec.namespace_id, rec.key_32), i);
                }
            }
            if last_idx.is_empty() {
                continue;
            }

            struct ImportPlan {
                idx: usize,
                too_large: bool,
                in_ring: bool,
                has_overflow: bool,
                replaced: bool,
                old_exp: Option<u64>,
            }
            let mut plan: Vec<ImportPlan> = Vec::with_capacity(last_idx.len());
            {
                let version = store.version();
                for (i, rec) in slice.iter().enumerate() {
                    if last_idx.get(&(rec.namespace_id, rec.key_32)) != Some(&i) {
                        continue;
                    }
                    let too_large = rec.reply.len() > self.config.max_reply_bytes;
                    if !too_large {
                        let _ = u32::try_from(rec.reply.len()).map_err(|_| {
                            StoreError::Invalid("idempotency reply exceeds u32::MAX bytes".into())
                        })?;
                    }
                    let in_ring = self.find_ram_probe(rec.namespace_id, &rec.key_32).is_ok();
                    let has_overflow = !in_ring
                        && self.ram_overflow_count > 0
                        && self.bloom.may_contain(rec.namespace_id, &rec.key_32)
                        && {
                            let ram_k = encode_idem_ram_key(rec.namespace_id, &rec.key_32);
                            self.scratch_val.clear();
                            version.get(table, &ram_k, &mut self.scratch_val)?
                        };
                    let mut replaced = false;
                    let mut old_exp = None;
                    if self.spilled_count > 0
                        && self.bloom.may_contain(rec.namespace_id, &rec.key_32)
                    {
                        let idem_k = encode_idem_key(rec.namespace_id, &rec.key_32);
                        self.scratch_val.clear();
                        if version.get(table, &idem_k, &mut self.scratch_val)? {
                            replaced = true;
                            old_exp = decode_value_expiry(&self.scratch_val);
                        }
                    }
                    if too_large && !in_ring && !has_overflow && !replaced {
                        continue;
                    }
                    plan.push(ImportPlan {
                        idx: i,
                        too_large,
                        in_ring,
                        has_overflow,
                        replaced,
                        old_exp,
                    });
                }
            }
            if plan.is_empty() {
                continue;
            }

            let next_lsn = Lsn(store.position().0.saturating_add(1));
            {
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused batched idempotency import".into(),
                    ));
                };
                for item in &plan {
                    let rec = &slice[item.idx];
                    if item.in_ring || item.has_overflow {
                        writer.delete(table, &encode_idem_ram_key(rec.namespace_id, &rec.key_32));
                    }
                    if item.too_large {
                        if item.replaced {
                            writer.delete(table, &encode_idem_key(rec.namespace_id, &rec.key_32));
                            if let Some(prev_exp) = item.old_exp {
                                writer.delete(
                                    table,
                                    &encode_idem_exp_key(prev_exp, &rec.key_32, rec.namespace_id),
                                );
                            }
                        }
                        continue;
                    }
                    if let Some(prev_exp) = item.old_exp
                        && prev_exp != rec.expires_at_ms
                    {
                        writer.delete(
                            table,
                            &encode_idem_exp_key(prev_exp, &rec.key_32, rec.namespace_id),
                        );
                    }
                    encode_value_into(
                        rec.expires_at_ms,
                        rec.lsn,
                        &rec.reply,
                        &mut self.scratch_val,
                    )?;
                    writer.put(
                        table,
                        &encode_idem_key(rec.namespace_id, &rec.key_32),
                        &self.scratch_val,
                    );
                    writer.put(
                        table,
                        &encode_idem_exp_key(rec.expires_at_ms, &rec.key_32, rec.namespace_id),
                        &[],
                    );
                }
            }
            store.commit_durable()?;

            for item in &plan {
                let rec = &slice[item.idx];
                if item.in_ring
                    && let Ok((pos, slot_idx)) = self.find_ram_probe(rec.namespace_id, &rec.key_32)
                {
                    let slot_idx = slot_idx as usize;
                    self.delete_ram_hash_at(pos);
                    self.ram_reply_bytes = self
                        .ram_reply_bytes
                        .saturating_sub(self.ring[slot_idx].reply.len());
                    self.ring[slot_idx].occupied = false;
                    release_slot_reply(&mut self.ring[slot_idx].reply);
                    self.ram_live -= 1;
                    self.bloom.remove(rec.namespace_id, &rec.key_32);
                }
                if item.has_overflow {
                    self.ram_overflow_count = self.ram_overflow_count.saturating_sub(1);
                    self.bloom.remove(rec.namespace_id, &rec.key_32);
                }
                if item.too_large {
                    if item.replaced {
                        self.spilled_count = self.spilled_count.saturating_sub(1);
                        self.bloom.remove(rec.namespace_id, &rec.key_32);
                    }
                } else {
                    if !item.replaced {
                        self.spilled_count += 1;
                        self.bloom.insert(rec.namespace_id, &rec.key_32);
                    }
                    self.stats.spilled_total += 1;
                    imported += 1;
                }
            }
            self.advance_evict_cursor();
        }
        Ok(imported)
    }

    /// Purges every idempotency entry belonging to `namespace_id` from both
    /// the hot RAM ring and `zr-state` spillover (including expiry index keys)
    /// in strictly `O(N_tenant)` paged batches without scanning other tenants'
    /// `idem_exp:` keys, updating the counting Bloom filter without disturbing
    /// any other namespace.
    ///
    /// Returns the total number of RAM, spilled primary, and overflow entries removed.
    pub fn purge_namespace<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
    ) -> Result<usize, StoreError> {
        self.purge_namespace_bounded(store, namespace_id, DEFAULT_IDEM_PURGE_BATCH)
    }

    /// Bounded variant of [`Self::purge_namespace`] that deletes at most
    /// `batch_limit` primary/expiry or RAM-ring entries per durable commit
    /// (clamped to `1..=zr_core::limits::RECORD_ENTRIES / 2`) and steps `store`
    /// after each batch.
    pub fn purge_namespace_bounded<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        batch_limit: usize,
    ) -> Result<usize, StoreError> {
        let max_pairs = (zr_core::limits::RECORD_ENTRIES / 2).max(1);
        let batch_cap = batch_limit.clamp(1, max_pairs);
        let table = self.config.table;

        // 1. Evict matching entries from the hot RAM ring and record their exact keys
        //    so Step 3 only decrements Bloom counters for overflow `idem_ram:` keys.
        let mut removed_ram = 0usize;
        let mut removed_from_ring: HashSet<[u8; 32]> = HashSet::new();
        for idx in 0..self.ring.len() {
            if self.ring[idx].occupied && self.ring[idx].namespace_id == namespace_id {
                let key_32 = self.ring[idx].key;
                if let Ok((pos, _)) = self.find_ram_probe(namespace_id, &key_32) {
                    self.delete_ram_hash_at(pos);
                }
                self.ram_reply_bytes = self
                    .ram_reply_bytes
                    .saturating_sub(self.ring[idx].reply.len());
                self.ring[idx].occupied = false;
                release_slot_reply(&mut self.ring[idx].reply);
                self.ram_live -= 1;
                self.bloom.remove(namespace_id, &key_32);
                removed_from_ring.insert(key_32);
                removed_ram += 1;
            }
        }
        self.advance_evict_cursor();

        // 2. Page strictly `idem:<namespace_id><00..=FF>` in bounded batches,
        //    deriving each exact `idem_exp:` key directly from value bytes 1..9
        //    without ever scanning other tenants' `idem_exp:` entries.
        let lo = encode_idem_key(namespace_id, &[0u8; 32]);
        let hi = encode_idem_key(namespace_id, &[0xFFu8; 32]);
        let mut pk_cursor = [0u8; IDEM_KEY_LEN];
        let mut has_pk_cursor = false;
        let mut pk_batch: Vec<([u8; 32], Option<u64>)> = Vec::with_capacity(batch_cap.min(512));
        let mut removed_spilled = 0usize;

        loop {
            pk_batch.clear();
            let mut visited = 0usize;
            let version = store.version();
            let prev_pk_cursor = pk_cursor;
            let lo_bound = if has_pk_cursor {
                Bound::Excluded(prev_pk_cursor.as_slice())
            } else {
                Bound::Included(lo.as_slice())
            };
            let done = version.range(
                table,
                KeyRange::new(lo_bound, Bound::Included(hi.as_slice())),
                batch_cap,
                &mut |k, v| {
                    visited += 1;
                    if let Some((ns, key_32)) = decode_idem_key(k)
                        && ns == namespace_id
                    {
                        pk_cursor.copy_from_slice(k);
                        has_pk_cursor = true;
                        let exp_ms = decode_value_expiry(v);
                        pk_batch.push((key_32, exp_ms));
                    }
                },
            )?;
            drop(version);

            if !pk_batch.is_empty() {
                let next_lsn = Lsn(store.position().0.saturating_add(1));
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused namespace idempotency purge".into(),
                    ));
                };
                for &(ref key_32, exp_ms) in &pk_batch {
                    writer.delete(table, &encode_idem_key(namespace_id, key_32));
                    if let Some(exp) = exp_ms {
                        writer.delete(table, &encode_idem_exp_key(exp, key_32, namespace_id));
                    }
                }
                store.commit_durable()?;

                for &(ref key_32, exp_ms) in &pk_batch {
                    if exp_ms.is_some() {
                        self.bloom.remove(namespace_id, key_32);
                        self.spilled_count = self.spilled_count.saturating_sub(1);
                    }
                }
                removed_spilled += pk_batch.len();
                while store.step()? {}
            }

            if done || visited == 0 {
                break;
            }
        }

        // 3. Page strictly `idem_ram:<namespace_id><00..=FF>` in bounded batches,
        //    decrementing Bloom and `ram_overflow_count` strictly for keys that
        //    were NOT already evicted from `self.ring` in Step 1.
        let ram_lo = encode_idem_ram_key(namespace_id, &[0u8; 32]);
        let ram_hi = encode_idem_ram_key(namespace_id, &[0xFFu8; 32]);
        let mut rk_cursor = [0u8; IDEM_RAM_KEY_LEN];
        let mut has_rk_cursor = false;
        let mut rk_batch: Vec<[u8; 32]> = Vec::with_capacity(batch_cap.min(512));
        let mut overflow_removed = 0usize;

        loop {
            rk_batch.clear();
            let mut visited = 0usize;
            let version = store.version();
            let prev_rk_cursor = rk_cursor;
            let lo_bound = if has_rk_cursor {
                Bound::Excluded(prev_rk_cursor.as_slice())
            } else {
                Bound::Included(ram_lo.as_slice())
            };
            let done = version.range(
                table,
                KeyRange::new(lo_bound, Bound::Included(ram_hi.as_slice())),
                batch_cap,
                &mut |k, _| {
                    visited += 1;
                    if let Some((ns, key_32)) = decode_idem_ram_key(k)
                        && ns == namespace_id
                    {
                        rk_cursor.copy_from_slice(k);
                        has_rk_cursor = true;
                        rk_batch.push(key_32);
                    }
                },
            )?;
            drop(version);

            if !rk_batch.is_empty() {
                let next_lsn = Lsn(store.position().0.saturating_add(1));
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused namespace idempotency RAM purge".into(),
                    ));
                };
                for key_32 in &rk_batch {
                    writer.delete(table, &encode_idem_ram_key(namespace_id, key_32));
                }
                store.commit_durable()?;

                for key_32 in &rk_batch {
                    if !removed_from_ring.contains(key_32) {
                        self.bloom.remove(namespace_id, key_32);
                        self.ram_overflow_count = self.ram_overflow_count.saturating_sub(1);
                        overflow_removed += 1;
                    }
                }
                while store.step()? {}
            }

            if done || visited == 0 {
                break;
            }
        }

        Ok(removed_ram + removed_spilled + overflow_removed)
    }

    fn spill_to_store<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
        expires_at_ms: u64,
        lsn: Lsn,
        reply: &[u8],
    ) -> Result<bool, StoreError> {
        let idem_key = encode_idem_key(namespace_id, key_32);
        let mut replaced = false;
        let mut old_exp: Option<u64> = None;
        if self.spilled_count > 0 && self.bloom.may_contain(namespace_id, key_32) {
            self.scratch_val.clear();
            if store
                .version()
                .get(self.config.table, &idem_key, &mut self.scratch_val)?
            {
                replaced = true;
                old_exp = decode_value_expiry(&self.scratch_val);
            }
        }

        encode_value_into(expires_at_ms, lsn, reply, &mut self.scratch_val)?;
        let exp_key = encode_idem_exp_key(expires_at_ms, key_32, namespace_id);
        let ram_key = encode_idem_ram_key(namespace_id, key_32);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused idempotency spillover write".into(),
            ));
        };
        if let Some(prev_exp) = old_exp
            && prev_exp != expires_at_ms
        {
            writer.delete(
                self.config.table,
                &encode_idem_exp_key(prev_exp, key_32, namespace_id),
            );
        }
        writer.delete(self.config.table, &ram_key);
        writer.put(self.config.table, &idem_key, &self.scratch_val);
        writer.put(self.config.table, &exp_key, &[]);
        store.commit_durable()?;
        if !replaced {
            self.spilled_count += 1;
        }
        self.stats.spilled_total += 1;
        Ok(replaced)
    }

    fn persist_ram_slot_to_store<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
        expires_at_ms: u64,
        lsn: Lsn,
        reply: &[u8],
    ) -> Result<(), StoreError> {
        encode_value_into(expires_at_ms, lsn, reply, &mut self.scratch_val)?;
        let ram_key = encode_idem_ram_key(namespace_id, key_32);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused RAM-ring idempotency persistence write".into(),
            ));
        };
        writer.put(self.config.table, &ram_key, &self.scratch_val);
        store.commit_durable()?;
        Ok(())
    }

    fn delete_ram_slot_from_store<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
    ) -> Result<(), StoreError> {
        let ram_key = encode_idem_ram_key(namespace_id, key_32);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused RAM-ring idempotency deletion".into(),
            ));
        };
        writer.delete(self.config.table, &ram_key);
        store.commit_durable()?;
        Ok(())
    }

    fn delete_overflow_ram_entry<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
    ) -> Result<bool, StoreError> {
        if !self.bloom.may_contain(namespace_id, key_32) {
            return Ok(false);
        }
        let ram_key = encode_idem_ram_key(namespace_id, key_32);
        self.scratch_val.clear();
        if !store
            .version()
            .get(self.config.table, &ram_key, &mut self.scratch_val)?
        {
            return Ok(false);
        }
        self.delete_ram_slot_from_store(store, namespace_id, key_32)?;
        self.ram_overflow_count = self.ram_overflow_count.saturating_sub(1);
        self.bloom.remove(namespace_id, key_32);
        Ok(true)
    }

    fn delete_shadowed_spilled_entry<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
    ) -> Result<bool, StoreError> {
        if self.spilled_count == 0 || !self.bloom.may_contain(namespace_id, key_32) {
            return Ok(false);
        }
        let idem_key = encode_idem_key(namespace_id, key_32);
        self.scratch_val.clear();
        if !store
            .version()
            .get(self.config.table, &idem_key, &mut self.scratch_val)?
        {
            return Ok(false);
        }
        let old_exp = decode_value_expiry(&self.scratch_val);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused shadowed idempotency spillover deletion".into(),
            ));
        };
        writer.delete(self.config.table, &idem_key);
        if let Some(prev_exp) = old_exp {
            writer.delete(
                self.config.table,
                &encode_idem_exp_key(prev_exp, key_32, namespace_id),
            );
        }
        store.commit_durable()?;
        self.spilled_count = self.spilled_count.saturating_sub(1);
        self.bloom.remove(namespace_id, key_32);
        Ok(true)
    }

    fn forget_entry<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
    ) -> Result<(), StoreError> {
        let in_ring =
            self.config.ram_capacity > 0 && self.find_ram_probe(namespace_id, key_32).is_ok();
        let has_overflow = !in_ring
            && self.ram_overflow_count > 0
            && self.bloom.may_contain(namespace_id, key_32)
            && {
                let ram_k = encode_idem_ram_key(namespace_id, key_32);
                self.scratch_val.clear();
                store
                    .version()
                    .get(self.config.table, &ram_k, &mut self.scratch_val)?
            };
        let mut has_spilled = false;
        let mut old_exp = None;
        if self.spilled_count > 0 && self.bloom.may_contain(namespace_id, key_32) {
            let idem_k = encode_idem_key(namespace_id, key_32);
            self.scratch_val.clear();
            if store
                .version()
                .get(self.config.table, &idem_k, &mut self.scratch_val)?
            {
                has_spilled = true;
                old_exp = decode_value_expiry(&self.scratch_val);
            }
        }
        if !in_ring && !has_overflow && !has_spilled {
            return Ok(());
        }
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused idempotency deletion for oversized reply".into(),
            ));
        };
        if in_ring || has_overflow {
            writer.delete(
                self.config.table,
                &encode_idem_ram_key(namespace_id, key_32),
            );
        }
        if has_spilled {
            writer.delete(self.config.table, &encode_idem_key(namespace_id, key_32));
            if let Some(prev_exp) = old_exp {
                writer.delete(
                    self.config.table,
                    &encode_idem_exp_key(prev_exp, key_32, namespace_id),
                );
            }
        }
        store.commit_durable()?;
        if in_ring && let Ok((pos, slot_idx)) = self.find_ram_probe(namespace_id, key_32) {
            let idx = slot_idx as usize;
            self.delete_ram_hash_at(pos);
            self.ram_reply_bytes = self
                .ram_reply_bytes
                .saturating_sub(self.ring[idx].reply.len());
            self.ring[idx].occupied = false;
            release_slot_reply(&mut self.ring[idx].reply);
            self.ram_live -= 1;
            self.bloom.remove(namespace_id, key_32);
            self.advance_evict_cursor();
        }
        if has_overflow {
            self.ram_overflow_count = self.ram_overflow_count.saturating_sub(1);
            self.bloom.remove(namespace_id, key_32);
        }
        if has_spilled {
            self.spilled_count = self.spilled_count.saturating_sub(1);
            self.bloom.remove(namespace_id, key_32);
        }
        Ok(())
    }

    fn advance_evict_cursor(&mut self) {
        let cap = self.config.ram_capacity;
        if cap == 0 || self.ram_live == 0 {
            self.evict_cursor = 0;
            return;
        }
        for _ in 0..cap {
            if self.ring[self.evict_cursor].occupied {
                return;
            }
            self.evict_cursor = (self.evict_cursor + 1) % cap;
        }
    }

    fn clear_ram(&mut self) {
        for slot in &mut self.ring {
            slot.occupied = false;
            release_slot_reply(&mut slot.reply);
        }
        self.index_table.fill(NONE);
        self.ring_cursor = 0;
        self.evict_cursor = 0;
        self.ram_live = 0;
        self.ram_reply_bytes = 0;
    }

    #[inline]
    fn ram_hash(&self, namespace_id: NamespaceId, key_32: &[u8; 32]) -> usize {
        (hash_pair(namespace_id, key_32).0 as usize) & self.index_mask
    }

    #[inline]
    fn find_ram_probe(
        &self,
        namespace_id: NamespaceId,
        key_32: &[u8; 32],
    ) -> Result<(usize, u32), usize> {
        let mut pos = self.ram_hash(namespace_id, key_32);
        loop {
            let entry = self.index_table[pos];
            if entry == NONE {
                return Err(pos);
            }
            let slot = &self.ring[entry as usize];
            if slot.occupied && slot.namespace_id == namespace_id && slot.key == *key_32 {
                return Ok((pos, entry));
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    /// Knuth Algorithm R backward-shift deletion on the fixed RAM ring index.
    fn delete_ram_hash_at(&mut self, pos: usize) {
        let mask = self.index_mask;
        let mut hole = pos;
        let mut cur = (pos + 1) & mask;
        loop {
            let entry = self.index_table[cur];
            if entry == NONE {
                self.index_table[hole] = NONE;
                break;
            }
            let slot = &self.ring[entry as usize];
            let ideal = self.ram_hash(slot.namespace_id, &slot.key);
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            let dist_cur = cur.wrapping_sub(ideal) & mask;
            if dist_hole < dist_cur {
                self.index_table[hole] = entry;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }
}

#[inline]
fn release_slot_reply(reply: &mut Vec<u8>) {
    reply.clear();
    if reply.capacity() > REPLY_BUF_SHRINK_THRESHOLD {
        reply.shrink_to(64);
    }
}

#[inline]
fn write_reusable_reply(dst: &mut Vec<u8>, src: &[u8]) {
    dst.clear();
    dst.extend_from_slice(src);
    if dst.capacity() > src.len().saturating_mul(4).max(REPLY_BUF_SHRINK_THRESHOLD) {
        dst.shrink_to(src.len().max(64));
    }
}

#[cfg(test)]
mod tests {
    use crate::MemStore;

    use super::*;

    fn key_n(n: u64) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&n.to_be_bytes());
        k
    }

    #[test]
    fn ram_ring_spills_and_expires_cleanly() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 4,
            ttl_ms: 1_000,
            bloom_partitions: 4,
            bloom_slice_counters: 256,
            ..TtlIdemConfig::default()
        };
        let mut idem = TtlIdempotencyStore::new(cfg);
        let ns = NamespaceId::new(1);

        for i in 0..10u64 {
            idem.record(
                &mut store,
                ns,
                key_n(i),
                Lsn(i + 1),
                format!("reply-{i}").as_bytes(),
                100,
            )
            .unwrap();
        }
        assert_eq!(idem.ram_len(), 4);
        assert_eq!(idem.spilled_count(), 6);

        // Keys 0..6 hit from spillover, keys 6..10 hit from RAM ring.
        for i in 0..10u64 {
            let hit = idem.get(&mut store, ns, key_n(i), 500).unwrap().unwrap();
            assert_eq!(hit.reply, format!("reply-{i}").as_bytes());
            assert_eq!(hit.from_spillover, i < 6);
        }

        // Absent key filtered in O(1) by counting Bloom filter.
        assert!(idem.get(&mut store, ns, key_n(999), 500).unwrap().is_none());
        assert!(idem.stats().bloom_negatives >= 1);

        // After TTL (t = 1_200), batch expiration reclaims all spilled entries.
        let reclaimed = idem.expire_batch(&mut store, 1_200, 100).unwrap();
        assert_eq!(reclaimed, 6);
        assert_eq!(idem.spilled_count(), 0);

        // RAM entries also expire lazily on lookup after TTL.
        for i in 0..10u64 {
            assert!(idem.get(&mut store, ns, key_n(i), 1_200).unwrap().is_none());
        }
        assert_eq!(idem.ram_len(), 0);
    }

    #[test]
    fn key_reuse_after_ttl_is_preserved_during_stale_expiry_sweep() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 2,
            ttl_ms: 100,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
            ..TtlIdemConfig::default()
        };
        let mut idem = TtlIdempotencyStore::new(cfg);
        let ns = NamespaceId::new(9);

        // Insert key 1 (expires at 100), spill it via keys 2 & 3.
        idem.record(&mut store, ns, key_n(1), Lsn(1), b"old", 0)
            .unwrap();
        idem.record(&mut store, ns, key_n(2), Lsn(2), b"k2", 10)
            .unwrap();
        idem.record(&mut store, ns, key_n(3), Lsn(3), b"k3", 20)
            .unwrap();
        assert_eq!(idem.spilled_count(), 1);

        // After t=100, reuse key 1 with new reply (expires at 250) and spill it too.
        idem.record(&mut store, ns, key_n(1), Lsn(4), b"new", 150)
            .unwrap();
        idem.record(&mut store, ns, key_n(4), Lsn(5), b"k4", 155)
            .unwrap();
        idem.record(&mut store, ns, key_n(5), Lsn(6), b"k5", 160)
            .unwrap();

        // Old exp(100) was already cleaned up on reuse/replacement, so `spilled_count`
        // does not leak, sweeping at t=170 reclaims 0, and new(250) stays intact!
        assert_eq!(idem.spilled_count(), 1);
        let reclaimed = idem.expire_batch(&mut store, 170, 16).unwrap();
        assert_eq!(reclaimed, 0);
        let hit = idem.get(&mut store, ns, key_n(1), 170).unwrap().unwrap();
        assert_eq!(hit.reply, b"new");
        assert_eq!(hit.lsn, Lsn(4));
    }

    #[test]
    fn recover_rebuilds_bloom_and_preserves_spilled_duplicates() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 2,
            ttl_ms: 5_000,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
            ..TtlIdemConfig::default()
        };
        let ns = NamespaceId::new(5);
        let mut idem = TtlIdempotencyStore::new(cfg);
        for i in 0..6u64 {
            idem.record(&mut store, ns, key_n(i), Lsn(i + 1), b"ok", 100)
                .unwrap();
        }
        assert_eq!(idem.spilled_count(), 4);

        // Simulate restart with fresh store instance over the same `zr-state`:
        // both spilled entries (`0..4`) and unspilled RAM-ring entries (`4..6`)
        // are recovered durably.
        let mut restarted = TtlIdempotencyStore::new(cfg);
        let live = restarted.recover(&store, 200).unwrap();
        assert_eq!(live, 6);
        for i in 0..6u64 {
            let hit = restarted
                .get(&mut store, ns, key_n(i), 200)
                .unwrap()
                .unwrap();
            assert_eq!(hit.from_spillover, i < 4);
            assert_eq!(hit.reply, b"ok");
        }
    }

    fn count_exp_keys(store: &MemStore) -> usize {
        let mut count = 0usize;
        let _ = store
            .version()
            .range(
                IDEM_TABLE_ID,
                KeyRange::between(IDEM_EXP_PREFIX, IDEM_EXP_END),
                usize::MAX,
                &mut |k, _| {
                    if decode_idem_exp_key(k).is_some() {
                        count += 1;
                    }
                },
            )
            .unwrap();
        count
    }

    #[test]
    fn spillover_replacement_does_not_leak_spilled_count_exp_keys_or_bloom() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 0,
            ttl_ms: 1_000,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
            ..TtlIdemConfig::default()
        };
        let mut idem = TtlIdempotencyStore::new(cfg);
        let ns = NamespaceId::new(4);
        let k = key_n(77);

        for i in 0..5u64 {
            idem.record_with_ttl(
                &mut store,
                ns,
                k,
                Lsn(i + 1),
                format!("v-{i}").as_bytes(),
                100 * i,
                500 + i * 50,
            )
            .unwrap();
            assert_eq!(idem.spilled_count(), 1);
            assert_eq!(count_exp_keys(&store), 1);
        }

        // Latest value is served and after its expiry both `spilled_count` and
        // the Bloom counters drop cleanly back to zero.
        let hit = idem.get(&mut store, ns, k, 900).unwrap().unwrap();
        assert_eq!(hit.reply, b"v-4");
        let reclaimed = idem.expire_batch(&mut store, 2_000, 16).unwrap();
        assert_eq!(reclaimed, 1);
        assert_eq!(idem.spilled_count(), 0);
        assert_eq!(count_exp_keys(&store), 0);
        assert!(!idem.bloom.may_contain(ns, &k));
    }

    #[test]
    fn shorter_ttl_ram_overwrite_never_resurrects_stale_longer_ttl_spillover() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 2,
            ttl_ms: 10_000,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
            ..TtlIdemConfig::default()
        };
        let mut idem = TtlIdempotencyStore::new(cfg);
        let ns = NamespaceId::new(12);

        // Case 1: Lazy RAM expiration after overwriting a longer-TTL spilled entry.
        idem.record_with_ttl(&mut store, ns, key_n(1), Lsn(1), b"stale-long", 0, 10_000)
            .unwrap();
        idem.record_with_ttl(&mut store, ns, key_n(2), Lsn(2), b"k2", 10, 10_000)
            .unwrap();
        idem.record_with_ttl(&mut store, ns, key_n(3), Lsn(3), b"k3", 20, 10_000)
            .unwrap();
        assert_eq!(idem.spilled_count(), 1);

        // Overwrite key 1 with a shorter TTL (expires at 150) while key 1 is on disk.
        idem.record_with_ttl(&mut store, ns, key_n(1), Lsn(4), b"short-new", 100, 50)
            .unwrap();
        assert_eq!(idem.spilled_count(), 1); // key 2 spilled when key 1 entered RAM; old key 1 deleted.
        assert_eq!(
            idem.get(&mut store, ns, key_n(1), 120)
                .unwrap()
                .unwrap()
                .reply,
            b"short-new"
        );

        // Past t=150 (but well before t=10_000): lazy expiry must NOT resurrect `stale-long`!
        assert!(idem.get(&mut store, ns, key_n(1), 200).unwrap().is_none());
        assert!(idem.get(&mut store, ns, key_n(1), 201).unwrap().is_none());
        assert!(idem.peek(&store, ns, key_n(1), 201).unwrap().is_none());
        let mut raw = Vec::new();
        assert!(
            !store
                .version()
                .get(IDEM_TABLE_ID, &encode_idem_key(ns, &key_n(1)), &mut raw)
                .unwrap()
        );
        assert_eq!(idem.spilled_count(), 1);
        assert_eq!(count_exp_keys(&store), 1);

        // Case 2: RAM ring rotation drop of an expired shorter-TTL entry must also
        // never resurrect an older longer-TTL spillover copy.
        idem.record_with_ttl(&mut store, ns, key_n(10), Lsn(10), b"old-10", 300, 10_000)
            .unwrap();
        idem.record_with_ttl(&mut store, ns, key_n(11), Lsn(11), b"k11", 310, 10_000)
            .unwrap();
        idem.record_with_ttl(&mut store, ns, key_n(12), Lsn(12), b"k12", 320, 10_000)
            .unwrap();
        // Overwrite spilled key 10 with a shorter TTL (expires at 450).
        idem.record_with_ttl(&mut store, ns, key_n(10), Lsn(13), b"short-10", 400, 50)
            .unwrap();
        // Rotate past expired key 10 at t=500 without calling `get` first.
        idem.record_with_ttl(&mut store, ns, key_n(13), Lsn(14), b"k13", 500, 10_000)
            .unwrap();
        idem.record_with_ttl(&mut store, ns, key_n(14), Lsn(15), b"k14", 510, 10_000)
            .unwrap();

        assert!(idem.get(&mut store, ns, key_n(10), 520).unwrap().is_none());
        assert!(idem.peek(&store, ns, key_n(10), 520).unwrap().is_none());
        raw.clear();
        assert!(
            !store
                .version()
                .get(IDEM_TABLE_ID, &encode_idem_key(ns, &key_n(10)), &mut raw)
                .unwrap()
        );
        assert_eq!(idem.spilled_count(), 4);
        assert_eq!(count_exp_keys(&store), 4);
    }

    #[test]
    fn sizing_constructor_meets_target_fp_rate_at_ten_million_keys() {
        let cfg = TtlIdemConfig::for_expected_keys(10_000_000, 0.05);
        assert_eq!(
            cfg.bloom_partitions,
            CountingBloomFilter::for_expected_keys(10_000_000, 0.05).partitions()
        );
        let mut bloom = CountingBloomFilter::new(cfg.bloom_partitions, cfg.bloom_slice_counters);
        let ns = NamespaceId::new(1);
        for i in 0..10_000_000u64 {
            bloom.insert(ns, &key_n(i));
        }
        assert!(bloom.overflow.is_empty());

        let mut negatives = 0usize;
        for i in 10_000_000..10_100_000u64 {
            if !bloom.may_contain(ns, &key_n(i)) {
                negatives += 1;
            }
        }
        let neg_rate = negatives as f64 / 100_000.0;
        assert!(
            neg_rate >= 0.95,
            "negative lookup rate {neg_rate:.5} fell below target 0.95"
        );
        for i in (0..10_000_000u64).step_by(10_000) {
            assert!(bloom.may_contain(ns, &key_n(i)));
        }
    }

    #[test]
    fn overflow_counters_avoid_permanent_saturation_and_clear_cleanly() {
        let ns = NamespaceId::new(2);

        // Guaranteed >255 hits per slot on a compact 4x64 filter.
        let mut small = CountingBloomFilter::new(4, 64);
        for i in 0..25_000u64 {
            small.insert(ns, &key_n(i));
        }
        assert!(
            !small.overflow.is_empty(),
            "expected slots above 255 in overflow map"
        );
        assert!(small.counters.contains(&u8::MAX));
        assert!(small.byte_len() > small.counters.len());
        for i in 0..25_000u64 {
            small.remove(ns, &key_n(i));
        }
        assert!(small.overflow.is_empty());
        assert!(small.counters.iter().all(|&c| c == 0));
        for i in 25_000..26_000u64 {
            assert!(!small.may_contain(ns, &key_n(i)));
        }

        // 10M-key rotating window on the default 64 KiB filter.
        let window = 1_024u64;
        let mut rotating =
            CountingBloomFilter::new(DEFAULT_BLOOM_PARTITIONS, DEFAULT_BLOOM_SLICE_COUNTERS);
        for i in 0..10_000_000u64 {
            rotating.insert(ns, &key_n(i));
            if i >= window {
                rotating.remove(ns, &key_n(i - window));
            }
        }
        for i in (10_000_000 - window)..10_000_000 {
            rotating.remove(ns, &key_n(i));
        }
        assert!(rotating.overflow.is_empty());
        assert!(rotating.counters.iter().all(|&c| c == 0));
        for i in 10_000_000..10_010_000u64 {
            assert!(!rotating.may_contain(ns, &key_n(i)));
        }
    }

    #[test]
    fn ram_max_bytes_spills_fifo_shrinks_buffers_and_recovers_newest_suffix() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let ns = NamespaceId::new(42);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 8,
            ram_max_bytes: 12_000,
            max_reply_bytes: 20_000,
            ttl_ms: 10_000,
            bloom_partitions: 4,
            bloom_slice_counters: 256,
        };
        let mut idem = TtlIdempotencyStore::new(cfg);

        // Two 5,000-byte replies fit in RAM (10,000 <= 12,000).
        let big_a = vec![b'a'; 5_000];
        let big_b = vec![b'b'; 5_000];
        let big_c = vec![b'c'; 5_000];
        idem.record(&mut store, ns, key_n(1), Lsn(1), &big_a, 100)
            .unwrap();
        idem.record(&mut store, ns, key_n(2), Lsn(2), &big_b, 100)
            .unwrap();
        assert_eq!(idem.ram_len(), 2);
        assert_eq!(idem.ram_reply_bytes(), 10_000);
        assert_eq!(idem.spilled_count(), 0);

        // Third 5,000-byte reply evicts oldest (key 1) FIFO and shrinks its buffer.
        idem.record(&mut store, ns, key_n(3), Lsn(3), &big_c, 100)
            .unwrap();
        assert_eq!(idem.ram_len(), 2);
        assert_eq!(idem.ram_reply_bytes(), 10_000);
        assert_eq!(idem.spilled_count(), 1);
        assert!(
            idem.ring[0].reply.capacity() <= 64,
            "evicted oversized buffer must shrink, got {}",
            idem.ring[0].reply.capacity()
        );
        assert!(
            idem.get(&mut store, ns, key_n(1), 200)
                .unwrap()
                .unwrap()
                .from_spillover
        );
        assert!(
            !idem
                .get(&mut store, ns, key_n(2), 200)
                .unwrap()
                .unwrap()
                .from_spillover
        );

        // Reply larger than `ram_max_bytes` (but <= `max_reply_bytes`) spills directly without
        // evicting hot RAM ring entries!
        let direct_spill = vec![b'd'; 15_000];
        idem.record(&mut store, ns, key_n(4), Lsn(4), &direct_spill, 200)
            .unwrap();
        assert_eq!(idem.ram_len(), 2);
        assert_eq!(idem.ram_reply_bytes(), 10_000);
        assert_eq!(idem.spilled_count(), 2);
        assert!(
            idem.get(&mut store, ns, key_n(4), 250)
                .unwrap()
                .unwrap()
                .from_spillover
        );
        assert!(
            !idem
                .get(&mut store, ns, key_n(2), 250)
                .unwrap()
                .unwrap()
                .from_spillover
        );
        assert!(
            !idem
                .get(&mut store, ns, key_n(3), 250)
                .unwrap()
                .unwrap()
                .from_spillover
        );

        // In-place overwrite growing beyond `ram_max_bytes` evicts the other FIFO slot cleanly.
        let grown_2 = vec![b'g'; 9_000];
        idem.record(&mut store, ns, key_n(2), Lsn(5), &grown_2, 300)
            .unwrap();
        assert_eq!(idem.ram_len(), 1);
        assert_eq!(idem.ram_reply_bytes(), 9_000);
        assert!(
            idem.get(&mut store, ns, key_n(3), 350)
                .unwrap()
                .unwrap()
                .from_spillover
        );

        // Overwriting a RAM key with a direct-spill reply removes it from RAM and shrinks its buffer.
        let over_spill = vec![b's'; 14_000];
        idem.record(&mut store, ns, key_n(2), Lsn(6), &over_spill, 400)
            .unwrap();
        assert_eq!(idem.ram_len(), 0);
        assert_eq!(idem.ram_reply_bytes(), 0);
        assert!(idem.ring.iter().all(|s| s.reply.capacity() <= 64));
        assert!(
            idem.get(&mut store, ns, key_n(2), 450)
                .unwrap()
                .unwrap()
                .from_spillover
        );

        // Recovery with tighter `ram_max_bytes` loads only the newest contiguous suffix.
        let small_batch = vec![b'x'; 2_000];
        idem.record(&mut store, ns, key_n(10), Lsn(10), &small_batch, 500)
            .unwrap();
        idem.record(&mut store, ns, key_n(11), Lsn(11), &small_batch, 500)
            .unwrap();
        idem.record(&mut store, ns, key_n(12), Lsn(12), &small_batch, 500)
            .unwrap();
        let tight_cfg = cfg.with_ram_max_bytes(4_500);
        let mut recovered = TtlIdempotencyStore::new(tight_cfg);
        recovered.recover(&store, 550).unwrap();
        assert_eq!(recovered.ram_len(), 2);
        assert_eq!(recovered.ram_reply_bytes(), 4_000);
        assert!(recovered.find_ram_probe(ns, &key_n(11)).is_ok());
        assert!(recovered.find_ram_probe(ns, &key_n(12)).is_ok());
        assert!(recovered.find_ram_probe(ns, &key_n(10)).is_err());

        // Lazy expiry and purge release oversized buffers.
        let mut exp_store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let mut exp_idem = TtlIdempotencyStore::new(cfg);
        exp_idem
            .record_with_ttl(&mut exp_store, ns, key_n(20), Lsn(1), &big_a, 100, 50)
            .unwrap();
        exp_idem
            .record_with_ttl(&mut exp_store, ns, key_n(21), Lsn(2), &big_b, 100, 10_000)
            .unwrap();
        assert!(
            exp_idem
                .get(&mut exp_store, ns, key_n(20), 200)
                .unwrap()
                .is_none()
        );
        assert!(exp_idem.ring[0].reply.capacity() <= 64);
        assert!(exp_idem.purge_namespace(&mut exp_store, ns).unwrap() >= 1);
        assert!(exp_idem.ring.iter().all(|s| s.reply.capacity() <= 64));
    }

    #[test]
    fn max_reply_bytes_enforces_d147_without_evicting_other_entries() {
        let mut store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let ns = NamespaceId::new(99);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 4,
            ram_max_bytes: 1_024,
            max_reply_bytes: 100,
            ttl_ms: 5_000,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
        };
        let mut idem = TtlIdempotencyStore::new(cfg);

        // Seed hot RAM entry and spilled entry.
        idem.record(&mut store, ns, key_n(1), Lsn(1), b"keep-1", 100)
            .unwrap();
        idem.record(&mut store, ns, key_n(2), Lsn(2), b"old-2", 100)
            .unwrap();
        idem.import_entry(
            &mut store,
            IdemRecord {
                namespace_id: ns,
                key_32: key_n(3),
                lsn: Lsn(3),
                expires_at_ms: 5_100,
                reply: b"old-3".to_vec(),
            },
            100,
        )
        .unwrap();

        let oversized = vec![b'z'; 101];
        // New oversized key is never remembered and evicts nothing.
        idem.record(&mut store, ns, key_n(9), Lsn(4), &oversized, 100)
            .unwrap();
        assert!(idem.get(&mut store, ns, key_n(9), 200).unwrap().is_none());
        assert_eq!(
            idem.get(&mut store, ns, key_n(1), 200)
                .unwrap()
                .unwrap()
                .reply,
            b"keep-1"
        );

        // Oversized overwrite removes stale same-key copy in RAM (key 2) without touching key 1.
        idem.record(&mut store, ns, key_n(2), Lsn(5), &oversized, 200)
            .unwrap();
        assert!(idem.get(&mut store, ns, key_n(2), 250).unwrap().is_none());
        assert_eq!(
            idem.get(&mut store, ns, key_n(1), 250)
                .unwrap()
                .unwrap()
                .reply,
            b"keep-1"
        );

        // Oversized `import_batch` removes stale spilled copy (key 3) and does not count as imported.
        let imported = idem
            .import_batch(
                &mut store,
                &[IdemRecord {
                    namespace_id: ns,
                    key_32: key_n(3),
                    lsn: Lsn(6),
                    expires_at_ms: 5_100,
                    reply: oversized,
                }],
                200,
            )
            .unwrap();
        assert_eq!(imported, 0);
        assert!(idem.get(&mut store, ns, key_n(3), 250).unwrap().is_none());
        assert_eq!(
            idem.get(&mut store, ns, key_n(1), 250)
                .unwrap()
                .unwrap()
                .reply,
            b"keep-1"
        );
    }
}
