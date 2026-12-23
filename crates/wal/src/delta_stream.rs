//! Causal WAL delta streaming primitives, scope filtering, pre-upload delta
//! compaction, and `N-2`..`N` versioned batch framing.
//!
//! This module provides the storage and wire-framing building blocks for
//! bidirectional causal WAL synchronization across hubs and intermittently
//! connected edge nodes:
//!
//! * [`DeltaCursor`] — canonical 44-byte resumable cursor
//!   (`origin_node: 16B BE || origin_seq: 8B BE || hlc_ts: 20B BE`) whose
//!   lexicographical byte order matches [`Ord`].
//! * [`DeltaScopeFilter`] — matches either an exact `(NamespaceId, KeyScopeId)`
//!   pair or every key scope within a [`NamespaceId`].
//! * [`DeltaRecord`] and [`DeltaBatch`] — causal WAL mutations carrying
//!   [`CausalEnvelope`], `key_scope`, `key`, `payload`, `tombstone`, and
//!   `wire_ver`.
//! * [`DeltaCompactor`] and [`LastWriteWinsCompactor`] — pre-upload compaction
//!   hook for full-value state-replacement mutations coalescing redundant
//!   intermediate updates to hot keys while preserving winning tombstones,
//!   unkeyed records, causal identities, and causal high-water cursors.
//! * [`encode_delta_batch`] / [`decode_delta_batch`] — CRC-32C-protected batch
//!   framing supporting `N-2` ([`DELTA_WIRE_VER_MIN`] = `1`), `N-1`
//!   ([`DELTA_WIRE_VER_PREV`] = `2`), and `N` ([`DELTA_WIRE_VER_CURRENT`] =
//!   `3`), cleanly rejecting frames below `min_supported_ver` with
//!   [`DeltaWireError::UnsupportedWireVersion`].
//!
//! # Batch Wire Layout (`ZRDB`)
//!
//! All three wire versions share a 20-byte header and trailing 4-byte CRC-32C:
//!
//! | bytes | content |
//! |---|---|
//! | `0..4` | magic `ZRDB` ([`DELTA_BATCH_MAGIC`]) |
//! | `4..6` | `wire_ver` (`u16` LE: `1` = `N-2`, `2` = `N-1`, `3` = `N`) |
//! | `6..8` | `flags` (`u16` LE: bit 0 = `has_more`, bit 1 = `filter.key_scope` present, bit 2 = `coalesced`) |
//! | `8..12` | `total_len` (`u32` LE, full frame length including header and CRC) |
//! | `12..20` | `batch_seq` (`u64` LE) |
//! | body | scope filter, `cursor_count` (`u16` LE) + 44B cursors, `record_count` (`u32` LE), version-specific record stream, optional `coalesced_count` (`u32` LE) + 76B [`CoalescedDelta`] entries when bit 2 is set |
//! | `last 4` | CRC-32C (`u32` LE) over all preceding frame bytes |
//!
//! Per-record framing evolves across the `N-2..=N` compatibility window while
//! preserving lossless semantic interoperability:
//!
//! * **Version `1` (`N-2`):** compact record stream (`CausalEnvelope` +
//!   `key_scope` + 1-byte kind + length-prefixed `key` and `payload`).
//! * **Version `2` (`N-1`):** length-prefixed extensible records (`record_len`
//!   + `record_flags` + `CausalEnvelope` + `key_scope` + `key` + `payload`).
//! * **Version `3` (`N`):** adds a batch-level extension slot (`ext_len` +
//!   bytes) plus a trailing per-record CRC-32C checksum on every record.

use std::collections::BTreeMap;
use std::fmt;

use zr_base::{HlcTimestamp, KeyScopeId, NamespaceId, NodeId, crc32c};

use crate::envelope::{
    CausalEnvelope, ENVELOPE_MIN_LEN, EnvelopeDecodeError, decode_enveloped_record,
    encode_enveloped_record,
};

/// Four-byte magic prefix starting every framed [`DeltaBatch`].
pub const DELTA_BATCH_MAGIC: [u8; 4] = *b"ZRDB";

/// Four-byte magic prefix starting the inner delta payload inside a WAL
/// record encoded by [`encode_wal_delta_record`].
pub const DELTA_WAL_RECORD_MAGIC: [u8; 4] = *b"ZRDR";

/// Lowest delta streaming wire version supported by this build (`N - 2`).
pub const DELTA_WIRE_VER_MIN: u16 = 1;

/// Previous delta streaming wire version supported by this build (`N - 1`).
pub const DELTA_WIRE_VER_PREV: u16 = 2;

/// Current delta streaming wire version (`N`).
pub const DELTA_WIRE_VER_CURRENT: u16 = 3;

/// Highest delta streaming wire version supported by this build.
pub const DELTA_WIRE_VER_MAX: u16 = DELTA_WIRE_VER_CURRENT;

/// Fixed prefix length of a framed [`DeltaBatch`]: magic (4) + `wire_ver` (2)
/// + `flags` (2) + `total_len` (4) + `batch_seq` (8).
pub const DELTA_BATCH_HEADER_LEN: usize = 20;

/// Maximum number of records allowed in a single decoded [`DeltaBatch`].
pub const MAX_DELTA_BATCH_RECORDS: usize = 65_536;

/// Maximum number of high-water cursors allowed in a single decoded
/// [`DeltaBatch`].
pub const MAX_DELTA_BATCH_CURSORS: usize = 4_096;

/// Maximum number of [`CoalescedDelta`] metadata entries allowed in a single
/// decoded [`DeltaBatch`].
pub const MAX_DELTA_BATCH_COALESCED: usize = 65_536;

/// Maximum encoded byte length of a single [`DeltaBatch`] frame (64 MiB).
pub const MAX_DELTA_BATCH_BYTES: usize = 64 * 1024 * 1024;

/// Batch header flag bit 0: sender has more matching records queued beyond
/// this batch.
const BATCH_FLAG_HAS_MORE: u16 = 1 << 0;

/// Batch header flag bit 1: `filter.key_scope` (`Some(KeyScopeId)`) is encoded
/// immediately after `filter.namespace_id`.
const BATCH_FLAG_HAS_KEY_SCOPE: u16 = 1 << 1;

/// Batch header flag bit 2: batch belongs to a coalesced compaction wave and
/// carries `coalesced_count` (`u32` LE) followed by `CoalescedDelta` entries
/// between the record stream and the trailing batch CRC-32C.
const BATCH_FLAG_COALESCED: u16 = 1 << 2;

/// All recognized batch header flag bits.
const BATCH_FLAGS_KNOWN: u16 =
    BATCH_FLAG_HAS_MORE | BATCH_FLAG_HAS_KEY_SCOPE | BATCH_FLAG_COALESCED;

/// Per-record flag bit 0 (versions `2` and `3`): record is a deletion
/// tombstone.
const RECORD_FLAG_TOMBSTONE: u16 = 1 << 0;

/// WAL inner delta payload flag bit 0: record is a deletion tombstone.
const WAL_RECORD_FLAG_TOMBSTONE: u8 = 1 << 0;

/// Failure when encoding or decoding a [`DeltaCursor`], [`DeltaScopeFilter`],
/// [`DeltaRecord`], or [`DeltaBatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaWireError {
    /// Input ended before the expected header or frame length arrived.
    Truncated {
        /// Minimum number of bytes required to decode.
        expected: usize,
        /// Actual number of bytes present.
        actual: usize,
    },
    /// Leading magic bytes did not match [`DELTA_BATCH_MAGIC`] or
    /// [`DELTA_WAL_RECORD_MAGIC`].
    BadMagic,
    /// Wire version is outside the allowed `[min_supported, max_supported]`
    /// compatibility window.
    UnsupportedWireVersion {
        /// Wire version observed in the frame or requested for encoding.
        wire_ver: u16,
        /// Minimum wire version accepted.
        min_supported: u16,
        /// Maximum wire version accepted.
        max_supported: u16,
    },
    /// Outer batch or per-record CRC-32C verification failed.
    BadChecksum {
        /// Checksum recorded in the frame.
        expected: u32,
        /// Checksum computed over the frame bytes.
        actual: u32,
    },
    /// Embedded [`CausalEnvelope`] failed validation or decoding.
    InvalidEnvelope(EnvelopeDecodeError),
    /// Frame structure, counts, bounds, or flag bits were invalid.
    Malformed(&'static str),
    /// Extra unread bytes followed a complete encoded structure.
    TrailingBytes {
        /// Expected byte length consumed.
        expected: usize,
        /// Actual slice length provided.
        actual: usize,
    },
}

impl From<EnvelopeDecodeError> for DeltaWireError {
    fn from(err: EnvelopeDecodeError) -> DeltaWireError {
        DeltaWireError::InvalidEnvelope(err)
    }
}

impl fmt::Display for DeltaWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeltaWireError::Truncated { expected, actual } => write!(
                f,
                "truncated delta frame: expected at least {expected} bytes, found {actual}"
            ),
            DeltaWireError::BadMagic => f.write_str("invalid delta frame magic"),
            DeltaWireError::UnsupportedWireVersion {
                wire_ver,
                min_supported,
                max_supported,
            } => write!(
                f,
                "unsupported delta wire version {wire_ver} (supported {min_supported}..={max_supported})"
            ),
            DeltaWireError::BadChecksum { expected, actual } => write!(
                f,
                "delta frame checksum mismatch: expected {expected:#010x}, computed {actual:#010x}"
            ),
            DeltaWireError::InvalidEnvelope(err) => {
                write!(f, "invalid causal envelope in delta frame: {err}")
            }
            DeltaWireError::Malformed(why) => write!(f, "malformed delta frame: {why}"),
            DeltaWireError::TrailingBytes { expected, actual } => write!(
                f,
                "trailing bytes after delta frame: expected {expected} bytes, found {actual}"
            ),
        }
    }
}

impl std::error::Error for DeltaWireError {}

/// Resumable per-origin causal WAL delta cursor.
///
/// Encodes canonically as 44 big-endian bytes (`origin_node: 16` +
/// `origin_seq: 8` + `hlc_ts: 20`) whose lexicographical byte order matches
/// [`Ord`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeltaCursor {
    /// Globally unique origin node that produced the record.
    pub origin_node: NodeId,
    /// Monotonic per-origin sequence number.
    pub origin_seq: u64,
    /// Causal Hybrid Logical Clock timestamp of the record.
    pub hlc_ts: HlcTimestamp,
}

impl DeltaCursor {
    /// Zero cursor representing no committed records from any origin.
    pub const ZERO: DeltaCursor = DeltaCursor {
        origin_node: NodeId::ZERO,
        origin_seq: 0,
        hlc_ts: HlcTimestamp::ZERO,
    };

    /// Exact canonical binary encoding length in bytes (`16 + 8 + 20 = 44`).
    pub const ENCODED_LEN: usize = 44;

    /// Constructs a [`DeltaCursor`] from explicit components.
    pub const fn new(origin_node: NodeId, origin_seq: u64, hlc_ts: HlcTimestamp) -> DeltaCursor {
        DeltaCursor {
            origin_node,
            origin_seq,
            hlc_ts,
        }
    }

    /// Extracts the [`DeltaCursor`] represented by `envelope`.
    pub const fn from_envelope(envelope: &CausalEnvelope) -> DeltaCursor {
        DeltaCursor {
            origin_node: envelope.origin_node,
            origin_seq: envelope.origin_seq,
            hlc_ts: envelope.hlc_ts,
        }
    }

    /// Returns `true` when all cursor fields are zero.
    pub const fn is_zero(self) -> bool {
        self.origin_node.0 == 0
            && self.origin_seq == 0
            && self.hlc_ts.physical_us == 0
            && self.hlc_ts.logical == 0
            && self.hlc_ts.node_id == 0
    }

    /// Encodes this cursor into its canonical 44-byte big-endian
    /// representation whose byte order matches [`Ord`].
    pub const fn to_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let n = self.origin_node.to_be_bytes();
        let s = self.origin_seq.to_be_bytes();
        let h = self.hlc_ts.to_be_bytes();
        [
            n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8], n[9], n[10], n[11], n[12], n[13],
            n[14], n[15], s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], h[0], h[1], h[2], h[3],
            h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15], h[16],
            h[17], h[18], h[19],
        ]
    }

    /// Decodes a cursor from its canonical 44-byte big-endian array.
    pub const fn from_bytes(bytes: [u8; Self::ENCODED_LEN]) -> DeltaCursor {
        let origin_node = NodeId::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let origin_seq = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let hlc_ts = HlcTimestamp::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
            bytes[40], bytes[41], bytes[42], bytes[43],
        ]);
        DeltaCursor {
            origin_node,
            origin_seq,
            hlc_ts,
        }
    }

    /// Decodes a cursor from a byte slice of exact length [`Self::ENCODED_LEN`].
    pub fn from_slice(bytes: &[u8]) -> Option<DeltaCursor> {
        let arr: [u8; Self::ENCODED_LEN] = bytes.try_into().ok()?;
        Some(Self::from_bytes(arr))
    }

    /// Appends the canonical 44-byte encoding of this cursor to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }

    /// Decodes a cursor from the front of `bytes`, returning `(cursor, 44)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(DeltaCursor, usize), DeltaWireError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(DeltaWireError::Truncated {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let cursor = Self::from_slice(&bytes[..Self::ENCODED_LEN])
            .ok_or(DeltaWireError::Malformed("invalid delta cursor slice"))?;
        Ok((cursor, Self::ENCODED_LEN))
    }

    /// Strictly decodes a single [`DeltaCursor`] occupying all of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<DeltaCursor, DeltaWireError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(DeltaWireError::Truncated {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        if bytes.len() > Self::ENCODED_LEN {
            return Err(DeltaWireError::TrailingBytes {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let (cursor, _) = Self::decode_prefix(bytes)?;
        Ok(cursor)
    }
}

const _: () =
    assert!(DeltaCursor::ENCODED_LEN == NodeId::ENCODED_LEN + 8 + HlcTimestamp::ENCODED_LEN);
const _: () = assert!(DeltaCursor::ENCODED_LEN == 44);

impl fmt::Display for DeltaCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}#{}@{}",
            self.origin_node, self.origin_seq, self.hlc_ts
        )
    }
}

/// Causal identity and idempotency key of a mutation dropped during pre-upload
/// delta compaction.
///
/// Encodes canonically as 76 bytes: the 44-byte [`DeltaCursor`] followed by the
/// 32-byte `idempotency_key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoalescedDelta {
    /// Globally unique origin node that produced the coalesced record.
    pub origin_node: NodeId,
    /// Monotonic per-origin sequence number of the coalesced record.
    pub origin_seq: u64,
    /// Causal Hybrid Logical Clock timestamp of the coalesced record.
    pub hlc_ts: HlcTimestamp,
    /// 256-bit caller idempotency key of the coalesced record.
    pub idempotency_key: [u8; 32],
}

impl CoalescedDelta {
    /// Exact canonical binary encoding length in bytes (`44 + 32 = 76`).
    pub const ENCODED_LEN: usize = DeltaCursor::ENCODED_LEN + 32;

    /// Constructs a [`CoalescedDelta`] from explicit components.
    pub const fn new(
        origin_node: NodeId,
        origin_seq: u64,
        hlc_ts: HlcTimestamp,
        idempotency_key: [u8; 32],
    ) -> CoalescedDelta {
        CoalescedDelta {
            origin_node,
            origin_seq,
            hlc_ts,
            idempotency_key,
        }
    }

    /// Extracts the [`CoalescedDelta`] token represented by `envelope`.
    pub const fn from_envelope(envelope: &CausalEnvelope) -> CoalescedDelta {
        CoalescedDelta {
            origin_node: envelope.origin_node,
            origin_seq: envelope.origin_seq,
            hlc_ts: envelope.hlc_ts,
            idempotency_key: envelope.idempotency_key,
        }
    }

    /// Extracts the [`CoalescedDelta`] token represented by `record`.
    pub const fn from_record(record: &DeltaRecord) -> CoalescedDelta {
        Self::from_envelope(&record.envelope)
    }

    /// Returns the underlying [`DeltaCursor`] of this coalesced entry.
    pub const fn cursor(self) -> DeltaCursor {
        DeltaCursor {
            origin_node: self.origin_node,
            origin_seq: self.origin_seq,
            hlc_ts: self.hlc_ts,
        }
    }

    /// Encodes this coalesced entry into its canonical 76-byte representation.
    pub const fn to_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let cursor = self.cursor().to_bytes();
        let mut out = [0u8; Self::ENCODED_LEN];
        let mut i = 0;
        while i < DeltaCursor::ENCODED_LEN {
            out[i] = cursor[i];
            i += 1;
        }
        let mut j = 0;
        while j < 32 {
            out[DeltaCursor::ENCODED_LEN + j] = self.idempotency_key[j];
            j += 1;
        }
        out
    }

    /// Decodes a coalesced entry from its canonical 76-byte array.
    pub const fn from_bytes(bytes: [u8; Self::ENCODED_LEN]) -> CoalescedDelta {
        let mut cursor_bytes = [0u8; DeltaCursor::ENCODED_LEN];
        let mut i = 0;
        while i < DeltaCursor::ENCODED_LEN {
            cursor_bytes[i] = bytes[i];
            i += 1;
        }
        let mut idempotency_key = [0u8; 32];
        let mut j = 0;
        while j < 32 {
            idempotency_key[j] = bytes[DeltaCursor::ENCODED_LEN + j];
            j += 1;
        }
        let cursor = DeltaCursor::from_bytes(cursor_bytes);
        CoalescedDelta {
            origin_node: cursor.origin_node,
            origin_seq: cursor.origin_seq,
            hlc_ts: cursor.hlc_ts,
            idempotency_key,
        }
    }

    /// Appends the canonical 76-byte encoding of this coalesced entry to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }

    /// Decodes a [`CoalescedDelta`] from the front of `bytes`, returning
    /// `(entry, 76)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(CoalescedDelta, usize), DeltaWireError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(DeltaWireError::Truncated {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let arr: [u8; Self::ENCODED_LEN] = bytes[..Self::ENCODED_LEN]
            .try_into()
            .map_err(|_| DeltaWireError::Malformed("invalid coalesced delta slice"))?;
        Ok((Self::from_bytes(arr), Self::ENCODED_LEN))
    }
}

const _: () = assert!(CoalescedDelta::ENCODED_LEN == 76);

/// Scope filter selecting which causal WAL deltas traverse a replication link.
///
/// Matches either an exact `(namespace_id, key_scope)` pair when
/// `key_scope == Some(scope)`, or every key scope within `namespace_id` when
/// `key_scope == None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeltaScopeFilter {
    /// Namespace identifier to synchronize.
    pub namespace_id: NamespaceId,
    /// Optional key scope within `namespace_id`; `None` matches all key scopes
    /// belonging to `namespace_id`.
    pub key_scope: Option<KeyScopeId>,
}

impl DeltaScopeFilter {
    /// Creates a filter matching every key scope inside `namespace_id`.
    pub const fn namespace(namespace_id: NamespaceId) -> DeltaScopeFilter {
        DeltaScopeFilter {
            namespace_id,
            key_scope: None,
        }
    }

    /// Creates a filter matching only `(namespace_id, key_scope)`.
    pub const fn scoped(namespace_id: NamespaceId, key_scope: KeyScopeId) -> DeltaScopeFilter {
        DeltaScopeFilter {
            namespace_id,
            key_scope: Some(key_scope),
        }
    }

    /// Returns `true` if `(namespace_id, key_scope)` satisfies this filter.
    pub const fn matches(self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> bool {
        if self.namespace_id.0 != namespace_id.0 {
            return false;
        }
        match self.key_scope {
            Some(required) => required.0 == key_scope.0,
            None => true,
        }
    }

    /// Returns `true` if `record` satisfies this filter.
    pub fn matches_record(&self, record: &DeltaRecord) -> bool {
        self.matches(record.envelope.namespace_id, record.key_scope)
    }

    /// Computes the narrowest filter accepted by both `self` and `other`, or
    /// `None` if the two filters are disjoint.
    pub const fn intersect(self, other: DeltaScopeFilter) -> Option<DeltaScopeFilter> {
        if self.namespace_id.0 != other.namespace_id.0 {
            return None;
        }
        let key_scope = match (self.key_scope, other.key_scope) {
            (None, None) => None,
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (Some(a), Some(b)) if a.0 == b.0 => Some(a),
            (Some(_), Some(_)) => return None,
        };
        Some(DeltaScopeFilter {
            namespace_id: self.namespace_id,
            key_scope,
        })
    }

    /// Exact encoded byte length of this filter (`17` when `key_scope` is
    /// `None`, `33` when `Some`).
    pub const fn encoded_len(&self) -> usize {
        if self.key_scope.is_some() { 33 } else { 17 }
    }

    /// Appends canonical binary framing of this filter to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_len());
        out.extend_from_slice(&self.namespace_id.to_be_bytes());
        match self.key_scope {
            Some(ks) => {
                out.push(1);
                out.extend_from_slice(&ks.to_be_bytes());
            }
            None => {
                out.push(0);
            }
        }
    }

    /// Decodes a [`DeltaScopeFilter`] prefix from `bytes`, returning
    /// `(filter, bytes_consumed)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(DeltaScopeFilter, usize), DeltaWireError> {
        if bytes.len() < 17 {
            return Err(DeltaWireError::Truncated {
                expected: 17,
                actual: bytes.len(),
            });
        }
        let namespace_id = NamespaceId::from_slice(&bytes[0..16])
            .ok_or(DeltaWireError::Malformed("invalid filter namespace slice"))?;
        match bytes[16] {
            0 => Ok((
                DeltaScopeFilter {
                    namespace_id,
                    key_scope: None,
                },
                17,
            )),
            1 => {
                if bytes.len() < 33 {
                    return Err(DeltaWireError::Truncated {
                        expected: 33,
                        actual: bytes.len(),
                    });
                }
                let key_scope = KeyScopeId::from_slice(&bytes[17..33])
                    .ok_or(DeltaWireError::Malformed("invalid filter key_scope slice"))?;
                Ok((
                    DeltaScopeFilter {
                        namespace_id,
                        key_scope: Some(key_scope),
                    },
                    33,
                ))
            }
            _ => Err(DeltaWireError::Malformed(
                "invalid key_scope presence tag in delta scope filter",
            )),
        }
    }

    /// Strictly decodes a single [`DeltaScopeFilter`] occupying all of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<DeltaScopeFilter, DeltaWireError> {
        let (filter, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(DeltaWireError::TrailingBytes {
                expected: consumed,
                actual: bytes.len(),
            });
        }
        Ok(filter)
    }
}

/// One causal WAL delta mutation scoped to `(namespace_id, key_scope, key)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeltaRecord {
    /// Canonical causal metadata envelope (namespace, HLC, origin node/seq,
    /// idempotency key, and optional base cursor).
    pub envelope: CausalEnvelope,
    /// Key scope owning this mutation (unit of encryption and scope-level
    /// delta filtering).
    pub key_scope: KeyScopeId,
    /// Logical key mutated within `(namespace_id, key_scope)`.
    pub key: Vec<u8>,
    /// Serialized mutation payload (empty for bare tombstones).
    pub payload: Vec<u8>,
    /// `true` when this record is a deletion tombstone that must be preserved
    /// across pre-upload compaction so remote peers delete the key cleanly.
    pub tombstone: bool,
    /// Delta streaming wire version associated with this record.
    pub wire_ver: u16,
}

impl DeltaRecord {
    /// Creates a non-tombstone [`DeltaRecord`] tagged with
    /// [`DELTA_WIRE_VER_CURRENT`].
    pub fn new(
        envelope: CausalEnvelope,
        key_scope: KeyScopeId,
        key: Vec<u8>,
        payload: Vec<u8>,
    ) -> DeltaRecord {
        DeltaRecord {
            envelope,
            key_scope,
            key,
            payload,
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        }
    }

    /// Creates a deletion tombstone [`DeltaRecord`] tagged with
    /// [`DELTA_WIRE_VER_CURRENT`].
    pub fn tombstone(envelope: CausalEnvelope, key_scope: KeyScopeId, key: Vec<u8>) -> DeltaRecord {
        DeltaRecord {
            envelope,
            key_scope,
            key,
            payload: Vec::new(),
            tombstone: true,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        }
    }

    /// Overrides the record's associated wire version.
    pub const fn with_wire_ver(mut self, wire_ver: u16) -> DeltaRecord {
        self.wire_ver = wire_ver;
        self
    }

    /// Returns the resumable [`DeltaCursor`] for this record.
    pub const fn cursor(&self) -> DeltaCursor {
        DeltaCursor::from_envelope(&self.envelope)
    }

    /// Returns the owning [`NamespaceId`].
    pub const fn namespace_id(&self) -> NamespaceId {
        self.envelope.namespace_id
    }

    /// Returns the causal [`HlcTimestamp`].
    pub const fn hlc_ts(&self) -> HlcTimestamp {
        self.envelope.hlc_ts
    }

    /// Returns the originating [`NodeId`].
    pub const fn origin_node(&self) -> NodeId {
        self.envelope.origin_node
    }

    /// Returns the per-origin monotonic sequence number.
    pub const fn origin_seq(&self) -> u64 {
        self.envelope.origin_seq
    }

    /// Returns the 256-bit caller idempotency key.
    pub const fn idempotency_key(&self) -> [u8; 32] {
        self.envelope.idempotency_key
    }

    /// Returns `true` when this record matches `filter`.
    pub fn matches_filter(&self, filter: DeltaScopeFilter) -> bool {
        filter.matches_record(self)
    }
}

/// Framed batch of causal WAL delta records exchanged between peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaBatch {
    /// Delta streaming wire version (`DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT`).
    pub wire_ver: u16,
    /// Monotonic per-session batch sequence number.
    pub batch_seq: u64,
    /// Scope filter satisfied by every record in this batch.
    pub filter: DeltaScopeFilter,
    /// Per-origin causal high-water cursors covered by this batch (preserved
    /// even when intermediate mutations were removed by pre-upload compaction).
    pub high_water_cursors: Vec<DeltaCursor>,
    /// Ordered causal delta records carried in this batch.
    pub records: Vec<DeltaRecord>,
    /// `true` when additional records remain queued beyond this batch.
    pub has_more: bool,
    /// `true` when this batch belongs to a wave where a [`DeltaCompactor`]
    /// coalesced away one or more records (sets `BATCH_FLAG_COALESCED` on the
    /// wire).
    pub coalesced: bool,
    /// Causal identity and idempotency-key tokens for records dropped by
    /// pre-upload compaction so receiving peers can suppress duplicates and
    /// retries without replaying superseded payloads.
    pub coalesced_records: Vec<CoalescedDelta>,
}

impl DeltaBatch {
    /// Encodes this batch at `wire_ver` into `out` via [`encode_delta_batch`].
    pub fn encode(&self, wire_ver: u16, out: &mut Vec<u8>) -> Result<(), DeltaWireError> {
        encode_delta_batch(wire_ver, self, out)
    }

    /// Allocates and returns the framed binary encoding of this batch at
    /// `wire_ver`.
    pub fn to_bytes(&self, wire_ver: u16) -> Result<Vec<u8>, DeltaWireError> {
        let mut out = Vec::new();
        encode_delta_batch(wire_ver, self, &mut out)?;
        Ok(out)
    }
}

/// Advances `cursors[cursor.origin_node]` monotonically if `cursor` has a
/// higher `(origin_seq, hlc_ts)` than the recorded cursor for that origin.
pub fn merge_delta_cursor(cursors: &mut BTreeMap<NodeId, DeltaCursor>, cursor: DeltaCursor) {
    if cursor.origin_seq == 0 && cursor.is_zero() {
        return;
    }
    cursors
        .entry(cursor.origin_node)
        .and_modify(|existing| {
            if (cursor.origin_seq, cursor.hlc_ts) > (existing.origin_seq, existing.hlc_ts) {
                *existing = cursor;
            }
        })
        .or_insert(cursor);
}

/// Computes the per-origin causal high-water [`DeltaCursor`] map across
/// `records`.
pub fn compute_high_water_cursors(records: &[DeltaRecord]) -> BTreeMap<NodeId, DeltaCursor> {
    let mut high_water = BTreeMap::new();
    for rec in records {
        merge_delta_cursor(&mut high_water, rec.cursor());
    }
    high_water
}

/// Pre-upload delta compaction hook invoked before transmitting accumulated
/// offline WAL deltas over a replication link.
///
/// # Correctness Contract
///
/// Implementations are **only sound for full-value state-replacement
/// payloads**, where a newer mutation completely supersedes older mutations for
/// the same `(namespace_id, key_scope, key)`. Compaction is **unsound** for
/// operational/incremental deltas (such as counters, appends, or CRDT merge
/// ops) and for per-transition audit or event streams where intermediate
/// records carry observable meaning.
///
/// Every implementation must uphold the following invariants:
///
/// * **Preserve winning tombstones:** records with `record.tombstone == true`
///   that win their key's ordering must be retained so deletions propagate to
///   remote peers.
/// * **Preserve unkeyed records:** records with `record.key.is_empty()` must
///   be passed through untouched.
/// * **Preserve surviving causal identities:** a surviving record's
///   `origin_node`, `origin_seq`, `hlc_ts`, and `idempotency_key` must not be
///   mutated.
///
/// On the wire, batches belonging to a wave in which a compactor dropped
/// records carry `BATCH_FLAG_COALESCED` together with the dropped non-zero-key
/// [`CoalescedDelta`] entries so receivers retain duplicate and retry
/// suppression for coalesced idempotency keys without marking their sequence
/// numbers locally applied.
///
/// See also [`LastWriteWinsCompactor`].
pub trait DeltaCompactor: Send + Sync {
    /// Compacts `records` before transmission, returning the surviving ordered
    /// causal delta records.
    fn compact(&self, records: Vec<DeltaRecord>) -> Vec<DeltaRecord>;
}

/// Pass-through [`DeltaCompactor`] that preserves every delta record verbatim.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDeltaCompactor;

impl NoopDeltaCompactor {
    /// Constructs a [`NoopDeltaCompactor`].
    pub const fn new() -> NoopDeltaCompactor {
        NoopDeltaCompactor
    }
}

impl DeltaCompactor for NoopDeltaCompactor {
    fn compact(&self, records: Vec<DeltaRecord>) -> Vec<DeltaRecord> {
        records
    }
}

/// Result of [`LastWriteWinsCompactor::compact_with_cursors`], pairing the
/// surviving compacted records with the exact pre-compaction per-origin
/// high-water cursors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactedDeltas {
    /// Surviving delta records sorted in deterministic causal order.
    pub records: Vec<DeltaRecord>,
    /// Per-origin causal high-water cursors computed across all input records
    /// prior to compaction.
    pub high_water_cursors: BTreeMap<NodeId, DeltaCursor>,
    /// Number of redundant intermediate mutations eliminated by compaction.
    pub dropped_count: usize,
    /// Causal identities and idempotency keys of mutations eliminated by
    /// compaction, in deterministic sorted order.
    pub coalesced_records: Vec<CoalescedDelta>,
}

/// Built-in Last-Write-Wins pre-upload [`DeltaCompactor`].
///
/// Coalesces redundant intermediate mutations targeting the same
/// `(namespace_id, key_scope, key)` by keeping the single record with the
/// highest `(hlc_ts, origin_seq, origin_node, tombstone)` tuple. Tombstones
/// are retained as first-class winning records (never silently dropped) so
/// deletions propagate cleanly to remote peers, and unkeyed records
/// (`key.is_empty()`) are preserved untouched.
///
/// Only sound under the full-value state-replacement contract documented on
/// [`DeltaCompactor`].
#[derive(Clone, Copy, Debug, Default)]
pub struct LastWriteWinsCompactor;

impl LastWriteWinsCompactor {
    /// Constructs a [`LastWriteWinsCompactor`].
    pub const fn new() -> LastWriteWinsCompactor {
        LastWriteWinsCompactor
    }

    /// Compacts `records` while also returning the pre-compaction per-origin
    /// high-water cursors, count of coalesced intermediate mutations, and the
    /// dropped [`CoalescedDelta`] tokens.
    pub fn compact_with_cursors(&self, records: Vec<DeltaRecord>) -> CompactedDeltas {
        let input_count = records.len();
        let high_water_cursors = compute_high_water_cursors(&records);

        let mut winners: BTreeMap<(NamespaceId, KeyScopeId, Vec<u8>), DeltaRecord> =
            BTreeMap::new();
        let mut unkeyed: Vec<DeltaRecord> = Vec::new();
        let mut coalesced_records: Vec<CoalescedDelta> = Vec::new();

        for rec in records {
            if rec.key.is_empty() {
                unkeyed.push(rec);
                continue;
            }
            let composite_key = (rec.envelope.namespace_id, rec.key_scope, rec.key.clone());
            match winners.get_mut(&composite_key) {
                Some(existing) => {
                    if record_lww_rank(&rec) > record_lww_rank(existing) {
                        let dropped = std::mem::replace(existing, rec);
                        coalesced_records.push(CoalescedDelta::from_record(&dropped));
                    } else {
                        coalesced_records.push(CoalescedDelta::from_record(&rec));
                    }
                }
                None => {
                    winners.insert(composite_key, rec);
                }
            }
        }
        coalesced_records.sort();

        let mut surviving: Vec<DeltaRecord> =
            Vec::with_capacity(winners.len().saturating_add(unkeyed.len()));
        surviving.extend(winners.into_values());
        surviving.extend(unkeyed);
        surviving.sort_by(|a, b| {
            (
                a.envelope.hlc_ts,
                a.envelope.origin_seq,
                a.envelope.origin_node,
                a.envelope.namespace_id,
                a.key_scope,
                a.tombstone,
            )
                .cmp(&(
                    b.envelope.hlc_ts,
                    b.envelope.origin_seq,
                    b.envelope.origin_node,
                    b.envelope.namespace_id,
                    b.key_scope,
                    b.tombstone,
                ))
                .then_with(|| a.key.cmp(&b.key))
        });

        let dropped_count = input_count.saturating_sub(surviving.len());
        CompactedDeltas {
            records: surviving,
            high_water_cursors,
            dropped_count,
            coalesced_records,
        }
    }
}

impl DeltaCompactor for LastWriteWinsCompactor {
    fn compact(&self, records: Vec<DeltaRecord>) -> Vec<DeltaRecord> {
        self.compact_with_cursors(records).records
    }
}

#[inline]
const fn record_lww_rank(rec: &DeltaRecord) -> (HlcTimestamp, u64, NodeId, bool) {
    (
        rec.envelope.hlc_ts,
        rec.envelope.origin_seq,
        rec.envelope.origin_node,
        rec.tombstone,
    )
}

/// Encodes `batch` into `out` using wire format `wire_ver`
/// (`DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT`).
///
/// Rejects unsupported wire versions with
/// [`DeltaWireError::UnsupportedWireVersion`].
pub fn encode_delta_batch(
    wire_ver: u16,
    batch: &DeltaBatch,
    out: &mut Vec<u8>,
) -> Result<(), DeltaWireError> {
    if !(DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT).contains(&wire_ver) {
        return Err(DeltaWireError::UnsupportedWireVersion {
            wire_ver,
            min_supported: DELTA_WIRE_VER_MIN,
            max_supported: DELTA_WIRE_VER_CURRENT,
        });
    }
    if batch.high_water_cursors.len() > MAX_DELTA_BATCH_CURSORS {
        return Err(DeltaWireError::Malformed(
            "delta batch exceeds maximum cursor count",
        ));
    }
    if batch.records.len() > MAX_DELTA_BATCH_RECORDS {
        return Err(DeltaWireError::Malformed(
            "delta batch exceeds maximum record count",
        ));
    }
    if batch.coalesced_records.len() > MAX_DELTA_BATCH_COALESCED {
        return Err(DeltaWireError::Malformed(
            "delta batch exceeds maximum coalesced record count",
        ));
    }
    let cursor_count = u16::try_from(batch.high_water_cursors.len())
        .map_err(|_| DeltaWireError::Malformed("delta batch cursor count exceeds u16"))?;
    let record_count = u32::try_from(batch.records.len())
        .map_err(|_| DeltaWireError::Malformed("delta batch record count exceeds u32"))?;
    let is_coalesced = batch.coalesced || !batch.coalesced_records.is_empty();

    let start = out.len();
    let mut flags: u16 = 0;
    if batch.has_more {
        flags |= BATCH_FLAG_HAS_MORE;
    }
    if batch.filter.key_scope.is_some() {
        flags |= BATCH_FLAG_HAS_KEY_SCOPE;
    }
    if is_coalesced {
        flags |= BATCH_FLAG_COALESCED;
    }

    // Reserve header with placeholder total_len patched after encoding body.
    out.extend_from_slice(&DELTA_BATCH_MAGIC);
    out.extend_from_slice(&wire_ver.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&batch.batch_seq.to_le_bytes());

    // Scope filter.
    out.extend_from_slice(&batch.filter.namespace_id.to_be_bytes());
    if let Some(ks) = batch.filter.key_scope {
        out.extend_from_slice(&ks.to_be_bytes());
    }

    // Per-origin high-water cursors.
    out.extend_from_slice(&cursor_count.to_le_bytes());
    for cursor in &batch.high_water_cursors {
        cursor.encode(out);
    }

    // Record count and optional v3 batch extension header.
    out.extend_from_slice(&record_count.to_le_bytes());
    if wire_ver >= DELTA_WIRE_VER_CURRENT {
        // v3 batch-level extension slot length (`0` currently).
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    // Encode each record according to wire_ver (`N-2` = 1, `N-1` = 2, `N` = 3).
    for rec in &batch.records {
        let key_len = u32::try_from(rec.key.len())
            .map_err(|_| DeltaWireError::Malformed("delta record key exceeds u32"))?;
        let payload_len = u32::try_from(rec.payload.len())
            .map_err(|_| DeltaWireError::Malformed("delta record payload exceeds u32"))?;

        match wire_ver {
            DELTA_WIRE_VER_MIN => {
                // v1 (N-2): compact record stream.
                rec.envelope.encode(out);
                out.extend_from_slice(&rec.key_scope.to_be_bytes());
                out.push(u8::from(rec.tombstone));
                out.extend_from_slice(&key_len.to_le_bytes());
                out.extend_from_slice(&rec.key);
                out.extend_from_slice(&payload_len.to_le_bytes());
                out.extend_from_slice(&rec.payload);
            }
            DELTA_WIRE_VER_PREV => {
                // v2 (N-1): length-prefixed extensible record framing with flags.
                let body_len = 2usize
                    .checked_add(rec.envelope.encoded_len())
                    .and_then(|n| n.checked_add(KeyScopeId::ENCODED_LEN))
                    .and_then(|n| n.checked_add(4))
                    .and_then(|n| n.checked_add(rec.key.len()))
                    .and_then(|n| n.checked_add(4))
                    .and_then(|n| n.checked_add(rec.payload.len()))
                    .ok_or(DeltaWireError::Malformed("delta v2 record length overflow"))?;
                let body_len_u32 = u32::try_from(body_len)
                    .map_err(|_| DeltaWireError::Malformed("delta v2 record exceeds u32"))?;
                let rec_flags: u16 = if rec.tombstone {
                    RECORD_FLAG_TOMBSTONE
                } else {
                    0
                };
                out.extend_from_slice(&body_len_u32.to_le_bytes());
                out.extend_from_slice(&rec_flags.to_le_bytes());
                rec.envelope.encode(out);
                out.extend_from_slice(&rec.key_scope.to_be_bytes());
                out.extend_from_slice(&key_len.to_le_bytes());
                out.extend_from_slice(&rec.key);
                out.extend_from_slice(&payload_len.to_le_bytes());
                out.extend_from_slice(&rec.payload);
            }
            DELTA_WIRE_VER_CURRENT => {
                // v3 (N): length-prefixed extensible record framing + per-record CRC-32C.
                let body_len = 2usize
                    .checked_add(rec.envelope.encoded_len())
                    .and_then(|n| n.checked_add(KeyScopeId::ENCODED_LEN))
                    .and_then(|n| n.checked_add(4))
                    .and_then(|n| n.checked_add(rec.key.len()))
                    .and_then(|n| n.checked_add(4))
                    .and_then(|n| n.checked_add(rec.payload.len()))
                    .ok_or(DeltaWireError::Malformed("delta v3 record length overflow"))?;
                let body_len_u32 = u32::try_from(body_len)
                    .map_err(|_| DeltaWireError::Malformed("delta v3 record exceeds u32"))?;
                let rec_flags: u16 = if rec.tombstone {
                    RECORD_FLAG_TOMBSTONE
                } else {
                    0
                };
                out.extend_from_slice(&body_len_u32.to_le_bytes());
                let rec_body_start = out.len();
                out.extend_from_slice(&rec_flags.to_le_bytes());
                rec.envelope.encode(out);
                out.extend_from_slice(&rec.key_scope.to_be_bytes());
                out.extend_from_slice(&key_len.to_le_bytes());
                out.extend_from_slice(&rec.key);
                out.extend_from_slice(&payload_len.to_le_bytes());
                out.extend_from_slice(&rec.payload);
                let rec_crc = crc32c(&out[rec_body_start..]);
                out.extend_from_slice(&rec_crc.to_le_bytes());
            }
            _ => unreachable!("wire_ver checked above"),
        }
    }

    if is_coalesced {
        let coalesced_count = u32::try_from(batch.coalesced_records.len())
            .map_err(|_| DeltaWireError::Malformed("delta batch coalesced count exceeds u32"))?;
        out.extend_from_slice(&coalesced_count.to_le_bytes());
        for entry in &batch.coalesced_records {
            entry.encode(out);
        }
    }

    let total_len = out
        .len()
        .checked_sub(start)
        .and_then(|n| n.checked_add(4))
        .ok_or(DeltaWireError::Malformed("delta batch length overflow"))?;
    if total_len > MAX_DELTA_BATCH_BYTES {
        out.truncate(start);
        return Err(DeltaWireError::Malformed(
            "delta batch exceeds maximum frame size",
        ));
    }
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| DeltaWireError::Malformed("delta batch length exceeds u32"))?;
    out[start + 8..start + 12].copy_from_slice(&total_len_u32.to_le_bytes());

    let batch_crc = crc32c(&out[start..]);
    out.extend_from_slice(&batch_crc.to_le_bytes());
    Ok(())
}

/// Decodes a framed [`DeltaBatch`] from `bytes`, rejecting any wire version
/// strictly below `min_supported_ver` (or outside this build's
/// [`DELTA_WIRE_VER_MIN`]..=[`DELTA_WIRE_VER_CURRENT`] window) with
/// [`DeltaWireError::UnsupportedWireVersion`].
pub fn decode_delta_batch(
    bytes: &[u8],
    min_supported_ver: u16,
) -> Result<DeltaBatch, DeltaWireError> {
    decode_delta_batch_with_bounds(bytes, min_supported_ver, DELTA_WIRE_VER_CURRENT)
}

/// Decodes a framed [`DeltaBatch`] from `bytes`, enforcing explicit
/// `[min_supported_ver, max_supported_ver]` wire version bounds.
///
/// Rejects frames whose `wire_ver` falls below `min_supported_ver` or above
/// `max_supported_ver` (or outside this build's compiled range) with
/// [`DeltaWireError::UnsupportedWireVersion`].
pub fn decode_delta_batch_with_bounds(
    bytes: &[u8],
    min_supported_ver: u16,
    max_supported_ver: u16,
) -> Result<DeltaBatch, DeltaWireError> {
    if bytes.len() < DELTA_BATCH_HEADER_LEN {
        if bytes.len() >= 4 && bytes[..4] != DELTA_BATCH_MAGIC {
            return Err(DeltaWireError::BadMagic);
        }
        return Err(DeltaWireError::Truncated {
            expected: DELTA_BATCH_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    if bytes[..4] != DELTA_BATCH_MAGIC {
        return Err(DeltaWireError::BadMagic);
    }

    let wire_ver = u16::from_le_bytes([bytes[4], bytes[5]]);
    let effective_min = min_supported_ver.max(DELTA_WIRE_VER_MIN);
    let effective_max = max_supported_ver.min(DELTA_WIRE_VER_CURRENT);
    if effective_min > effective_max || wire_ver < effective_min || wire_ver > effective_max {
        return Err(DeltaWireError::UnsupportedWireVersion {
            wire_ver,
            min_supported: effective_min,
            max_supported: effective_max,
        });
    }

    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if flags & !BATCH_FLAGS_KNOWN != 0 {
        return Err(DeltaWireError::Malformed(
            "unknown delta batch header flag bits set",
        ));
    }
    let has_more = flags & BATCH_FLAG_HAS_MORE != 0;
    let has_key_scope = flags & BATCH_FLAG_HAS_KEY_SCOPE != 0;
    let coalesced = flags & BATCH_FLAG_COALESCED != 0;

    let total_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if !(DELTA_BATCH_HEADER_LEN + 4..=MAX_DELTA_BATCH_BYTES).contains(&total_len) {
        return Err(DeltaWireError::Malformed(
            "delta batch total_len out of valid bounds",
        ));
    }
    if bytes.len() < total_len {
        return Err(DeltaWireError::Truncated {
            expected: total_len,
            actual: bytes.len(),
        });
    }
    if bytes.len() > total_len {
        return Err(DeltaWireError::TrailingBytes {
            expected: total_len,
            actual: bytes.len(),
        });
    }

    let crc_offset = total_len - 4;
    let expected_crc = u32::from_le_bytes([
        bytes[crc_offset],
        bytes[crc_offset + 1],
        bytes[crc_offset + 2],
        bytes[crc_offset + 3],
    ]);
    let actual_crc = crc32c(&bytes[..crc_offset]);
    if expected_crc != actual_crc {
        return Err(DeltaWireError::BadChecksum {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let batch_seq = u64::from_le_bytes([
        bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
    ]);

    let body = &bytes[DELTA_BATCH_HEADER_LEN..crc_offset];
    let mut pos = 0usize;

    // Decode scope filter.
    let namespace_id = NamespaceId::from_slice(take_slice(body, &mut pos, 16)?)
        .ok_or(DeltaWireError::Malformed("invalid batch namespace slice"))?;
    let key_scope = if has_key_scope {
        Some(
            KeyScopeId::from_slice(take_slice(body, &mut pos, 16)?)
                .ok_or(DeltaWireError::Malformed("invalid batch key_scope slice"))?,
        )
    } else {
        None
    };
    let filter = DeltaScopeFilter {
        namespace_id,
        key_scope,
    };

    // Decode high-water cursors.
    let cursor_count = usize::from(take_u16_le(body, &mut pos)?);
    if cursor_count > MAX_DELTA_BATCH_CURSORS {
        return Err(DeltaWireError::Malformed(
            "delta batch cursor count exceeds limit",
        ));
    }
    let cursors_bytes_needed = cursor_count
        .checked_mul(DeltaCursor::ENCODED_LEN)
        .ok_or(DeltaWireError::Malformed("cursor byte length overflow"))?;
    if body.len().saturating_sub(pos) < cursors_bytes_needed {
        return Err(DeltaWireError::Truncated {
            expected: DELTA_BATCH_HEADER_LEN + pos + cursors_bytes_needed + 4,
            actual: bytes.len(),
        });
    }
    let mut high_water_cursors = Vec::with_capacity(cursor_count);
    for _ in 0..cursor_count {
        let slice = take_slice(body, &mut pos, DeltaCursor::ENCODED_LEN)?;
        let (cursor, _) = DeltaCursor::decode_prefix(slice)?;
        high_water_cursors.push(cursor);
    }

    // Decode record count + optional v3 extension slot.
    let record_count = take_u32_le(body, &mut pos)? as usize;
    if record_count > MAX_DELTA_BATCH_RECORDS {
        return Err(DeltaWireError::Malformed(
            "delta batch record count exceeds limit",
        ));
    }
    if wire_ver >= DELTA_WIRE_VER_CURRENT {
        let ext_len = usize::from(take_u16_le(body, &mut pos)?);
        let _ext = take_slice(body, &mut pos, ext_len)?;
    }

    // Minimum bytes per record prevents over-allocation on malformed counts.
    let min_rec_bytes = ENVELOPE_MIN_LEN + KeyScopeId::ENCODED_LEN + 9;
    let remaining = body.len().saturating_sub(pos);
    let min_needed = record_count
        .checked_mul(min_rec_bytes)
        .ok_or(DeltaWireError::Malformed(
            "record count byte length overflow",
        ))?;
    if remaining < min_needed {
        return Err(DeltaWireError::Malformed(
            "delta batch record count exceeds remaining frame bytes",
        ));
    }

    let mut records = Vec::with_capacity(record_count);
    for _ in 0..record_count {
        let rec = match wire_ver {
            DELTA_WIRE_VER_MIN => decode_v1_record(body, &mut pos, wire_ver)?,
            DELTA_WIRE_VER_PREV => decode_v2_or_v3_record(body, &mut pos, wire_ver, false)?,
            DELTA_WIRE_VER_CURRENT => decode_v2_or_v3_record(body, &mut pos, wire_ver, true)?,
            _ => unreachable!("wire_ver checked above"),
        };
        records.push(rec);
    }

    let coalesced_records = if coalesced {
        let coalesced_count = take_u32_le(body, &mut pos)? as usize;
        if coalesced_count > MAX_DELTA_BATCH_COALESCED {
            return Err(DeltaWireError::Malformed(
                "delta batch coalesced count exceeds limit",
            ));
        }
        let coalesced_bytes_needed = coalesced_count
            .checked_mul(CoalescedDelta::ENCODED_LEN)
            .ok_or(DeltaWireError::Malformed(
                "coalesced record byte length overflow",
            ))?;
        if body.len().saturating_sub(pos) < coalesced_bytes_needed {
            return Err(DeltaWireError::Truncated {
                expected: DELTA_BATCH_HEADER_LEN + pos + coalesced_bytes_needed + 4,
                actual: bytes.len(),
            });
        }
        let mut entries = Vec::with_capacity(coalesced_count);
        for _ in 0..coalesced_count {
            let slice = take_slice(body, &mut pos, CoalescedDelta::ENCODED_LEN)?;
            let (entry, _) = CoalescedDelta::decode_prefix(slice)?;
            entries.push(entry);
        }
        entries
    } else {
        Vec::new()
    };

    if pos != body.len() {
        return Err(DeltaWireError::Malformed(
            "unread bytes inside delta batch body",
        ));
    }

    Ok(DeltaBatch {
        wire_ver,
        batch_seq,
        filter,
        high_water_cursors,
        records,
        has_more,
        coalesced,
        coalesced_records,
    })
}

fn decode_v1_record(
    body: &[u8],
    pos: &mut usize,
    wire_ver: u16,
) -> Result<DeltaRecord, DeltaWireError> {
    let (envelope, env_len) = CausalEnvelope::decode_prefix(&body[*pos..])?;
    *pos += env_len;
    let key_scope = KeyScopeId::from_slice(take_slice(body, pos, 16)?)
        .ok_or(DeltaWireError::Malformed("invalid v1 record key_scope"))?;
    let kind = take_u8(body, pos)?;
    let tombstone = match kind {
        0 => false,
        1 => true,
        _ => {
            return Err(DeltaWireError::Malformed(
                "invalid v1 delta record kind byte",
            ));
        }
    };
    let key_len = take_u32_le(body, pos)? as usize;
    let key = take_slice(body, pos, key_len)?.to_vec();
    let payload_len = take_u32_le(body, pos)? as usize;
    let payload = take_slice(body, pos, payload_len)?.to_vec();
    Ok(DeltaRecord {
        envelope,
        key_scope,
        key,
        payload,
        tombstone,
        wire_ver,
    })
}

fn decode_v2_or_v3_record(
    body: &[u8],
    pos: &mut usize,
    wire_ver: u16,
    with_record_crc: bool,
) -> Result<DeltaRecord, DeltaWireError> {
    let rec_len = take_u32_le(body, pos)? as usize;
    let rec_body = take_slice(body, pos, rec_len)?;
    if with_record_crc {
        let expected_crc = take_u32_le(body, pos)?;
        let actual_crc = crc32c(rec_body);
        if expected_crc != actual_crc {
            return Err(DeltaWireError::BadChecksum {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
    }

    let mut rpos = 0usize;
    let rec_flags = take_u16_le(rec_body, &mut rpos)?;
    if rec_flags & !RECORD_FLAG_TOMBSTONE != 0 {
        return Err(DeltaWireError::Malformed(
            "unknown delta record flag bits set",
        ));
    }
    let tombstone = rec_flags & RECORD_FLAG_TOMBSTONE != 0;
    let (envelope, env_len) = CausalEnvelope::decode_prefix(&rec_body[rpos..])?;
    rpos += env_len;
    let key_scope = KeyScopeId::from_slice(take_slice(rec_body, &mut rpos, 16)?)
        .ok_or(DeltaWireError::Malformed("invalid record key_scope"))?;
    let key_len = take_u32_le(rec_body, &mut rpos)? as usize;
    let key = take_slice(rec_body, &mut rpos, key_len)?.to_vec();
    let payload_len = take_u32_le(rec_body, &mut rpos)? as usize;
    let payload = take_slice(rec_body, &mut rpos, payload_len)?.to_vec();
    if rpos != rec_body.len() {
        return Err(DeltaWireError::Malformed(
            "unread trailing bytes inside framed delta record",
        ));
    }
    Ok(DeltaRecord {
        envelope,
        key_scope,
        key,
        payload,
        tombstone,
        wire_ver,
    })
}

/// Encodes `record` as a WAL entry starting with its canonical
/// [`CausalEnvelope`] (`ZREN`) followed by the scoped delta body (`ZRDR`).
///
/// The resulting byte sequence is directly compatible with
/// `Wal::begin_append` and [`crate::has_envelope_magic`].
pub fn encode_wal_delta_record(
    record: &DeltaRecord,
    out: &mut Vec<u8>,
) -> Result<(), DeltaWireError> {
    let key_len = u32::try_from(record.key.len())
        .map_err(|_| DeltaWireError::Malformed("WAL delta record key exceeds u32"))?;
    let payload_len = u32::try_from(record.payload.len())
        .map_err(|_| DeltaWireError::Malformed("WAL delta record payload exceeds u32"))?;
    let inner_len =
        4 + 1 + KeyScopeId::ENCODED_LEN + 4 + record.key.len() + 4 + record.payload.len();
    let mut inner = Vec::with_capacity(inner_len);
    inner.extend_from_slice(&DELTA_WAL_RECORD_MAGIC);
    inner.push(if record.tombstone {
        WAL_RECORD_FLAG_TOMBSTONE
    } else {
        0
    });
    inner.extend_from_slice(&record.key_scope.to_be_bytes());
    inner.extend_from_slice(&key_len.to_le_bytes());
    inner.extend_from_slice(&record.key);
    inner.extend_from_slice(&payload_len.to_le_bytes());
    inner.extend_from_slice(&record.payload);
    encode_enveloped_record(&record.envelope, &inner, out);
    Ok(())
}

/// Decodes a [`DeltaRecord`] persisted by [`encode_wal_delta_record`].
pub fn decode_wal_delta_record(bytes: &[u8]) -> Result<DeltaRecord, DeltaWireError> {
    let (envelope, rest) = decode_enveloped_record(bytes)?;
    let mut pos = 0usize;
    let magic = take_slice(rest, &mut pos, 4)?;
    if magic != DELTA_WAL_RECORD_MAGIC {
        return Err(DeltaWireError::BadMagic);
    }
    let flags = take_u8(rest, &mut pos)?;
    if flags & !WAL_RECORD_FLAG_TOMBSTONE != 0 {
        return Err(DeltaWireError::Malformed(
            "unknown WAL delta record flag bits set",
        ));
    }
    let tombstone = flags & WAL_RECORD_FLAG_TOMBSTONE != 0;
    let key_scope = KeyScopeId::from_slice(take_slice(rest, &mut pos, 16)?)
        .ok_or(DeltaWireError::Malformed("invalid WAL delta key_scope"))?;
    let key_len = take_u32_le(rest, &mut pos)? as usize;
    let key = take_slice(rest, &mut pos, key_len)?.to_vec();
    let payload_len = take_u32_le(rest, &mut pos)? as usize;
    let payload = take_slice(rest, &mut pos, payload_len)?.to_vec();
    if pos != rest.len() {
        return Err(DeltaWireError::TrailingBytes {
            expected: bytes.len() - (rest.len() - pos),
            actual: bytes.len(),
        });
    }
    Ok(DeltaRecord {
        envelope,
        key_scope,
        key,
        payload,
        tombstone,
        wire_ver: DELTA_WIRE_VER_CURRENT,
    })
}

fn take_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], DeltaWireError> {
    let end = pos
        .checked_add(len)
        .ok_or(DeltaWireError::Malformed("slice offset overflow"))?;
    if end > buf.len() {
        return Err(DeltaWireError::Truncated {
            expected: end,
            actual: buf.len(),
        });
    }
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn take_u8(buf: &[u8], pos: &mut usize) -> Result<u8, DeltaWireError> {
    let s = take_slice(buf, pos, 1)?;
    Ok(s[0])
}

fn take_u16_le(buf: &[u8], pos: &mut usize) -> Result<u16, DeltaWireError> {
    let s = take_slice(buf, pos, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn take_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, DeltaWireError> {
    let s = take_slice(buf, pos, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::has_envelope_magic;

    #[allow(clippy::too_many_arguments)]
    fn sample_record(
        ns: u128,
        ks: u128,
        origin: u128,
        seq: u64,
        phys_us: u64,
        key: &[u8],
        payload: &[u8],
        tombstone: bool,
    ) -> DeltaRecord {
        let mut idem = [0u8; 32];
        idem[..8].copy_from_slice(&seq.to_le_bytes());
        idem[8..24].copy_from_slice(&origin.to_be_bytes());
        let env = CausalEnvelope::new(
            NamespaceId::new(ns),
            HlcTimestamp::new(phys_us, seq as u32, origin as u64),
            NodeId::new(origin),
            seq,
            idem,
            (seq > 1).then_some(seq - 1),
        );
        DeltaRecord {
            envelope: env,
            key_scope: KeyScopeId::new(ks),
            key: key.to_vec(),
            payload: payload.to_vec(),
            tombstone,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        }
    }

    #[test]
    fn delta_cursor_canonical_44_byte_encoding_preserves_ord_and_rejects_bad_lengths() {
        let cursors = [
            DeltaCursor::ZERO,
            DeltaCursor::new(NodeId::new(1), 1, HlcTimestamp::new(100, 0, 1)),
            DeltaCursor::new(NodeId::new(1), 2, HlcTimestamp::new(100, 1, 1)),
            DeltaCursor::new(NodeId::new(1), 2, HlcTimestamp::new(101, 0, 1)),
            DeltaCursor::new(NodeId::new(2), 1, HlcTimestamp::new(50, 0, 2)),
            DeltaCursor::new(
                NodeId::new(u128::MAX),
                u64::MAX,
                HlcTimestamp::new(u64::MAX, u32::MAX, u64::MAX),
            ),
        ];

        for pair in cursors.windows(2) {
            let a = pair[0];
            let b = pair[1];
            assert!(a < b);
            assert!(a.to_bytes() < b.to_bytes());
            assert_eq!(a.to_bytes().len(), DeltaCursor::ENCODED_LEN);
            assert_eq!(DeltaCursor::decode(&a.to_bytes()), Ok(a));
            assert_eq!(DeltaCursor::from_slice(&b.to_bytes()), Some(b));
        }

        let encoded = cursors[1].to_bytes();
        for cut in 0..DeltaCursor::ENCODED_LEN {
            assert!(matches!(
                DeltaCursor::decode(&encoded[..cut]),
                Err(DeltaWireError::Truncated {
                    expected: DeltaCursor::ENCODED_LEN,
                    actual,
                }) if actual == cut
            ));
        }
        let mut with_extra = encoded.to_vec();
        with_extra.push(0xAA);
        assert_eq!(
            DeltaCursor::decode(&with_extra),
            Err(DeltaWireError::TrailingBytes {
                expected: DeltaCursor::ENCODED_LEN,
                actual: DeltaCursor::ENCODED_LEN + 1,
            })
        );
    }

    #[test]
    fn delta_scope_filter_matches_intersects_and_round_trips() {
        let ns1 = NamespaceId::new(10);
        let ns2 = NamespaceId::new(20);
        let ks1 = KeyScopeId::new(100);
        let ks2 = KeyScopeId::new(200);

        let f_ns1 = DeltaScopeFilter::namespace(ns1);
        let f_ns1_ks1 = DeltaScopeFilter::scoped(ns1, ks1);
        let f_ns1_ks2 = DeltaScopeFilter::scoped(ns1, ks2);
        let f_ns2 = DeltaScopeFilter::namespace(ns2);

        assert!(f_ns1.matches(ns1, ks1));
        assert!(f_ns1.matches(ns1, ks2));
        assert!(!f_ns1.matches(ns2, ks1));
        assert!(f_ns1_ks1.matches(ns1, ks1));
        assert!(!f_ns1_ks1.matches(ns1, ks2));

        assert_eq!(f_ns1.intersect(f_ns1_ks1), Some(f_ns1_ks1));
        assert_eq!(f_ns1_ks1.intersect(f_ns1), Some(f_ns1_ks1));
        assert_eq!(f_ns1_ks1.intersect(f_ns1_ks2), None);
        assert_eq!(f_ns1.intersect(f_ns2), None);

        for f in [f_ns1, f_ns1_ks1] {
            let mut buf = Vec::new();
            f.encode(&mut buf);
            assert_eq!(buf.len(), f.encoded_len());
            assert_eq!(DeltaScopeFilter::decode(&buf), Ok(f));
        }
    }

    #[test]
    fn lww_compactor_coalesces_hot_keys_preserves_tombstones_and_high_water() {
        let records = vec![
            sample_record(1, 10, 7, 1, 1000, b"hot", b"v1", false),
            sample_record(1, 10, 7, 2, 2000, b"hot", b"v2", false),
            sample_record(1, 10, 7, 3, 3000, b"del", b"alive", false),
            sample_record(1, 10, 7, 4, 4000, b"hot", b"v3", false),
            sample_record(1, 10, 7, 5, 5000, b"del", b"", true),
            sample_record(1, 20, 7, 6, 6000, b"hot", b"other-scope", false),
            sample_record(1, 10, 7, 7, 7000, b"", b"unkeyed-1", false),
            sample_record(1, 10, 7, 8, 8000, b"", b"unkeyed-2", false),
        ];

        let compactor = LastWriteWinsCompactor::new();
        let res = compactor.compact_with_cursors(records.clone());
        assert_eq!(res.dropped_count, 3);
        assert_eq!(res.records.len(), 5);
        assert_eq!(res.coalesced_records.len(), 3);
        assert_eq!(
            res.coalesced_records,
            vec![
                CoalescedDelta::from_record(&records[0]),
                CoalescedDelta::from_record(&records[1]),
                CoalescedDelta::from_record(&records[2]),
            ]
        );
        assert_eq!(
            res.high_water_cursors.get(&NodeId::new(7)),
            Some(&records[7].cursor())
        );

        let hot_10 = res
            .records
            .iter()
            .find(|r| r.key_scope == KeyScopeId::new(10) && r.key == b"hot")
            .unwrap();
        assert_eq!(hot_10.payload, b"v3");
        assert!(!hot_10.tombstone);

        let del_10 = res
            .records
            .iter()
            .find(|r| r.key_scope == KeyScopeId::new(10) && r.key == b"del")
            .unwrap();
        assert!(del_10.tombstone);
        assert_eq!(del_10.origin_seq(), 5);

        let hot_20 = res
            .records
            .iter()
            .find(|r| r.key_scope == KeyScopeId::new(20) && r.key == b"hot")
            .unwrap();
        assert_eq!(hot_20.payload, b"other-scope");

        // Reversed input order yields the exact same deterministic output.
        let mut rev = records;
        rev.reverse();
        assert_eq!(compactor.compact(rev), res.records);
    }

    #[test]
    fn batch_framing_supports_n_minus_2_n_minus_1_and_n_and_rejects_old_or_corrupt() {
        let rec1 = sample_record(9, 42, 3, 1, 10_000, b"alpha", b"payload-a", false);
        let rec2 = sample_record(9, 42, 3, 2, 20_000, b"beta", b"", true);
        let batch = DeltaBatch {
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 17,
            filter: DeltaScopeFilter::scoped(NamespaceId::new(9), KeyScopeId::new(42)),
            high_water_cursors: vec![rec2.cursor()],
            records: vec![rec1.clone(), rec2.clone()],
            has_more: true,
            coalesced: false,
            coalesced_records: Vec::new(),
        };

        let mut encoded_by_ver = Vec::new();
        for ver in DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT {
            let bytes = batch.to_bytes(ver).unwrap();
            encoded_by_ver.push((ver, bytes.clone()));

            let decoded = decode_delta_batch(&bytes, DELTA_WIRE_VER_MIN).unwrap();
            assert_eq!(decoded.wire_ver, ver);
            assert_eq!(decoded.batch_seq, 17);
            assert_eq!(decoded.filter, batch.filter);
            assert_eq!(decoded.high_water_cursors, batch.high_water_cursors);
            assert!(decoded.has_more);
            assert_eq!(decoded.records.len(), 2);
            assert_eq!(decoded.records[0].wire_ver, ver);
            assert_eq!(decoded.records[0].payload, b"payload-a");
            assert!(!decoded.records[0].tombstone);
            assert_eq!(decoded.records[1].wire_ver, ver);
            assert!(decoded.records[1].tombstone);

            // Truncated prefixes never panic.
            for cut in 0..bytes.len() {
                assert!(decode_delta_batch(&bytes[..cut], DELTA_WIRE_VER_MIN).is_err());
            }

            // Flipping a bit in the payload/body is always caught by CRC.
            let mut flipped = bytes.clone();
            let mid = flipped.len() / 2;
            flipped[mid] ^= 0x01;
            assert!(decode_delta_batch(&flipped, DELTA_WIRE_VER_MIN).is_err());
        }

        // All three wire formats produce distinct wire representations.
        assert_ne!(encoded_by_ver[0].1, encoded_by_ver[1].1);
        assert_ne!(encoded_by_ver[1].1, encoded_by_ver[2].1);

        // Enforcing min_supported_ver = 2 rejects v1 (N-2) with UnsupportedWireVersion.
        assert_eq!(
            decode_delta_batch(&encoded_by_ver[0].1, DELTA_WIRE_VER_PREV),
            Err(DeltaWireError::UnsupportedWireVersion {
                wire_ver: DELTA_WIRE_VER_MIN,
                min_supported: DELTA_WIRE_VER_PREV,
                max_supported: DELTA_WIRE_VER_CURRENT,
            })
        );
        // Enforcing max_supported_ver = 1 (N-2 node) rejects v3 (N).
        assert_eq!(
            decode_delta_batch_with_bounds(
                &encoded_by_ver[2].1,
                DELTA_WIRE_VER_MIN,
                DELTA_WIRE_VER_MIN
            ),
            Err(DeltaWireError::UnsupportedWireVersion {
                wire_ver: DELTA_WIRE_VER_CURRENT,
                min_supported: DELTA_WIRE_VER_MIN,
                max_supported: DELTA_WIRE_VER_MIN,
            })
        );
        // Encoding an unknown wire version fails cleanly.
        assert_eq!(
            batch.to_bytes(99),
            Err(DeltaWireError::UnsupportedWireVersion {
                wire_ver: 99,
                min_supported: DELTA_WIRE_VER_MIN,
                max_supported: DELTA_WIRE_VER_CURRENT,
            })
        );
    }

    #[test]
    fn wal_delta_record_round_trip_preserves_envelope_magic() {
        let rec = sample_record(5, 88, 12, 4, 99_999, b"k/1", b"val-1", false);
        let mut buf = Vec::new();
        encode_wal_delta_record(&rec, &mut buf).unwrap();
        assert!(has_envelope_magic(&buf));
        let decoded = decode_wal_delta_record(&buf).unwrap();
        assert_eq!(decoded, rec);

        let tomb = sample_record(5, 88, 12, 5, 100_000, b"k/1", b"", true);
        buf.clear();
        encode_wal_delta_record(&tomb, &mut buf).unwrap();
        assert_eq!(decode_wal_delta_record(&buf).unwrap(), tomb);
    }

    #[test]
    fn coalesced_batch_round_trips_v1_through_v3_and_rejects_truncation_overflow_and_crc() {
        let rec1 = sample_record(9, 42, 3, 1, 10_000, b"k", b"v1", false);
        let rec2 = sample_record(9, 42, 3, 2, 20_000, b"k", b"v2", false);
        let dropped = CoalescedDelta::from_record(&rec1);

        let batch = DeltaBatch {
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 5,
            filter: DeltaScopeFilter::scoped(NamespaceId::new(9), KeyScopeId::new(42)),
            high_water_cursors: vec![rec2.cursor()],
            records: vec![rec2],
            has_more: false,
            coalesced: true,
            coalesced_records: vec![dropped],
        };

        // Empty-records coalesced wave round-trips cleanly across v1..=v3.
        let empty_wave = DeltaBatch {
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 6,
            filter: DeltaScopeFilter::scoped(NamespaceId::new(9), KeyScopeId::new(42)),
            high_water_cursors: vec![dropped.cursor()],
            records: Vec::new(),
            has_more: false,
            coalesced: true,
            coalesced_records: vec![dropped],
        };

        for ver in DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT {
            let uncoalesced = DeltaBatch {
                coalesced: false,
                coalesced_records: Vec::new(),
                ..batch.clone()
            }
            .to_bytes(ver)
            .unwrap();
            let raw = batch.to_bytes(ver).unwrap();
            assert_ne!(raw[6..8], uncoalesced[6..8]);
            assert_eq!(
                raw[6..8],
                (u16::from_le_bytes([uncoalesced[6], uncoalesced[7]]) | BATCH_FLAG_COALESCED)
                    .to_le_bytes()
            );

            let decoded = decode_delta_batch(&raw, DELTA_WIRE_VER_MIN).unwrap();
            assert!(decoded.coalesced);
            assert_eq!(decoded.coalesced_records, vec![dropped]);

            // Truncation at any prefix fails cleanly.
            for cut in 0..raw.len() {
                assert!(decode_delta_batch(&raw[..cut], DELTA_WIRE_VER_MIN).is_err());
            }

            // Single-bit flip inside coalesced metadata is rejected by CRC.
            let mut flipped = raw.clone();
            let idx = flipped.len() - 10;
            flipped[idx] ^= 0x04;
            assert!(matches!(
                decode_delta_batch(&flipped, DELTA_WIRE_VER_MIN),
                Err(DeltaWireError::BadChecksum { .. })
            ));

            // Empty-records coalesced wave round-trip.
            let empty_bytes = empty_wave.to_bytes(ver).unwrap();
            let empty_decoded = decode_delta_batch(&empty_bytes, DELTA_WIRE_VER_MIN).unwrap();
            assert!(empty_decoded.coalesced);
            assert!(empty_decoded.records.is_empty());
            assert_eq!(empty_decoded.coalesced_records, vec![dropped]);

            // Malformed coalesced_count exceeding remaining bytes (with valid CRC) is rejected.
            let mut overflow_frame = empty_bytes.clone();
            let count_pos = overflow_frame.len() - 4 - CoalescedDelta::ENCODED_LEN - 4;
            overflow_frame[count_pos..count_pos + 4]
                .copy_from_slice(&((MAX_DELTA_BATCH_COALESCED as u32) + 1).to_le_bytes());
            let body_end = overflow_frame.len() - 4;
            let new_crc = crc32c(&overflow_frame[..body_end]);
            overflow_frame[body_end..].copy_from_slice(&new_crc.to_le_bytes());
            assert!(matches!(
                decode_delta_batch(&overflow_frame, DELTA_WIRE_VER_MIN),
                Err(DeltaWireError::Malformed(_))
            ));

            // Valid count within limit that still exceeds remaining bytes is rejected as Truncated.
            let mut short_frame = empty_bytes.clone();
            short_frame[count_pos..count_pos + 4].copy_from_slice(&2u32.to_le_bytes());
            let new_crc = crc32c(&short_frame[..body_end]);
            short_frame[body_end..].copy_from_slice(&new_crc.to_le_bytes());
            assert!(matches!(
                decode_delta_batch(&short_frame, DELTA_WIRE_VER_MIN),
                Err(DeltaWireError::Truncated { .. })
            ));
        }

        // Encoding beyond MAX_DELTA_BATCH_COALESCED is rejected.
        let too_many = DeltaBatch {
            coalesced_records: vec![dropped; MAX_DELTA_BATCH_COALESCED + 1],
            ..empty_wave
        };
        assert!(matches!(
            too_many.to_bytes(DELTA_WIRE_VER_CURRENT),
            Err(DeltaWireError::Malformed(_))
        ));

        // CoalescedDelta direct encoding round-trip and truncation check.
        let bytes = dropped.to_bytes();
        assert_eq!(bytes.len(), CoalescedDelta::ENCODED_LEN);
        assert_eq!(CoalescedDelta::decode_prefix(&bytes), Ok((dropped, 76)));
        assert!(matches!(
            CoalescedDelta::decode_prefix(&bytes[..75]),
            Err(DeltaWireError::Truncated {
                expected: 76,
                actual: 75,
            })
        ));
    }

    #[test]
    fn lww_compactor_preserves_winning_tombstone_and_unkeyed_while_recording_losers() {
        let mut recs = vec![
            sample_record(1, 1, 5, 1, 100, b"k", b"alive", false),
            sample_record(1, 1, 5, 2, 200, b"k", b"", true),
            sample_record(1, 1, 5, 3, 200, b"k", b"same-ts-newer-seq", false),
            sample_record(1, 1, 5, 4, 300, b"", b"u1", false),
            sample_record(1, 1, 5, 5, 400, b"", b"u2", true),
            sample_record(1, 1, 5, 6, 500, b"del", b"v1", false),
            sample_record(1, 1, 5, 7, 500, b"del", b"", true),
        ];
        // Put winner first for key "del" at equal (hlc, seq, node) would differ by seq;
        // adjust seq on recs[6] to match recs[5] so tombstone tie-break wins.
        recs[6].envelope.origin_seq = recs[5].envelope.origin_seq;
        recs[6].envelope.hlc_ts = recs[5].envelope.hlc_ts;

        let res = LastWriteWinsCompactor::new().compact_with_cursors(recs.clone());
        assert_eq!(res.dropped_count, 3);
        assert_eq!(res.coalesced_records.len(), 3);
        assert!(res.records.iter().any(|r| r.key == b"del" && r.tombstone));
        assert!(
            res.records
                .iter()
                .any(|r| r.key.is_empty() && r.payload == b"u1")
        );
        assert!(res.records.iter().any(|r| r.key.is_empty() && r.tombstone));
        assert!(
            res.coalesced_records
                .contains(&CoalescedDelta::from_record(&recs[0]))
        );
        assert!(
            res.coalesced_records
                .contains(&CoalescedDelta::from_record(&recs[1]))
        );
        assert!(
            res.coalesced_records
                .contains(&CoalescedDelta::from_record(&recs[5]))
        );
    }

    const GOLDEN_ZRDB_V1: [u8; 478] = [
        0x5a, 0x52, 0x44, 0x42, 0x01, 0x00, 0x07, 0x00, 0xde, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x5a, 0x52, 0x45,
        0x4e, 0x01, 0x00, 0x00, 0x00, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x27, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x96, 0xd4, 0x7f, 0x7d,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x2a, 0x00, 0x05, 0x00, 0x00, 0x00, 0x61, 0x6c, 0x70, 0x68, 0x61, 0x09, 0x00, 0x00, 0x00,
        0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x2d, 0x61, 0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00,
        0x01, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfa, 0x57, 0x05, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x01, 0x04, 0x00, 0x00, 0x00, 0x62, 0x65, 0x74, 0x61,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0xc8, 0xf3, 0xb8,
    ];

    const GOLDEN_ZRDB_V2: [u8; 488] = [
        0x5a, 0x52, 0x44, 0x42, 0x02, 0x00, 0x07, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x94, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00, 0x00, 0x00, 0x6c, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x96, 0xd4, 0x7f, 0x7d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x05, 0x00, 0x00, 0x00, 0x61, 0x6c, 0x70, 0x68,
        0x61, 0x09, 0x00, 0x00, 0x00, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x2d, 0x61, 0x92,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00, 0x01, 0x00, 0x74, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x57, 0x05,
        0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x2a, 0x04, 0x00, 0x00, 0x00, 0x62, 0x65, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x8d, 0x89, 0x6b, 0x7b,
    ];

    const GOLDEN_ZRDB_V3: [u8; 498] = [
        0x5a, 0x52, 0x44, 0x42, 0x03, 0x00, 0x07, 0x00, 0xf2, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x94,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00, 0x00, 0x00, 0x6c, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x10, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x96, 0xd4, 0x7f, 0x7d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x05, 0x00, 0x00, 0x00, 0x61, 0x6c,
        0x70, 0x68, 0x61, 0x09, 0x00, 0x00, 0x00, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x2d,
        0x61, 0xa6, 0x55, 0xd4, 0x0b, 0x92, 0x00, 0x00, 0x00, 0x01, 0x00, 0x5a, 0x52, 0x45, 0x4e,
        0x01, 0x00, 0x01, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x4e, 0x20, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xfa, 0x57, 0x05, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x04, 0x00, 0x00, 0x00, 0x62, 0x65, 0x74,
        0x61, 0x00, 0x00, 0x00, 0x00, 0x36, 0xf1, 0xda, 0x3b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x88,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58,
        0xe9, 0xe5, 0xfd,
    ];

    const GOLDEN_ZRDB_V3_WITH_EXT: [u8; 502] = [
        0x5a, 0x52, 0x44, 0x42, 0x03, 0x00, 0x07, 0x00, 0xf6, 0x01, 0x00, 0x00, 0x11, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0xde,
        0xad, 0xbe, 0xef, 0x94, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00,
        0x00, 0x00, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x10,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x96, 0xd4, 0x7f, 0x7d, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x05, 0x00,
        0x00, 0x00, 0x61, 0x6c, 0x70, 0x68, 0x61, 0x09, 0x00, 0x00, 0x00, 0x70, 0x61, 0x79, 0x6c,
        0x6f, 0x61, 0x64, 0x2d, 0x61, 0xa6, 0x55, 0xd4, 0x0b, 0x92, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x5a, 0x52, 0x45, 0x4e, 0x01, 0x00, 0x01, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4e, 0x20, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfa, 0x57, 0x05, 0x82, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x04, 0x00, 0x00,
        0x00, 0x62, 0x65, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, 0x36, 0xf1, 0xda, 0x3b, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x48, 0x09, 0x30, 0xaf,
    ];

    #[test]
    fn golden_zrdb_v1_v2_v3_and_v3_with_ext_match_wire_layout() {
        let rec1 = sample_record(9, 42, 3, 1, 10_000, b"alpha", b"payload-a", false);
        let rec2 = sample_record(9, 42, 3, 2, 20_000, b"beta", b"", true);
        let mut coalesced_idem = [0u8; 32];
        coalesced_idem[8..24].copy_from_slice(&3u128.to_be_bytes());
        let coalesced_token = CoalescedDelta::new(
            NodeId::new(3),
            0,
            HlcTimestamp::new(5_000, 0, 3),
            coalesced_idem,
        );

        let frames: &[(u16, &[u8])] = &[
            (DELTA_WIRE_VER_MIN, &GOLDEN_ZRDB_V1),
            (DELTA_WIRE_VER_PREV, &GOLDEN_ZRDB_V2),
            (DELTA_WIRE_VER_CURRENT, &GOLDEN_ZRDB_V3),
        ];

        for &(ver, golden) in frames {
            let expected = DeltaBatch {
                wire_ver: ver,
                batch_seq: 17,
                filter: DeltaScopeFilter::scoped(NamespaceId::new(9), KeyScopeId::new(42)),
                high_water_cursors: vec![rec2.cursor()],
                records: vec![
                    rec1.clone().with_wire_ver(ver),
                    rec2.clone().with_wire_ver(ver),
                ],
                has_more: true,
                coalesced: true,
                coalesced_records: vec![coalesced_token],
            };
            let decoded = decode_delta_batch(golden, DELTA_WIRE_VER_MIN)
                .unwrap_or_else(|e| panic!("golden v{ver} failed to decode: {e}"));
            assert_eq!(decoded, expected, "golden v{ver} decode mismatch");
            let reencoded = expected.to_bytes(ver).unwrap();
            assert_eq!(
                reencoded.as_slice(),
                golden,
                "golden v{ver} re-encode mismatch"
            );
        }

        // v3 with a 4-byte header extension [0xde, 0xad, 0xbe, 0xef] skips the slot cleanly.
        let decoded_v3 = decode_delta_batch(&GOLDEN_ZRDB_V3, DELTA_WIRE_VER_MIN).unwrap();
        let decoded_ext = decode_delta_batch(&GOLDEN_ZRDB_V3_WITH_EXT, DELTA_WIRE_VER_MIN)
            .expect("golden v3 with extension failed to decode");
        assert_eq!(decoded_ext, decoded_v3);
        assert_eq!(
            &GOLDEN_ZRDB_V3_WITH_EXT[102..108],
            &[0x04, 0x00, 0xde, 0xad, 0xbe, 0xef]
        );
    }
}
