//! Filtered per-[`NamespaceId`] snapshot export, atomic import with idempotent
//! WAL delta replay, and namespace drop with compaction space reclamation.
//!
//! All snapshot operations strictly scope reads and writes to a single
//! [`NamespaceId`] so exporting, importing, or dropping one tenant never leaks,
//! decrypts, or blocks any neighboring namespace sharing the same partition.
//!
//! # Key Layout Conventions
//!
//! * **Namespace key-scope data:** `ns:<namespace_id: 16 BE><key_scope: 16 BE><user_key>`
//! * **Namespace secondary index:** `idx:<namespace_id: 16 BE><index_suffix>`
//! * **Durable timers:** `timer:<fire_at_ms: 8 BE><timer_id: 8 BE>` (owned namespace
//!   read directly via [`decode_timer_namespace`] without decoding payloads)
//! * **Idempotency records:** `idem:<namespace_id: 16 BE><key_32: 32 bytes>` plus
//!   hot RAM ring entries owned by [`TtlIdempotencyStore`]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::ops::Bound;

use sha2::{Digest, Sha256};
use zr_base::{HlcTimestamp, KeyScopeId, NamespaceId};
use zr_core::{KeyRange, Lsn, StateStore, StateVersion, StoreError, TableId};
use zr_io::Dir;

use crate::block::Op;
use crate::disk::encode_key;
use crate::erase;
use crate::format::{FileId, FormatError, Settings, table_of};
use crate::idem_store::{
    IDEM_EXP_KEY_LEN, IDEM_KEY_LEN, IDEM_KEY_PREFIX, IdemRecord, TtlIdempotencyStore,
    decode_idem_exp_key, decode_idem_key, decode_value, decode_value_expiry, encode_idem_key,
};
use crate::prefix_index::{IDX_KEY_PREFIX, PrefixKey, PrefixMemTable, PrefixScan, PrefixScratch};
use crate::run::{Blocks, BuiltRun, OwnedEntry, Run, RunBuilder, RunError, RunSpec};
use crate::sealed_block::{
    BlockScope, BlockSealer, SealedCompactionOptions, SealedCompactionOutcome, SealedCursor,
    SealedRun, SealedRunError, SealedRunImage, ValueCompaction, compact_sealed_runs_with,
};
use crate::timer_wheel::{
    DiskTimerWheel, TIMER_ID_INDEX_LEN, TIMER_KEY_END, TIMER_KEY_LEN, TIMER_KEY_PREFIX,
    TimerRecord, decode_timer_key, decode_timer_namespace, encode_timer_id_key, encode_timer_key,
};
pub use crate::timer_wheel::{
    NS_IMPORT_MARKER_END, NS_IMPORT_MARKER_LEN, NS_IMPORT_MARKER_PREFIX,
    decode_ns_import_marker_key, encode_ns_import_marker_key,
};

/// Default entry count per page during streaming snapshot export.
const DEFAULT_EXPORT_PAGE_ENTRIES: usize = 256;

/// Default buffered byte budget per streaming page during snapshot export (256 KiB).
pub const DEFAULT_EXPORT_PAGE_BYTES: usize = 256 * 1024;

/// Default maximum key+value payload bytes staged per bounded import batch (512 KiB).
pub const DEFAULT_IMPORT_BATCH_BYTES: usize = 512 * 1024;

/// Default maximum logical entries staged per bounded import batch.
pub const DEFAULT_IMPORT_BATCH_ENTRIES: usize = 1_024;

/// Fixed header length of an encoded idempotency value (`version + expiry + lsn + reply_len`).
const IDEM_VALUE_HEADER_LEN: usize = 21;

/// Fixed header length of an encoded durable timer value (`version + ns + klen + plen`).
const TIMER_VALUE_HEADER_LEN: usize = 25;

/// Returns `true` when `namespace_id` has a durable import-in-progress marker
/// stored in `table`.
pub fn is_namespace_importing<S: StateStore>(
    store: &S,
    table: TableId,
    namespace_id: NamespaceId,
) -> Result<bool, StoreError> {
    let key = encode_ns_import_marker_key(namespace_id);
    let mut buf = Vec::new();
    store.version().get(table, &key, &mut buf)
}

/// Canonical key prefix for namespace-scoped data records (`ns:`).
pub const NS_DATA_PREFIX: &[u8] = b"ns:";

/// Fixed prefix byte length of a namespace data key: `3 ("ns:") + 16 (ns) + 16 (scope)`.
pub const NS_DATA_HEADER_LEN: usize = 3 + NamespaceId::ENCODED_LEN + KeyScopeId::ENCODED_LEN;

/// Key prefix for durable post-seal data deletions (`ns_del:`) shadowing older sealed runs.
pub(crate) const NS_DATA_TOMBSTONE_PREFIX: &[u8] = b"ns_del:";

/// Fixed prefix byte length of a namespace data tombstone key: `7 ("ns_del:") + 16 (ns) + 16 (scope)`.
const NS_DATA_TOMBSTONE_HEADER_LEN: usize = 7 + NamespaceId::ENCODED_LEN + KeyScopeId::ENCODED_LEN;

/// Fixed prefix byte length of a namespace secondary index key: `4 ("idx:") + 16 (ns)`.
pub const NS_INDEX_HEADER_LEN: usize = IDX_KEY_PREFIX.len() + NamespaceId::ENCODED_LEN;

/// Domain separation prefix for snapshot SHA-256 integrity digests.
const SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"zr-ns-snap-v1:";

/// Encodes `(namespace_id, key_scope, user_key)` into the sortable data key
/// `ns:<namespace_id: 16 BE><key_scope: 16 BE><user_key>`.
pub fn encode_ns_data_key(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    user_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(NS_DATA_HEADER_LEN + user_key.len());
    out.extend_from_slice(NS_DATA_PREFIX);
    out.extend_from_slice(&namespace_id.to_be_bytes());
    out.extend_from_slice(&key_scope.to_be_bytes());
    out.extend_from_slice(user_key);
    out
}

/// Decodes a namespace data key `ns:<ns: 16 BE><scope: 16 BE><user_key>` into
/// `(namespace_id, key_scope, user_key)`.
#[inline]
pub fn decode_ns_data_key(bytes: &[u8]) -> Option<(NamespaceId, KeyScopeId, &[u8])> {
    if bytes.len() < NS_DATA_HEADER_LEN || &bytes[..3] != NS_DATA_PREFIX {
        return None;
    }
    let ns = NamespaceId::from_slice(&bytes[3..19])?;
    let scope = KeyScopeId::from_slice(&bytes[19..35])?;
    Some((ns, scope, &bytes[35..]))
}

/// Returns the 19-byte prefix `ns:<namespace_id: 16 BE>` covering every key
/// scope belonging to `namespace_id`.
#[inline]
pub const fn ns_data_prefix(namespace_id: NamespaceId) -> [u8; 19] {
    let ns = namespace_id.to_be_bytes();
    [
        b'n', b's', b':', ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7], ns[8], ns[9],
        ns[10], ns[11], ns[12], ns[13], ns[14], ns[15],
    ]
}

/// Returns the 35-byte prefix `ns:<namespace_id: 16 BE><key_scope: 16 BE>`
/// covering every key belonging to `(namespace_id, key_scope)`.
#[inline]
pub const fn ns_data_scope_prefix(namespace_id: NamespaceId, key_scope: KeyScopeId) -> [u8; 35] {
    let ns = namespace_id.to_be_bytes();
    let sc = key_scope.to_be_bytes();
    [
        b'n', b's', b':', ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7], ns[8], ns[9],
        ns[10], ns[11], ns[12], ns[13], ns[14], ns[15], sc[0], sc[1], sc[2], sc[3], sc[4], sc[5],
        sc[6], sc[7], sc[8], sc[9], sc[10], sc[11], sc[12], sc[13], sc[14], sc[15],
    ]
}

/// Encodes `(namespace_id, key_scope, user_key)` into the post-seal deletion
/// tombstone key `ns_del:<namespace_id: 16 BE><key_scope: 16 BE><user_key>`.
pub fn encode_ns_data_tombstone_key(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    user_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(NS_DATA_TOMBSTONE_HEADER_LEN + user_key.len());
    out.extend_from_slice(NS_DATA_TOMBSTONE_PREFIX);
    out.extend_from_slice(&namespace_id.to_be_bytes());
    out.extend_from_slice(&key_scope.to_be_bytes());
    out.extend_from_slice(user_key);
    out
}

#[inline]
pub(crate) fn decode_ns_data_tombstone_key(
    bytes: &[u8],
) -> Option<(NamespaceId, KeyScopeId, &[u8])> {
    if bytes.len() < NS_DATA_TOMBSTONE_HEADER_LEN || &bytes[..7] != NS_DATA_TOMBSTONE_PREFIX {
        return None;
    }
    let ns = NamespaceId::from_slice(&bytes[7..23])?;
    let scope = KeyScopeId::from_slice(&bytes[23..39])?;
    Some((ns, scope, &bytes[39..]))
}

#[inline]
const fn ns_data_tombstone_prefix(namespace_id: NamespaceId) -> [u8; 23] {
    let ns = namespace_id.to_be_bytes();
    [
        b'n', b's', b'_', b'd', b'e', b'l', b':', ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6],
        ns[7], ns[8], ns[9], ns[10], ns[11], ns[12], ns[13], ns[14], ns[15],
    ]
}

/// Encodes `(table, namespace_id, key_scope, user_key)` as a `zr-state`
/// internal key (`<table_be_2>ns:<ns: 16 BE><scope: 16 BE><user_key>`).
pub fn encode_ns_internal_key(
    table: TableId,
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    user_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + NS_DATA_HEADER_LEN + user_key.len());
    out.extend_from_slice(&table.0.to_be_bytes());
    out.extend_from_slice(NS_DATA_PREFIX);
    out.extend_from_slice(&namespace_id.to_be_bytes());
    out.extend_from_slice(&key_scope.to_be_bytes());
    out.extend_from_slice(user_key);
    out
}

/// Decodes a `zr-state` internal key built by [`encode_ns_internal_key`].
#[inline]
pub fn decode_ns_internal_key(
    internal_key: &[u8],
) -> Option<(TableId, NamespaceId, KeyScopeId, &[u8])> {
    let table = TableId(table_of(internal_key)?);
    let (ns, scope, user_key) = decode_ns_data_key(&internal_key[2..])?;
    Some((table, ns, scope, user_key))
}

/// Encodes a namespace-scoped secondary index key `idx:<namespace_id: 16 BE><suffix>`.
pub fn encode_ns_index_key(namespace_id: NamespaceId, suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NS_INDEX_HEADER_LEN + suffix.len());
    out.extend_from_slice(IDX_KEY_PREFIX);
    out.extend_from_slice(&namespace_id.to_be_bytes());
    out.extend_from_slice(suffix);
    out
}

/// Decodes a namespace-scoped secondary index key `idx:<ns: 16 BE><suffix>`
/// into `(namespace_id, suffix)`.
#[inline]
pub fn decode_ns_index_key(bytes: &[u8]) -> Option<(NamespaceId, &[u8])> {
    if bytes.len() < NS_INDEX_HEADER_LEN || &bytes[..4] != IDX_KEY_PREFIX {
        return None;
    }
    let ns = NamespaceId::from_slice(&bytes[4..20])?;
    Some((ns, &bytes[20..]))
}

/// Returns the 20-byte prefix `idx:<namespace_id: 16 BE>` covering every
/// secondary index entry belonging to `namespace_id`.
#[inline]
pub const fn ns_index_prefix(namespace_id: NamespaceId) -> [u8; 20] {
    let ns = namespace_id.to_be_bytes();
    [
        b'i', b'd', b'x', b':', ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7], ns[8],
        ns[9], ns[10], ns[11], ns[12], ns[13], ns[14], ns[15],
    ]
}

/// Header describing a filtered per-[`NamespaceId`] snapshot stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceSnapshotHeader {
    /// Owning namespace whose state is carried by this snapshot.
    pub namespace_id: NamespaceId,
    /// Log sequence number at which this snapshot cut over on the source.
    pub cutover_lsn: u64,
    /// Hybrid Logical Clock timestamp captured at snapshot cutover.
    pub hlc_ts: HlcTimestamp,
    /// Sorted, deduplicated list of key scopes included in this snapshot.
    pub key_scopes: Vec<KeyScopeId>,
    /// Number of [`NamespaceSnapshotChunk::KeyScopeData`] chunks in the stream.
    pub record_count: u64,
    /// Number of [`NamespaceSnapshotChunk::DurableTimer`] chunks in the stream.
    pub timer_count: u64,
    /// Number of [`NamespaceSnapshotChunk::IdempotencyEntry`] chunks in the stream.
    pub idem_count: u64,
    /// Number of [`NamespaceSnapshotChunk::SecondaryIndexEntry`] chunks in the stream.
    pub index_count: u64,
}

/// One streamed chunk inside a filtered per-[`NamespaceId`] snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceSnapshotChunk {
    /// A live data entry belonging to `(namespace_id, key_scope)` in `table`.
    ///
    /// Compatible with both plaintext values and Layer-2 multi-scope sealed
    /// record payloads, which remain encrypted end-to-end across migration.
    KeyScopeData {
        /// Owning namespace identifier.
        namespace_id: NamespaceId,
        /// Owning encryption/logical key scope within the namespace.
        key_scope: KeyScopeId,
        /// `zr-state` table identifier storing this entry.
        table: TableId,
        /// Operation kind (`Op::Put` or `Op::Add`).
        op: Op,
        /// User key bytes within `(namespace_id, key_scope)`.
        key: Vec<u8>,
        /// Entry value bytes (plaintext or sealed record ciphertext).
        value: Vec<u8>,
    },
    /// A live secondary index entry (`idx:<ns><suffix>`) belonging to `namespace_id`.
    SecondaryIndexEntry {
        /// Owning namespace identifier.
        namespace_id: NamespaceId,
        /// Secondary index `zr-state` table identifier.
        table: TableId,
        /// Full secondary index key (`idx:<namespace_id: 16 BE><suffix>`).
        key: Vec<u8>,
        /// Secondary index value bytes.
        value: Vec<u8>,
    },
    /// A live durable timer belonging to `namespace_id`.
    DurableTimer {
        /// Complete durable timer record.
        record: TimerRecord,
    },
    /// An unexpired idempotency record belonging to `namespace_id`.
    IdempotencyEntry {
        /// Complete unexpired idempotency entry.
        record: IdemRecord,
    },
    /// Final stream integrity trailer covering the header and all preceding chunks.
    Trailer {
        /// SHA-256 digest over the canonical encoding of the header and every body chunk.
        sha256_or_crc: [u8; 32],
    },
}

/// Complete exported per-[`NamespaceId`] snapshot consisting of its header and
/// integrity-checked chunk stream (ending in [`NamespaceSnapshotChunk::Trailer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceSnapshot {
    /// Snapshot metadata header and item counts.
    pub header: NamespaceSnapshotHeader,
    /// Ordered stream of snapshot chunks terminated by [`NamespaceSnapshotChunk::Trailer`].
    pub chunks: Vec<NamespaceSnapshotChunk>,
}

/// Errors produced during per-namespace snapshot export, verification, import,
/// or compaction space reclamation.
#[derive(Debug)]
#[non_exhaustive]
pub enum NamespaceMigrationError {
    /// Underlying `zr-state` store failure.
    Store(StoreError),
    /// Underlying sealed-run decryption or sealing failure.
    SealedRun(SealedRunError),
    /// Underlying run reader or cursor failure.
    Run(RunError),
    /// Underlying run format validation failure.
    Format(FormatError),
    /// Underlying directory or file I/O failure.
    Io(io::Error),
    /// Snapshot export encountered a sealed run for `namespace_id` without a [`BlockSealer`].
    MissingSealer {
        /// Namespace whose sealed run could not be opened.
        namespace_id: NamespaceId,
    },
    /// A snapshot header, chunk, or WAL delta entry belonged to a different namespace.
    NamespaceMismatch {
        /// Expected namespace identifier.
        expected: NamespaceId,
        /// Foreign namespace identifier found in the stream.
        found: NamespaceId,
    },
    /// The snapshot stream did not end with [`NamespaceSnapshotChunk::Trailer`].
    MissingTrailer,
    /// A [`NamespaceSnapshotChunk::Trailer`] appeared before the end of the stream.
    UnexpectedTrailer,
    /// Recomputed SHA-256 integrity digest did not match the trailer.
    ChecksumMismatch {
        /// Digest recorded in the trailer.
        expected: [u8; 32],
        /// Digest computed from the header and chunks.
        actual: [u8; 32],
    },
    /// Number of chunks of a given kind did not match the header count.
    CountMismatch {
        /// Chunk category name (`records`, `indexes`, `timers`, or `idempotency`).
        kind: &'static str,
        /// Count declared in [`NamespaceSnapshotHeader`].
        expected: u64,
        /// Actual count observed in the chunk stream.
        actual: u64,
    },
    /// A secondary index key did not carry a valid `idx:<namespace_id>` prefix.
    InvalidIndexKey,
    /// A WAL delta entry violated structural validation rules.
    InvalidDelta(&'static str),
    /// Operation refused because a bounded-batch import for `namespace_id` is
    /// currently in progress and has not yet committed its verified trailer.
    ImportInProgress {
        /// Namespace whose import has not completed.
        namespace_id: NamespaceId,
    },
}

impl fmt::Display for NamespaceMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NamespaceMigrationError::Store(e) => write!(f, "namespace migration store error: {e}"),
            NamespaceMigrationError::SealedRun(e) => {
                write!(f, "namespace migration sealed run error: {e}")
            }
            NamespaceMigrationError::Run(e) => write!(f, "namespace migration run error: {e}"),
            NamespaceMigrationError::Format(e) => {
                write!(f, "namespace migration format error: {e}")
            }
            NamespaceMigrationError::Io(e) => write!(f, "namespace migration I/O error: {e}"),
            NamespaceMigrationError::MissingSealer { namespace_id } => write!(
                f,
                "block sealer required to export sealed runs for namespace {namespace_id}"
            ),
            NamespaceMigrationError::NamespaceMismatch { expected, found } => write!(
                f,
                "namespace mismatch in snapshot or delta: expected {expected}, found {found}"
            ),
            NamespaceMigrationError::MissingTrailer => {
                f.write_str("namespace snapshot stream is missing its integrity trailer")
            }
            NamespaceMigrationError::UnexpectedTrailer => {
                f.write_str("namespace snapshot stream contains a trailer before the end")
            }
            NamespaceMigrationError::ChecksumMismatch { .. } => {
                f.write_str("namespace snapshot integrity checksum mismatch")
            }
            NamespaceMigrationError::CountMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "namespace snapshot {kind} count mismatch: header declared {expected}, stream had {actual}"
            ),
            NamespaceMigrationError::InvalidIndexKey => {
                f.write_str("secondary index key does not match expected idx:<namespace_id> prefix")
            }
            NamespaceMigrationError::InvalidDelta(why) => {
                write!(f, "invalid migration WAL delta: {why}")
            }
            NamespaceMigrationError::ImportInProgress { namespace_id } => {
                write!(f, "namespace {namespace_id} has an import in progress")
            }
        }
    }
}

impl std::error::Error for NamespaceMigrationError {}

impl From<StoreError> for NamespaceMigrationError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<SealedRunError> for NamespaceMigrationError {
    fn from(err: SealedRunError) -> Self {
        Self::SealedRun(err)
    }
}

impl From<RunError> for NamespaceMigrationError {
    fn from(err: RunError) -> Self {
        Self::Run(err)
    }
}

impl From<FormatError> for NamespaceMigrationError {
    fn from(err: FormatError) -> Self {
        Self::Format(err)
    }
}

impl From<io::Error> for NamespaceMigrationError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn hash_snapshot_header(hasher: &mut Sha256, header: &NamespaceSnapshotHeader) {
    hasher.update(SNAPSHOT_DIGEST_DOMAIN);
    hasher.update(header.namespace_id.to_be_bytes());
    hasher.update(header.cutover_lsn.to_le_bytes());
    hasher.update(header.hlc_ts.to_be_bytes());
    hasher.update((header.key_scopes.len() as u64).to_le_bytes());
    for scope in &header.key_scopes {
        hasher.update(scope.to_be_bytes());
    }
    hasher.update(header.record_count.to_le_bytes());
    hasher.update(header.timer_count.to_le_bytes());
    hasher.update(header.idem_count.to_le_bytes());
    hasher.update(header.index_count.to_le_bytes());
}

fn hash_snapshot_chunk(hasher: &mut Sha256, chunk: &NamespaceSnapshotChunk) {
    match chunk {
        NamespaceSnapshotChunk::KeyScopeData {
            namespace_id,
            key_scope,
            table,
            op,
            key,
            value,
        } => {
            hasher.update([1u8]);
            hasher.update(namespace_id.to_be_bytes());
            hasher.update(key_scope.to_be_bytes());
            hasher.update(table.0.to_be_bytes());
            hasher.update([*op as u8]);
            hasher.update((key.len() as u64).to_le_bytes());
            hasher.update(key);
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value);
        }
        NamespaceSnapshotChunk::SecondaryIndexEntry {
            namespace_id,
            table,
            key,
            value,
        } => {
            hasher.update([2u8]);
            hasher.update(namespace_id.to_be_bytes());
            hasher.update(table.0.to_be_bytes());
            hasher.update((key.len() as u64).to_le_bytes());
            hasher.update(key);
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value);
        }
        NamespaceSnapshotChunk::DurableTimer { record } => {
            hasher.update([3u8]);
            hasher.update(record.namespace_id.to_be_bytes());
            hasher.update(record.fire_at_ms.to_be_bytes());
            hasher.update(record.timer_id.to_be_bytes());
            hasher.update((record.routing_key.len() as u64).to_le_bytes());
            hasher.update(&record.routing_key);
            hasher.update((record.payload.len() as u64).to_le_bytes());
            hasher.update(&record.payload);
        }
        NamespaceSnapshotChunk::IdempotencyEntry { record } => {
            hasher.update([4u8]);
            hasher.update(record.namespace_id.to_be_bytes());
            hasher.update(record.key_32);
            hasher.update(record.lsn.0.to_le_bytes());
            hasher.update(record.expires_at_ms.to_le_bytes());
            hasher.update((record.reply.len() as u64).to_le_bytes());
            hasher.update(&record.reply);
        }
        NamespaceSnapshotChunk::Trailer { .. } => {}
    }
}

/// Computes the deterministic SHA-256 integrity digest over `header` and all
/// non-trailer `body_chunks`.
pub fn compute_snapshot_digest(
    header: &NamespaceSnapshotHeader,
    body_chunks: &[NamespaceSnapshotChunk],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hash_snapshot_header(&mut hasher, header);
    for chunk in body_chunks {
        hash_snapshot_chunk(&mut hasher, chunk);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Strictly validates a per-namespace snapshot header and chunk stream against
/// `expected_ns`, checking trailer placement, per-chunk namespace membership,
/// header counts, and the SHA-256 integrity digest.
pub fn verify_namespace_snapshot(
    expected_ns: NamespaceId,
    header: &NamespaceSnapshotHeader,
    chunks: &[NamespaceSnapshotChunk],
) -> Result<(), NamespaceMigrationError> {
    if header.namespace_id != expected_ns {
        return Err(NamespaceMigrationError::NamespaceMismatch {
            expected: expected_ns,
            found: header.namespace_id,
        });
    }
    let Some(NamespaceSnapshotChunk::Trailer {
        sha256_or_crc: expected_digest,
    }) = chunks.last()
    else {
        return Err(NamespaceMigrationError::MissingTrailer);
    };

    let body = &chunks[..chunks.len() - 1];
    let mut record_count = 0u64;
    let mut index_count = 0u64;
    let mut timer_count = 0u64;
    let mut idem_count = 0u64;

    for chunk in body {
        match chunk {
            NamespaceSnapshotChunk::KeyScopeData { namespace_id, .. } => {
                if *namespace_id != expected_ns {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: expected_ns,
                        found: *namespace_id,
                    });
                }
                record_count += 1;
            }
            NamespaceSnapshotChunk::SecondaryIndexEntry {
                namespace_id, key, ..
            } => {
                if *namespace_id != expected_ns {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: expected_ns,
                        found: *namespace_id,
                    });
                }
                match decode_ns_index_key(key) {
                    Some((kns, _)) if kns == expected_ns => {}
                    Some((kns, _)) => {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: expected_ns,
                            found: kns,
                        });
                    }
                    None => return Err(NamespaceMigrationError::InvalidIndexKey),
                }
                index_count += 1;
            }
            NamespaceSnapshotChunk::DurableTimer { record } => {
                if record.namespace_id != expected_ns {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: expected_ns,
                        found: record.namespace_id,
                    });
                }
                timer_count += 1;
            }
            NamespaceSnapshotChunk::IdempotencyEntry { record } => {
                if record.namespace_id != expected_ns {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: expected_ns,
                        found: record.namespace_id,
                    });
                }
                idem_count += 1;
            }
            NamespaceSnapshotChunk::Trailer { .. } => {
                return Err(NamespaceMigrationError::UnexpectedTrailer);
            }
        }
    }

    if record_count != header.record_count {
        return Err(NamespaceMigrationError::CountMismatch {
            kind: "records",
            expected: header.record_count,
            actual: record_count,
        });
    }
    if index_count != header.index_count {
        return Err(NamespaceMigrationError::CountMismatch {
            kind: "indexes",
            expected: header.index_count,
            actual: index_count,
        });
    }
    if timer_count != header.timer_count {
        return Err(NamespaceMigrationError::CountMismatch {
            kind: "timers",
            expected: header.timer_count,
            actual: timer_count,
        });
    }
    if idem_count != header.idem_count {
        return Err(NamespaceMigrationError::CountMismatch {
            kind: "idempotency",
            expected: header.idem_count,
            actual: idem_count,
        });
    }

    let actual_digest = compute_snapshot_digest(header, body);
    if actual_digest != *expected_digest {
        return Err(NamespaceMigrationError::ChecksumMismatch {
            expected: *expected_digest,
            actual: actual_digest,
        });
    }
    Ok(())
}

/// Configuration specifying the state sources consulted by
/// [`export_namespace_snapshot`].
pub struct NamespaceExportConfig<'a> {
    /// Table in `store` holding namespace key-scope data (`ns:<ns><scope><key>`).
    /// Set to `None` when key-scope data resides solely in `sealed_runs`.
    pub data_table: Option<TableId>,
    /// Table in `store` holding secondary index entries (`idx:<ns><suffix>`).
    pub index_table: Option<TableId>,
    /// Optional multi-scope sealed run images (ordered newest to oldest). Runs
    /// belonging to other namespaces are skipped without opening or decrypting.
    pub sealed_runs: &'a [&'a SealedRunImage],
    /// Block sealer used to decrypt `sealed_runs` belonging to the exported
    /// namespace. Required only if `sealed_runs` contains a run for that namespace.
    pub sealer: Option<&'a dyn BlockSealer>,
    /// Optional in-memory secondary index memtables (ordered newest to oldest).
    pub index_memtables: &'a [&'a PrefixMemTable],
    /// Current logical wall time in milliseconds used to omit already-expired
    /// idempotency entries.
    pub now_ms: u64,
    /// Log sequence number recorded as [`NamespaceSnapshotHeader::cutover_lsn`].
    pub cutover_lsn: u64,
    /// Hybrid Logical Clock timestamp recorded in [`NamespaceSnapshotHeader::hlc_ts`].
    pub hlc_ts: HlcTimestamp,
}

fn exclusive_upper_bound_opt(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut hi = Vec::new();
    if PrefixKey::exclusive_upper_bound(prefix, &mut hi) {
        Some(hi)
    } else {
        None
    }
}

/// Bounded-memory streaming cursor over a pinned [`StateVersion`] range.
struct PagedVersionCursor<'a> {
    version: &'a dyn StateVersion,
    table: TableId,
    lo: Vec<u8>,
    hi: Option<Vec<u8>>,
    last_key: Option<Vec<u8>>,
    buf: VecDeque<(Vec<u8>, Vec<u8>)>,
    exhausted: bool,
    page_entries: usize,
    page_byte_budget: usize,
    store_values: bool,
}

type KvSlicePair<'a> = (&'a [u8], &'a [u8]);
type KvPair = (Vec<u8>, Vec<u8>);
type CoveringRanges = Vec<KvPair>;
type ScopeCoveringGroups = Vec<Vec<CoveringRanges>>;

impl<'a> PagedVersionCursor<'a> {
    fn new(
        version: &'a dyn StateVersion,
        table: TableId,
        lo: Vec<u8>,
        hi: Option<Vec<u8>>,
        page_byte_budget: usize,
        store_values: bool,
    ) -> Self {
        let budget = page_byte_budget.max(1);
        let page_entries = if store_values {
            (budget / 1024).clamp(1, DEFAULT_EXPORT_PAGE_ENTRIES)
        } else {
            DEFAULT_EXPORT_PAGE_ENTRIES
        };
        Self {
            version,
            table,
            lo,
            hi,
            last_key: None,
            buf: VecDeque::new(),
            exhausted: false,
            page_entries,
            page_byte_budget: budget,
            store_values,
        }
    }

    fn refill(&mut self) -> Result<(), StoreError> {
        if self.exhausted {
            return Ok(());
        }
        let prev_last_key = self.last_key.clone();
        let lo_bound = match prev_last_key.as_deref() {
            Some(last) => Bound::Excluded(last),
            None => Bound::Included(self.lo.as_slice()),
        };
        let hi_bound = match self.hi.as_deref() {
            Some(hi) => Bound::Excluded(hi),
            None => Bound::Unbounded,
        };
        let mut buf_bytes = 0usize;
        let mut truncated = false;
        let mut visited = 0usize;
        let store_values = self.store_values;
        let page_byte_budget = self.page_byte_budget;
        let last_key = &mut self.last_key;
        let buf = &mut self.buf;
        let done = self.version.range(
            self.table,
            KeyRange::new(lo_bound, hi_bound),
            self.page_entries,
            &mut |k, v| {
                if truncated {
                    return;
                }
                let entry_bytes = if store_values {
                    k.len().saturating_add(v.len())
                } else {
                    k.len()
                };
                if !buf.is_empty() && buf_bytes.saturating_add(entry_bytes) > page_byte_budget {
                    truncated = true;
                    return;
                }
                visited += 1;
                buf_bytes = buf_bytes.saturating_add(entry_bytes);
                *last_key = Some(k.to_vec());
                let val = if store_values { v.to_vec() } else { Vec::new() };
                buf.push_back((k.to_vec(), val));
            },
        )?;
        if (done && !truncated) || visited == 0 {
            self.exhausted = true;
        }
        Ok(())
    }

    fn peek(&mut self) -> Result<Option<KvSlicePair<'_>>, StoreError> {
        if self.buf.is_empty() && !self.exhausted {
            self.refill()?;
        }
        Ok(self.buf.front().map(|(k, v)| (k.as_slice(), v.as_slice())))
    }

    fn pop(&mut self) -> Result<Option<KvPair>, StoreError> {
        if self.buf.is_empty() && !self.exhausted {
            self.refill()?;
        }
        Ok(self.buf.pop_front())
    }
}

/// Streaming cursor over `idem:<ns>` emitting either expiry-only metadata (Pass 1)
/// or full [`IdemRecord`]s (Pass 2) within `page_byte_budget`.
struct PagedIdemCursor<'a> {
    version: &'a dyn StateVersion,
    table: TableId,
    namespace_id: NamespaceId,
    lo: [u8; IDEM_KEY_LEN],
    hi: [u8; IDEM_KEY_LEN],
    cursor: [u8; IDEM_KEY_LEN],
    has_cursor: bool,
    buf_meta: VecDeque<([u8; 32], u64)>,
    buf_full: VecDeque<IdemRecord>,
    exhausted: bool,
    page_entries: usize,
    page_byte_budget: usize,
    emit_values: bool,
}

impl<'a> PagedIdemCursor<'a> {
    fn new(
        version: &'a dyn StateVersion,
        table: TableId,
        namespace_id: NamespaceId,
        page_byte_budget: usize,
        emit_values: bool,
    ) -> Self {
        let budget = page_byte_budget.max(1);
        let page_entries = if emit_values {
            (budget / 1024).clamp(1, DEFAULT_EXPORT_PAGE_ENTRIES)
        } else {
            DEFAULT_EXPORT_PAGE_ENTRIES
        };
        Self {
            version,
            table,
            namespace_id,
            lo: encode_idem_key(namespace_id, &[0u8; 32]),
            hi: encode_idem_key(namespace_id, &[0xFFu8; 32]),
            cursor: [0u8; IDEM_KEY_LEN],
            has_cursor: false,
            buf_meta: VecDeque::new(),
            buf_full: VecDeque::new(),
            exhausted: false,
            page_entries,
            page_byte_budget: budget,
            emit_values,
        }
    }

    fn refill(&mut self) -> Result<(), StoreError> {
        if self.exhausted {
            return Ok(());
        }
        let prev_cursor = self.cursor;
        let lo_bound = if self.has_cursor {
            Bound::Excluded(prev_cursor.as_slice())
        } else {
            Bound::Included(self.lo.as_slice())
        };
        let mut buf_bytes = 0usize;
        let mut truncated = false;
        let mut visited = 0usize;
        let mut decode_err: Option<StoreError> = None;
        let namespace_id = self.namespace_id;
        let emit_values = self.emit_values;
        let page_byte_budget = self.page_byte_budget;
        let done = self.version.range(
            self.table,
            KeyRange::new(lo_bound, Bound::Included(self.hi.as_slice())),
            self.page_entries,
            &mut |k, v| {
                if truncated || decode_err.is_some() {
                    return;
                }
                let Some((ns, key_32)) = decode_idem_key(k) else {
                    visited += 1;
                    return;
                };
                if ns != namespace_id {
                    visited += 1;
                    return;
                }
                let entry_bytes = if emit_values {
                    k.len().saturating_add(v.len())
                } else {
                    IDEM_KEY_LEN
                };
                let has_any = if emit_values {
                    !self.buf_full.is_empty()
                } else {
                    !self.buf_meta.is_empty()
                };
                if has_any && buf_bytes.saturating_add(entry_bytes) > page_byte_budget {
                    truncated = true;
                    return;
                }
                visited += 1;
                self.cursor.copy_from_slice(k);
                self.has_cursor = true;
                buf_bytes = buf_bytes.saturating_add(entry_bytes);
                if emit_values {
                    match decode_value(v) {
                        Ok((expires_at_ms, lsn, reply)) => {
                            self.buf_full.push_back(IdemRecord {
                                namespace_id,
                                key_32,
                                lsn,
                                expires_at_ms,
                                reply,
                            });
                        }
                        Err(err) => decode_err = Some(err),
                    }
                } else {
                    match decode_value_expiry(v) {
                        Some(expires_at_ms) => self.buf_meta.push_back((key_32, expires_at_ms)),
                        None => {
                            decode_err = Some(StoreError::Corrupt(
                                "truncated or unsupported idempotency spillover value".into(),
                            ));
                        }
                    }
                }
            },
        )?;
        if let Some(err) = decode_err {
            return Err(err);
        }
        if (done && !truncated) || visited == 0 {
            self.exhausted = true;
        }
        Ok(())
    }

    fn peek_key(&mut self) -> Result<Option<[u8; 32]>, StoreError> {
        let empty = if self.emit_values {
            self.buf_full.is_empty()
        } else {
            self.buf_meta.is_empty()
        };
        if empty && !self.exhausted {
            self.refill()?;
        }
        if self.emit_values {
            Ok(self.buf_full.front().map(|r| r.key_32))
        } else {
            Ok(self.buf_meta.front().map(|&(k, _)| k))
        }
    }

    fn pop_meta(&mut self) -> Result<Option<([u8; 32], u64)>, StoreError> {
        if self.buf_meta.is_empty() && !self.exhausted {
            self.refill()?;
        }
        Ok(self.buf_meta.pop_front())
    }

    fn pop_full(&mut self) -> Result<Option<IdemRecord>, StoreError> {
        if self.buf_full.is_empty() && !self.exhausted {
            self.refill()?;
        }
        Ok(self.buf_full.pop_front())
    }
}

/// Streaming cursor over `timer:` in `wheel.config().table` using a fixed
/// 22-byte cursor and checking [`decode_timer_namespace`] before decoding payloads.
struct PagedTimerCursor<'a> {
    version: &'a dyn StateVersion,
    table: TableId,
    namespace_id: NamespaceId,
    cursor: [u8; TIMER_KEY_LEN],
    has_cursor: bool,
    fallback_cursor: Option<Vec<u8>>,
    buf: VecDeque<TimerRecord>,
    exhausted: bool,
    page_entries: usize,
    page_byte_budget: usize,
}

impl<'a> PagedTimerCursor<'a> {
    fn new(
        version: &'a dyn StateVersion,
        table: TableId,
        namespace_id: NamespaceId,
        page_byte_budget: usize,
    ) -> Self {
        let budget = page_byte_budget.max(1);
        let page_entries = (budget / 1024).clamp(1, DEFAULT_EXPORT_PAGE_ENTRIES);
        Self {
            version,
            table,
            namespace_id,
            cursor: [0u8; TIMER_KEY_LEN],
            has_cursor: false,
            fallback_cursor: None,
            buf: VecDeque::new(),
            exhausted: false,
            page_entries,
            page_byte_budget: budget,
        }
    }

    fn refill(&mut self) -> Result<(), StoreError> {
        if self.exhausted {
            return Ok(());
        }
        let prev_cursor = self.cursor;
        let prev_fb = self.fallback_cursor.clone();
        let lo_bound = if let Some(ref fb) = prev_fb {
            Bound::Excluded(fb.as_slice())
        } else if self.has_cursor {
            Bound::Excluded(prev_cursor.as_slice())
        } else {
            Bound::Included(TIMER_KEY_PREFIX)
        };
        let mut buf_bytes = 0usize;
        let mut truncated = false;
        let mut visited = 0usize;
        let mut decode_err: Option<StoreError> = None;
        let namespace_id = self.namespace_id;
        let page_byte_budget = self.page_byte_budget;
        let done = self.version.range(
            self.table,
            KeyRange::new(lo_bound, Bound::Excluded(TIMER_KEY_END)),
            self.page_entries,
            &mut |k, v| {
                if truncated || decode_err.is_some() {
                    return;
                }
                let is_match = decode_timer_namespace(v) == Some(namespace_id);
                if is_match {
                    let entry_bytes = k.len().saturating_add(v.len());
                    if !self.buf.is_empty()
                        && buf_bytes.saturating_add(entry_bytes) > page_byte_budget
                    {
                        truncated = true;
                        return;
                    }
                    visited += 1;
                    if k.len() == TIMER_KEY_LEN {
                        self.cursor.copy_from_slice(k);
                        self.has_cursor = true;
                        self.fallback_cursor = None;
                    } else {
                        self.fallback_cursor = Some(k.to_vec());
                    }
                    let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                        return;
                    };
                    match TimerRecord::decode(fire_at_ms, timer_id, v) {
                        Ok(rec) => {
                            buf_bytes = buf_bytes.saturating_add(entry_bytes);
                            self.buf.push_back(rec);
                        }
                        Err(err) => decode_err = Some(err),
                    }
                } else {
                    visited += 1;
                    if k.len() == TIMER_KEY_LEN {
                        self.cursor.copy_from_slice(k);
                        self.has_cursor = true;
                        self.fallback_cursor = None;
                    } else {
                        self.fallback_cursor = Some(k.to_vec());
                    }
                }
            },
        )?;
        if let Some(err) = decode_err {
            return Err(err);
        }
        if (done && !truncated) || visited == 0 {
            self.exhausted = true;
        }
        Ok(())
    }

    fn next_record(&mut self) -> Result<Option<TimerRecord>, StoreError> {
        if self.buf.is_empty() && !self.exhausted {
            self.refill()?;
        }
        Ok(self.buf.pop_front())
    }
}

fn count_timers_for_namespace(
    version: &dyn StateVersion,
    table: TableId,
    namespace_id: NamespaceId,
) -> Result<u64, StoreError> {
    let mut cursor = [0u8; TIMER_KEY_LEN];
    let mut has_cursor = false;
    let mut fallback_cursor: Option<Vec<u8>> = None;
    let mut count = 0u64;
    loop {
        let prev_cursor = cursor;
        let prev_fb = fallback_cursor.clone();
        let lo_bound = if let Some(ref fb) = prev_fb {
            Bound::Excluded(fb.as_slice())
        } else if has_cursor {
            Bound::Excluded(prev_cursor.as_slice())
        } else {
            Bound::Included(TIMER_KEY_PREFIX)
        };
        let mut visited = 0usize;
        let done = version.range(
            table,
            KeyRange::new(lo_bound, Bound::Excluded(TIMER_KEY_END)),
            DEFAULT_EXPORT_PAGE_ENTRIES,
            &mut |k, v| {
                visited += 1;
                if k.len() == TIMER_KEY_LEN {
                    cursor.copy_from_slice(k);
                    has_cursor = true;
                    fallback_cursor = None;
                } else {
                    fallback_cursor = Some(k.to_vec());
                }
                if decode_timer_namespace(v) == Some(namespace_id) && decode_timer_key(k).is_some()
                {
                    count += 1;
                }
            },
        )?;
        if done || visited == 0 {
            break;
        }
    }
    Ok(count)
}

struct MergedRunDataEntry {
    user_key: Vec<u8>,
    op: Op,
    value: Vec<u8>,
}

struct DualRunTableCursor<'r, 'a, S: BlockSealer + ?Sized> {
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    table: TableId,
    index_table: Option<TableId>,
    covering_above: &'r [(Vec<u8>, Vec<u8>)],
    prefixed: Option<SealedCursor<'r, 'a, S>>,
    unprefixed: Option<SealedCursor<'r, 'a, S>>,
    peek_prefixed: Option<MergedRunDataEntry>,
    peek_unprefixed: Option<MergedRunDataEntry>,
    emit_values: bool,
}

impl<'r, 'a, S: BlockSealer + ?Sized> DualRunTableCursor<'r, 'a, S> {
    fn open(
        opened: &'r SealedRun<'a, S>,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        table: TableId,
        index_table: Option<TableId>,
        covering_above: &'r [(Vec<u8>, Vec<u8>)],
        emit_values: bool,
    ) -> Result<Self, NamespaceMigrationError> {
        let has_table = opened
            .run()
            .footer()
            .tables
            .binary_search_by_key(&table.0, |t| t.table)
            .is_ok();
        let (prefixed, unprefixed) = if has_table {
            let pref_start = encode_ns_internal_key(table, namespace_id, key_scope, &[]);
            let unpref_start = table.0.to_be_bytes();
            (
                Some(opened.cursor(&pref_start)?),
                Some(opened.cursor(&unpref_start)?),
            )
        } else {
            (None, None)
        };
        let mut this = Self {
            namespace_id,
            key_scope,
            table,
            index_table,
            covering_above,
            prefixed,
            unprefixed,
            peek_prefixed: None,
            peek_unprefixed: None,
            emit_values,
        };
        this.fill_prefixed()?;
        this.fill_unprefixed()?;
        Ok(this)
    }

    fn fill_prefixed(&mut self) -> Result<(), NamespaceMigrationError> {
        if self.peek_prefixed.is_some() {
            return Ok(());
        }
        let Some(cur) = self.prefixed.as_mut() else {
            return Ok(());
        };
        for item in cur.by_ref() {
            let entry: OwnedEntry = item?;
            if table_of(&entry.key) != Some(self.table.0) {
                self.prefixed = None;
                return Ok(());
            }
            let Some((kns, ksc, inner)) = decode_ns_data_key(&entry.key[2..]) else {
                self.prefixed = None;
                return Ok(());
            };
            if kns != self.namespace_id || ksc != self.key_scope {
                self.prefixed = None;
                return Ok(());
            }
            if erase::covers(self.covering_above, &entry.key) {
                continue;
            }
            let user_key = inner.to_vec();
            let value = if self.emit_values {
                entry.value
            } else {
                Vec::new()
            };
            self.peek_prefixed = Some(MergedRunDataEntry {
                user_key,
                op: entry.op,
                value,
            });
            return Ok(());
        }
        self.prefixed = None;
        Ok(())
    }

    fn fill_unprefixed(&mut self) -> Result<(), NamespaceMigrationError> {
        if self.peek_unprefixed.is_some() {
            return Ok(());
        }
        let Some(cur) = self.unprefixed.as_mut() else {
            return Ok(());
        };
        for item in cur.by_ref() {
            let entry: OwnedEntry = item?;
            if table_of(&entry.key) != Some(self.table.0) {
                self.unprefixed = None;
                return Ok(());
            }
            if erase::covers(self.covering_above, &entry.key) {
                continue;
            }
            let raw_user_key = &entry.key[2..];
            if self.index_table == Some(self.table)
                && decode_ns_index_key(raw_user_key)
                    .is_some_and(|(kns, _)| kns == self.namespace_id)
            {
                continue;
            }
            if let Some((kns, ksc, _)) = decode_ns_data_key(raw_user_key)
                && (kns != self.namespace_id || ksc == self.key_scope)
            {
                continue;
            }
            let user_key = raw_user_key.to_vec();
            let value = if self.emit_values {
                entry.value
            } else {
                Vec::new()
            };
            self.peek_unprefixed = Some(MergedRunDataEntry {
                user_key,
                op: entry.op,
                value,
            });
            return Ok(());
        }
        self.unprefixed = None;
        Ok(())
    }

    fn peek_key(&self) -> Option<&[u8]> {
        match (self.peek_prefixed.as_ref(), self.peek_unprefixed.as_ref()) {
            (Some(a), Some(b)) => Some(a.user_key.as_slice().min(b.user_key.as_slice())),
            (Some(a), None) => Some(a.user_key.as_slice()),
            (None, Some(b)) => Some(b.user_key.as_slice()),
            (None, None) => None,
        }
    }

    fn pop(&mut self) -> Result<Option<MergedRunDataEntry>, NamespaceMigrationError> {
        let take_pref = match (self.peek_prefixed.as_ref(), self.peek_unprefixed.as_ref()) {
            (Some(a), Some(b)) => a.user_key <= b.user_key,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return Ok(None),
        };
        if take_pref {
            let out = self.peek_prefixed.take();
            self.fill_prefixed()?;
            Ok(out)
        } else {
            let out = self.peek_unprefixed.take();
            self.fill_unprefixed()?;
            Ok(out)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_scope_sealed_merged_with_live<'a>(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    data_table: Option<TableId>,
    index_table: Option<TableId>,
    opened_runs: &[SealedRun<'a, dyn BlockSealer + 'a>],
    covering_per_run: &[Vec<(Vec<u8>, Vec<u8>)>],
    live_cur: &mut Option<PagedVersionCursor<'_>>,
    tomb_cur: &mut Option<PagedVersionCursor<'_>>,
    emit_values: bool,
    mut on_entry: impl FnMut(TableId, Op, Vec<u8>, Vec<u8>),
) -> Result<(), NamespaceMigrationError> {
    // Collect sorted union of tables present across this scope's sealed runs.
    let mut table_set: BTreeSet<TableId> = BTreeSet::new();
    for opened in opened_runs {
        for tr in &opened.run().footer().tables {
            table_set.insert(TableId(tr.table));
        }
    }
    let tables: Vec<TableId> = table_set.into_iter().collect();
    let mut live_drained = false;

    for table in tables {
        if !live_drained
            && let Some(dt) = data_table
            && table > dt
        {
            drain_live_scope_entries(
                namespace_id,
                key_scope,
                dt,
                live_cur,
                tomb_cur,
                emit_values,
                &mut on_entry,
            )?;
            live_drained = true;
        }

        let mut run_cursors: Vec<DualRunTableCursor<'_, 'a, dyn BlockSealer + 'a>> =
            Vec::with_capacity(opened_runs.len());
        for (i, opened) in opened_runs.iter().enumerate() {
            run_cursors.push(DualRunTableCursor::open(
                opened,
                namespace_id,
                key_scope,
                table,
                index_table,
                &covering_per_run[i],
                emit_values,
            )?);
        }

        let is_data_table = data_table == Some(table);
        loop {
            let sealed_min_key: Option<Vec<u8>> = run_cursors
                .iter()
                .filter_map(|c| c.peek_key())
                .min()
                .map(|k| k.to_vec());

            let next_live_key: Option<Vec<u8>> = if is_data_table {
                peek_live_key_in_scope(live_cur, namespace_id, key_scope)?
            } else {
                None
            };

            let action_key = match (sealed_min_key.as_deref(), next_live_key.as_deref()) {
                (Some(s), Some(l)) => Some((s.min(l).to_vec(), l <= s, s <= l)),
                (Some(s), None) => Some((s.to_vec(), false, true)),
                (None, Some(l)) => Some((l.to_vec(), true, false)),
                (None, None) => break,
            };
            let Some((min_key, has_live, has_sealed)) = action_key else {
                break;
            };

            // Advance matching sealed cursors newest-to-oldest, folding `Op::Add` counters.
            let mut sealed_live: Option<(Op, Vec<u8>)> = None;
            if has_sealed {
                for cur in &mut run_cursors {
                    while cur.peek_key() == Some(min_key.as_slice()) {
                        let Some(entry) = cur.pop()? else {
                            break;
                        };
                        if !has_live {
                            match &mut sealed_live {
                                None => {
                                    sealed_live = Some((entry.op, entry.value));
                                }
                                Some((existing_op, existing_val)) => {
                                    if *existing_op == Op::Add && emit_values {
                                        match entry.op {
                                            Op::Add => {
                                                add_counter_bytes(existing_val, &entry.value)
                                            }
                                            Op::Put => {
                                                let mut base = entry.value;
                                                add_counter_bytes(&mut base, existing_val);
                                                *existing_op = Op::Put;
                                                *existing_val = base;
                                            }
                                            Op::Delete => {
                                                *existing_op = Op::Put;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if has_live {
                // Live store `Put` overrides both `ns_del:` tombstones and sealed runs.
                advance_tomb_through(tomb_cur, namespace_id, key_scope, min_key.as_slice())?;
                if let Some(live_cur_ref) = live_cur.as_mut()
                    && let Some((_, val)) = live_cur_ref.pop()?
                {
                    on_entry(table, Op::Put, min_key, val);
                }
            } else if is_data_table
                && consume_matching_tomb(tomb_cur, namespace_id, key_scope, min_key.as_slice())?
            {
                // Post-seal `ns_del:` tombstone shadows the sealed run entry.
            } else if let Some((op, val)) = sealed_live
                && op != Op::Delete
            {
                on_entry(table, op, min_key, val);
            }
        }

        if is_data_table {
            live_drained = true;
        }
    }

    if !live_drained && let Some(dt) = data_table {
        drain_live_scope_entries(
            namespace_id,
            key_scope,
            dt,
            live_cur,
            tomb_cur,
            emit_values,
            &mut on_entry,
        )?;
    }

    Ok(())
}

fn peek_live_key_in_scope(
    live_cur: &mut Option<PagedVersionCursor<'_>>,
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(cur) = live_cur.as_mut() else {
        return Ok(None);
    };
    while let Some((k, _)) = cur.peek()? {
        match decode_ns_data_key(k) {
            Some((kns, ksc, user_key)) if kns == namespace_id && ksc == key_scope => {
                return Ok(Some(user_key.to_vec()));
            }
            Some((kns, ksc, _)) if kns == namespace_id && ksc < key_scope => {
                let _ = cur.pop()?;
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn advance_tomb_through(
    tomb_cur: &mut Option<PagedVersionCursor<'_>>,
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    target_user_key: &[u8],
) -> Result<(), StoreError> {
    let Some(cur) = tomb_cur.as_mut() else {
        return Ok(());
    };
    while let Some((k, _)) = cur.peek()? {
        match decode_ns_data_tombstone_key(k) {
            Some((kns, ksc, user_key)) if kns == namespace_id => {
                if ksc < key_scope || (ksc == key_scope && user_key <= target_user_key) {
                    let _ = cur.pop()?;
                } else {
                    return Ok(());
                }
            }
            _ => {
                let _ = cur.pop()?;
            }
        }
    }
    Ok(())
}

fn consume_matching_tomb(
    tomb_cur: &mut Option<PagedVersionCursor<'_>>,
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    target_user_key: &[u8],
) -> Result<bool, StoreError> {
    let Some(cur) = tomb_cur.as_mut() else {
        return Ok(false);
    };
    while let Some((k, _)) = cur.peek()? {
        match decode_ns_data_tombstone_key(k) {
            Some((kns, ksc, user_key)) if kns == namespace_id => {
                if ksc < key_scope || (ksc == key_scope && user_key < target_user_key) {
                    let _ = cur.pop()?;
                    continue;
                }
                if ksc == key_scope && user_key == target_user_key {
                    let _ = cur.pop()?;
                    return Ok(true);
                }
                return Ok(false);
            }
            _ => {
                let _ = cur.pop()?;
            }
        }
    }
    Ok(false)
}

fn drain_live_scope_entries(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    data_table: TableId,
    live_cur: &mut Option<PagedVersionCursor<'_>>,
    tomb_cur: &mut Option<PagedVersionCursor<'_>>,
    emit_values: bool,
    on_entry: &mut impl FnMut(TableId, Op, Vec<u8>, Vec<u8>),
) -> Result<(), StoreError> {
    let Some(cur) = live_cur.as_mut() else {
        return Ok(());
    };
    while let Some((k, _)) = cur.peek()? {
        match decode_ns_data_key(k) {
            Some((kns, ksc, _)) if kns == namespace_id && ksc == key_scope => {
                if let Some((full_k, val)) = cur.pop()?
                    && let Some((_, _, user_key)) = decode_ns_data_key(&full_k)
                {
                    let owned_key = user_key.to_vec();
                    let out_val = if emit_values { val } else { Vec::new() };
                    on_entry(data_table, Op::Put, owned_key, out_val);
                }
            }
            Some((kns, ksc, _)) if kns == namespace_id && ksc < key_scope => {
                let _ = cur.pop()?;
            }
            _ => break,
        }
    }
    // Discard any tombstones strictly for `key_scope` since no sealed runs remain at `data_table`.
    if let Some(tc) = tomb_cur.as_mut() {
        while let Some((k, _)) = tc.peek()? {
            match decode_ns_data_tombstone_key(k) {
                Some((kns, ksc, _)) if kns == namespace_id && ksc <= key_scope => {
                    let _ = tc.pop()?;
                }
                Some((kns, _, _)) if kns == namespace_id => break,
                _ => {
                    let _ = tc.pop()?;
                }
            }
        }
    }
    Ok(())
}

struct ScopeIndexStream<'r, 'a, S: BlockSealer + ?Sized> {
    namespace_id: NamespaceId,
    index_table: TableId,
    cursors: Vec<(SealedCursor<'r, 'a, S>, Option<OwnedEntry>)>,
    covering: &'r [Vec<(Vec<u8>, Vec<u8>)>],
    peeked: Option<(Vec<u8>, Vec<u8>)>,
    emit_values: bool,
}

impl<'r, 'a, S: BlockSealer + ?Sized> ScopeIndexStream<'r, 'a, S> {
    fn open(
        namespace_id: NamespaceId,
        index_table: TableId,
        opened_runs: &'r [SealedRun<'a, S>],
        covering: &'r [Vec<(Vec<u8>, Vec<u8>)>],
        emit_values: bool,
    ) -> Result<Self, NamespaceMigrationError> {
        let start = encode_key(index_table, &ns_index_prefix(namespace_id));
        let mut cursors = Vec::with_capacity(opened_runs.len());
        for opened in opened_runs {
            let has_table = opened
                .run()
                .footer()
                .tables
                .binary_search_by_key(&index_table.0, |t| t.table)
                .is_ok();
            if has_table {
                cursors.push((opened.cursor(&start)?, None));
            }
        }
        let mut this = Self {
            namespace_id,
            index_table,
            cursors,
            covering,
            peeked: None,
            emit_values,
        };
        this.refill_all()?;
        this.advance_to_next_live()?;
        Ok(this)
    }

    fn refill_all(&mut self) -> Result<(), NamespaceMigrationError> {
        for (i, (cur, slot)) in self.cursors.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            for item in cur.by_ref() {
                let entry = item?;
                if table_of(&entry.key) != Some(self.index_table.0) {
                    break;
                }
                let Some((kns, _)) = decode_ns_index_key(&entry.key[2..]) else {
                    break;
                };
                if kns != self.namespace_id {
                    break;
                }
                if i < self.covering.len() && erase::covers(&self.covering[i], &entry.key) {
                    continue;
                }
                *slot = Some(entry);
                break;
            }
        }
        Ok(())
    }

    fn advance_to_next_live(&mut self) -> Result<(), NamespaceMigrationError> {
        self.peeked = None;
        loop {
            let min_key = self
                .cursors
                .iter()
                .filter_map(|(_, slot)| slot.as_ref().map(|e| &e.key[2..]))
                .min()
                .map(|k| k.to_vec());
            let Some(min_key) = min_key else {
                return Ok(());
            };
            let mut winner: Option<(Op, Vec<u8>)> = None;
            for (_, slot) in &mut self.cursors {
                if slot
                    .as_ref()
                    .is_some_and(|e| &e.key[2..] == min_key.as_slice())
                    && let Some(entry) = slot.take()
                    && winner.is_none()
                {
                    let val = if self.emit_values {
                        entry.value
                    } else {
                        Vec::new()
                    };
                    winner = Some((entry.op, val));
                }
            }
            self.refill_all()?;
            if let Some((op, val)) = winner
                && op != Op::Delete
            {
                self.peeked = Some((min_key, val));
                return Ok(());
            }
        }
    }

    fn peek_key(&self) -> Option<&[u8]> {
        self.peeked.as_ref().map(|(k, _)| k.as_slice())
    }

    fn pop(&mut self) -> Result<Option<KvPair>, NamespaceMigrationError> {
        let out = self.peeked.take();
        if out.is_some() {
            self.advance_to_next_live()?;
        }
        Ok(out)
    }
}

fn index_key_deleted_by_memtables(
    memtables: &[&PrefixMemTable],
    table: TableId,
    raw_idx_key: &[u8],
    ikey_buf: &mut Vec<u8>,
) -> bool {
    if memtables.is_empty() {
        return false;
    }
    ikey_buf.clear();
    ikey_buf.extend_from_slice(&table.0.to_be_bytes());
    ikey_buf.extend_from_slice(raw_idx_key);
    let mut probe: BTreeMap<(TableId, Vec<u8>), Vec<u8>> = BTreeMap::new();
    for &mem in memtables {
        if mem.covers_range_delete(ikey_buf) {
            return true;
        }
        probe.clear();
        probe.insert((table, raw_idx_key.to_vec()), Vec::new());
        mem.overlay_index_prefix(table, raw_idx_key, &mut probe);
        if !probe.contains_key(&(table, raw_idx_key.to_vec())) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn stream_namespace_data(
    namespace_id: NamespaceId,
    version: &dyn StateVersion,
    data_table: Option<TableId>,
    index_table: Option<TableId>,
    runs_by_scope: &BTreeMap<KeyScopeId, Vec<&SealedRunImage>>,
    sealer: Option<&dyn BlockSealer>,
    page_byte_budget: usize,
    emit_values: bool,
    mut on_entry: impl FnMut(KeyScopeId, TableId, Op, Vec<u8>, Vec<u8>),
) -> Result<(), NamespaceMigrationError> {
    let mut live_cur = data_table.map(|dt| {
        let lo = ns_data_prefix(namespace_id);
        let hi = exclusive_upper_bound_opt(&lo);
        PagedVersionCursor::new(version, dt, lo.to_vec(), hi, page_byte_budget, emit_values)
    });
    let mut tomb_cur = if !runs_by_scope.is_empty() {
        data_table.map(|dt| {
            let lo = ns_data_tombstone_prefix(namespace_id);
            let hi = exclusive_upper_bound_opt(&lo);
            PagedVersionCursor::new(version, dt, lo.to_vec(), hi, page_byte_budget, false)
        })
    } else {
        None
    };

    let mut run_scopes = runs_by_scope.iter().peekable();
    loop {
        let next_run_scope = run_scopes.peek().map(|&(&sc, _)| sc);
        let next_live_scope = if let Some(cur) = live_cur.as_mut() {
            loop {
                match cur.peek()? {
                    Some((k, _)) => match decode_ns_data_key(k) {
                        Some((kns, ksc, _)) if kns == namespace_id => break Some(ksc),
                        _ => {
                            let _ = cur.pop()?;
                        }
                    },
                    None => break None,
                }
            }
        } else {
            None
        };

        let cur_scope = match (next_run_scope, next_live_scope) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };

        if next_run_scope == Some(cur_scope) {
            let (_, scope_runs) = run_scopes.next().expect("peeked scope exists");
            let sealer_ref =
                sealer.ok_or(NamespaceMigrationError::MissingSealer { namespace_id })?;
            let mut opened_runs: Vec<SealedRun<'_, dyn BlockSealer + '_>> =
                Vec::with_capacity(scope_runs.len());
            let mut covering_per_run: Vec<Vec<(Vec<u8>, Vec<u8>)>> =
                Vec::with_capacity(scope_runs.len());
            let mut covering_above: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for &img in scope_runs {
                let opened = SealedRun::open(img, sealer_ref)?;
                covering_per_run.push(covering_above.clone());
                let ranges = opened.run().ranges();
                if !ranges.is_empty() {
                    covering_above.extend_from_slice(ranges);
                    covering_above = erase::coalesce(covering_above);
                }
                opened_runs.push(opened);
            }
            stream_scope_sealed_merged_with_live(
                namespace_id,
                cur_scope,
                data_table,
                index_table,
                &opened_runs,
                &covering_per_run,
                &mut live_cur,
                &mut tomb_cur,
                emit_values,
                |table, op, key, val| on_entry(cur_scope, table, op, key, val),
            )?;
        } else if let Some(dt) = data_table {
            drain_live_scope_entries(
                namespace_id,
                cur_scope,
                dt,
                &mut live_cur,
                &mut tomb_cur,
                emit_values,
                &mut |table, op, key, val| on_entry(cur_scope, table, op, key, val),
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_namespace_indexes(
    namespace_id: NamespaceId,
    version: &dyn StateVersion,
    index_table: Option<TableId>,
    runs_by_scope: &BTreeMap<KeyScopeId, Vec<&SealedRunImage>>,
    sealer: Option<&dyn BlockSealer>,
    index_memtables: &[&PrefixMemTable],
    page_byte_budget: usize,
    emit_values: bool,
    mut on_entry: impl FnMut(TableId, Vec<u8>, Vec<u8>),
) -> Result<(), NamespaceMigrationError> {
    let Some(table) = index_table else {
        return Ok(());
    };

    let idx_lo = ns_index_prefix(namespace_id);
    let idx_hi = exclusive_upper_bound_opt(&idx_lo);
    let mut store_cur = PagedVersionCursor::new(
        version,
        table,
        idx_lo.to_vec(),
        idx_hi,
        page_byte_budget,
        emit_values,
    );

    let mut scan = PrefixScan::new();
    for &mem in index_memtables {
        scan.push_memtable(mem);
    }
    let mut scratch = PrefixScratch::new();
    let ns_be = namespace_id.to_be_bytes();
    let mut mem_cur = if !index_memtables.is_empty() {
        Some(scan.cursor_index(table, &ns_be, &mut scratch)?)
    } else {
        None
    };
    let mut mem_peek: Option<(Vec<u8>, Vec<u8>)> = None;
    if let Some(mc) = mem_cur.as_mut() {
        while let Some((k, v)) = mc.next_entry()? {
            if decode_ns_index_key(k).is_some_and(|(kns, _)| kns == namespace_id) {
                let val = if emit_values { v.to_vec() } else { Vec::new() };
                mem_peek = Some((k.to_vec(), val));
                break;
            }
        }
    }

    // Open sealed runs only for scopes that actually carry `index_table`.
    let mut opened_groups: Vec<Vec<SealedRun<'_, dyn BlockSealer + '_>>> = Vec::new();
    let mut covering_groups: ScopeCoveringGroups = Vec::new();
    if !runs_by_scope.is_empty() {
        let sealer_ref = sealer.ok_or(NamespaceMigrationError::MissingSealer { namespace_id })?;
        for (_, scope_runs) in runs_by_scope.iter().rev() {
            let mut opened_scope = Vec::new();
            let mut covering_scope = Vec::new();
            let mut covering_above: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut any_has_idx_table = false;
            for &img in scope_runs {
                let opened = SealedRun::open(img, sealer_ref)?;
                let has_tbl = opened
                    .run()
                    .footer()
                    .tables
                    .binary_search_by_key(&table.0, |t| t.table)
                    .is_ok();
                if has_tbl {
                    any_has_idx_table = true;
                }
                covering_scope.push(covering_above.clone());
                let ranges = opened.run().ranges();
                if !ranges.is_empty() {
                    covering_above.extend_from_slice(ranges);
                    covering_above = erase::coalesce(covering_above);
                }
                opened_scope.push(opened);
            }
            if any_has_idx_table {
                opened_groups.push(opened_scope);
                covering_groups.push(covering_scope);
            }
        }
    }

    let mut sealed_streams: Vec<ScopeIndexStream<'_, '_, dyn BlockSealer + '_>> =
        Vec::with_capacity(opened_groups.len());
    for (opened_scope, covering_scope) in opened_groups.iter().zip(covering_groups.iter()) {
        sealed_streams.push(ScopeIndexStream::open(
            namespace_id,
            table,
            opened_scope,
            covering_scope,
            emit_values,
        )?);
    }

    let mut ikey_buf = Vec::new();
    loop {
        let mem_key = mem_peek.as_ref().map(|(k, _)| k.as_slice());
        let store_key = loop {
            match store_cur.peek()? {
                Some((k, _)) => {
                    if decode_ns_index_key(k).is_some_and(|(kns, _)| kns == namespace_id) {
                        break Some(k);
                    }
                    let _ = store_cur.pop()?;
                }
                None => break None,
            }
        };
        let sealed_key = sealed_streams.iter().filter_map(|s| s.peek_key()).min();

        let min_key = [mem_key, store_key, sealed_key]
            .into_iter()
            .flatten()
            .min()
            .map(|k| k.to_vec());
        let Some(min_key) = min_key else {
            break;
        };

        let mut emitted: Option<Vec<u8>> = None;
        let from_mem = mem_peek
            .as_ref()
            .is_some_and(|(k, _)| k.as_slice() == min_key.as_slice());
        if from_mem {
            let (_, val) = mem_peek.take().expect("mem_peek matched min_key");
            emitted = Some(val);
            if let Some(mc) = mem_cur.as_mut() {
                while let Some((k, v)) = mc.next_entry()? {
                    if decode_ns_index_key(k).is_some_and(|(kns, _)| kns == namespace_id) {
                        let next_val = if emit_values { v.to_vec() } else { Vec::new() };
                        mem_peek = Some((k.to_vec(), next_val));
                        break;
                    }
                }
            }
        }

        let from_store = store_cur
            .peek()?
            .is_some_and(|(k, _)| k == min_key.as_slice());
        if from_store
            && let Some((_, val)) = store_cur.pop()?
            && emitted.is_none()
        {
            emitted = Some(val);
        }

        for stream in &mut sealed_streams {
            if stream.peek_key() == Some(min_key.as_slice())
                && let Some((_, val)) = stream.pop()?
                && emitted.is_none()
            {
                emitted = Some(val);
            }
        }

        if let Some(val) = emitted {
            if !from_mem
                && index_key_deleted_by_memtables(
                    index_memtables,
                    table,
                    min_key.as_slice(),
                    &mut ikey_buf,
                )
            {
                continue;
            }
            on_entry(table, min_key, val);
        }
    }

    Ok(())
}

fn stream_namespace_idems(
    namespace_id: NamespaceId,
    version: &dyn StateVersion,
    idem: &TtlIdempotencyStore,
    now_ms: u64,
    page_byte_budget: usize,
    emit_values: bool,
    mut on_entry: impl FnMut(Option<IdemRecord>),
) -> Result<(), NamespaceMigrationError> {
    let ring_refs = idem.ring_entries_for_namespace_sorted(namespace_id);
    let mut ring_idx = 0usize;
    let mut disk_cur = PagedIdemCursor::new(
        version,
        idem.config().table,
        namespace_id,
        page_byte_budget,
        emit_values,
    );

    loop {
        let rk = ring_refs.get(ring_idx).map(|&(k, _)| k);
        let dk = disk_cur.peek_key()?;
        match (rk, dk) {
            (Some(r), Some(d)) if r < d => {
                let (_, slot_idx) = ring_refs[ring_idx];
                ring_idx += 1;
                if let Some(exp) = idem.ring_entry_expiry_at(slot_idx)
                    && exp > now_ms
                {
                    if emit_values {
                        if let Some(rec) = idem.ring_entry_at(slot_idx) {
                            on_entry(Some(rec));
                        }
                    } else {
                        on_entry(None);
                    }
                }
            }
            (Some(r), Some(d)) if r == d => {
                // RAM ring shadows spilled copy (including when ring entry is expired).
                let (_, slot_idx) = ring_refs[ring_idx];
                ring_idx += 1;
                if emit_values {
                    let _ = disk_cur.pop_full()?;
                } else {
                    let _ = disk_cur.pop_meta()?;
                }
                if let Some(exp) = idem.ring_entry_expiry_at(slot_idx)
                    && exp > now_ms
                {
                    if emit_values {
                        if let Some(rec) = idem.ring_entry_at(slot_idx) {
                            on_entry(Some(rec));
                        }
                    } else {
                        on_entry(None);
                    }
                }
            }
            (Some(_), Some(_)) | (None, Some(_)) => {
                if emit_values {
                    if let Some(rec) = disk_cur.pop_full()?
                        && rec.expires_at_ms > now_ms
                    {
                        on_entry(Some(rec));
                    }
                } else if let Some((_, exp)) = disk_cur.pop_meta()?
                    && exp > now_ms
                {
                    on_entry(None);
                }
            }
            (Some(_), None) => {
                let (_, slot_idx) = ring_refs[ring_idx];
                ring_idx += 1;
                if let Some(exp) = idem.ring_entry_expiry_at(slot_idx)
                    && exp > now_ms
                {
                    if emit_values {
                        if let Some(rec) = idem.ring_entry_at(slot_idx) {
                            on_entry(Some(rec));
                        }
                    } else {
                        on_entry(None);
                    }
                }
            }
            (None, None) => break,
        }
    }
    Ok(())
}

/// Exports ALL state belonging strictly to `namespace_id` — every [`KeyScopeId`]
/// data entry (from both sealed multi-scope runs and the live state store),
/// secondary `idx:<ns>` index entries, durable timers, and unexpired
/// [`TtlIdempotencyStore`] records — without touching, decrypting, or leaking
/// any other namespace.
///
/// Implemented by collecting [`export_namespace_snapshot_stream`] so no large
/// intermediate `BTreeMap` is held in memory during export.
pub fn export_namespace_snapshot<S: StateStore>(
    namespace_id: NamespaceId,
    store: &S,
    wheel: &DiskTimerWheel,
    idem: &TtlIdempotencyStore,
    cfg: &NamespaceExportConfig<'_>,
) -> Result<NamespaceSnapshot, NamespaceMigrationError> {
    let mut chunks = Vec::new();
    let header =
        export_namespace_snapshot_stream(namespace_id, store, wheel, idem, cfg, |chunk| {
            chunks.push(chunk);
        })?;
    Ok(NamespaceSnapshot { header, chunks })
}

/// Two-pass bounded-memory streaming export over a single pinned
/// [`StateVersion`] snapshot.
///
/// Pass 1 performs count-only streaming scans without cloning values or timer
/// payloads to assemble [`NamespaceSnapshotHeader`] (preserving 100% digest
/// compatibility with [`compute_snapshot_digest`]). Pass 2 streams each
/// [`NamespaceSnapshotChunk`] lazily in canonical order to `emit` (dropping
/// each chunk before reading the next) and finishes with
/// [`NamespaceSnapshotChunk::Trailer`].
pub fn export_namespace_snapshot_stream<S: StateStore>(
    namespace_id: NamespaceId,
    store: &S,
    wheel: &DiskTimerWheel,
    idem: &TtlIdempotencyStore,
    cfg: &NamespaceExportConfig<'_>,
    emit: impl FnMut(NamespaceSnapshotChunk),
) -> Result<NamespaceSnapshotHeader, NamespaceMigrationError> {
    export_namespace_snapshot_stream_with_budget(
        namespace_id,
        store,
        wheel,
        idem,
        cfg,
        DEFAULT_EXPORT_PAGE_BYTES,
        emit,
    )
}

/// Streaming export variant allowing callers to cap the internal page buffer
/// budget (`max_page_bytes`, minimum 1 byte).
#[allow(
    clippy::too_many_arguments,
    reason = "explicit namespace, stores, config, streaming byte budget, and sink callback"
)]
pub fn export_namespace_snapshot_stream_with_budget<S: StateStore>(
    namespace_id: NamespaceId,
    store: &S,
    wheel: &DiskTimerWheel,
    idem: &TtlIdempotencyStore,
    cfg: &NamespaceExportConfig<'_>,
    max_page_bytes: usize,
    mut emit: impl FnMut(NamespaceSnapshotChunk),
) -> Result<NamespaceSnapshotHeader, NamespaceMigrationError> {
    let page_byte_budget = max_page_bytes.max(1);
    let version = store.version();

    // Refuse to export a namespace whose target import has not yet finished.
    let marker_key = encode_ns_import_marker_key(namespace_id);
    let mut marker_buf = Vec::new();
    if wheel.importing_namespaces().contains(&namespace_id)
        || version.get(wheel.config().table, &marker_key, &mut marker_buf)?
    {
        return Err(NamespaceMigrationError::ImportInProgress { namespace_id });
    }

    // Group sealed run images strictly for `namespace_id` (foreign runs are
    // skipped without opening or decrypting).
    let mut runs_by_scope: BTreeMap<KeyScopeId, Vec<&SealedRunImage>> = BTreeMap::new();
    for &run in cfg.sealed_runs {
        if run.scope.namespace_id == namespace_id {
            runs_by_scope
                .entry(run.scope.key_scope)
                .or_default()
                .push(run);
        }
    }
    if !runs_by_scope.is_empty() && cfg.sealer.is_none() {
        return Err(NamespaceMigrationError::MissingSealer { namespace_id });
    }

    // Pass 1: count-only bounded streaming pass over the pinned `version`.
    let mut key_scopes: Vec<KeyScopeId> = Vec::new();
    let mut record_count = 0u64;
    stream_namespace_data(
        namespace_id,
        version.as_ref(),
        cfg.data_table,
        cfg.index_table,
        &runs_by_scope,
        cfg.sealer,
        page_byte_budget,
        false,
        |key_scope, _, _, _, _| {
            if key_scopes.last() != Some(&key_scope) {
                key_scopes.push(key_scope);
            }
            record_count += 1;
        },
    )?;

    let mut index_count = 0u64;
    stream_namespace_indexes(
        namespace_id,
        version.as_ref(),
        cfg.index_table,
        &runs_by_scope,
        cfg.sealer,
        cfg.index_memtables,
        page_byte_budget,
        false,
        |_, _, _| {
            index_count += 1;
        },
    )?;

    let timer_count =
        count_timers_for_namespace(version.as_ref(), wheel.config().table, namespace_id)?;

    let mut idem_count = 0u64;
    stream_namespace_idems(
        namespace_id,
        version.as_ref(),
        idem,
        cfg.now_ms,
        page_byte_budget,
        false,
        |_| {
            idem_count += 1;
        },
    )?;

    let header = NamespaceSnapshotHeader {
        namespace_id,
        cutover_lsn: cfg.cutover_lsn,
        hlc_ts: cfg.hlc_ts,
        key_scopes,
        record_count,
        timer_count,
        idem_count,
        index_count,
    };

    // Pass 2: lazy chunk-by-chunk emit over the exact same pinned `version`.
    let mut hasher = Sha256::new();
    hash_snapshot_header(&mut hasher, &header);

    stream_namespace_data(
        namespace_id,
        version.as_ref(),
        cfg.data_table,
        cfg.index_table,
        &runs_by_scope,
        cfg.sealer,
        page_byte_budget,
        true,
        |key_scope, table, op, key, value| {
            let chunk = NamespaceSnapshotChunk::KeyScopeData {
                namespace_id,
                key_scope,
                table,
                op,
                key,
                value,
            };
            hash_snapshot_chunk(&mut hasher, &chunk);
            emit(chunk);
        },
    )?;

    stream_namespace_indexes(
        namespace_id,
        version.as_ref(),
        cfg.index_table,
        &runs_by_scope,
        cfg.sealer,
        cfg.index_memtables,
        page_byte_budget,
        true,
        |table, key, value| {
            let chunk = NamespaceSnapshotChunk::SecondaryIndexEntry {
                namespace_id,
                table,
                key,
                value,
            };
            hash_snapshot_chunk(&mut hasher, &chunk);
            emit(chunk);
        },
    )?;

    let mut timer_cur = PagedTimerCursor::new(
        version.as_ref(),
        wheel.config().table,
        namespace_id,
        page_byte_budget,
    );
    while let Some(record) = timer_cur.next_record()? {
        let chunk = NamespaceSnapshotChunk::DurableTimer { record };
        hash_snapshot_chunk(&mut hasher, &chunk);
        emit(chunk);
    }

    stream_namespace_idems(
        namespace_id,
        version.as_ref(),
        idem,
        cfg.now_ms,
        page_byte_budget,
        true,
        |maybe_rec| {
            if let Some(record) = maybe_rec {
                let chunk = NamespaceSnapshotChunk::IdempotencyEntry { record };
                hash_snapshot_chunk(&mut hasher, &chunk);
                emit(chunk);
            }
        },
    )?;

    let digest = hasher.finalize();
    let mut sha256_or_crc = [0u8; 32];
    sha256_or_crc.copy_from_slice(&digest);
    emit(NamespaceSnapshotChunk::Trailer { sha256_or_crc });

    Ok(header)
}

/// Mutation carried by a final cutover WAL delta record replayed after
/// importing a namespace snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalDeltaOp {
    /// Insert or overwrite a `(table, key_scope, key) -> value` data record.
    PutData {
        /// Target `zr-state` table identifier.
        table: TableId,
        /// Key scope within the namespace.
        key_scope: KeyScopeId,
        /// User key bytes.
        key: Vec<u8>,
        /// Value bytes (plaintext or Layer-2 sealed record payload).
        value: Vec<u8>,
    },
    /// Delete a `(table, key_scope, key)` data record.
    DeleteData {
        /// Target `zr-state` table identifier.
        table: TableId,
        /// Key scope within the namespace.
        key_scope: KeyScopeId,
        /// User key bytes.
        key: Vec<u8>,
    },
    /// Insert or overwrite a secondary index entry (`idx:<ns><suffix>`).
    PutIndex {
        /// Secondary index `zr-state` table identifier.
        table: TableId,
        /// Full secondary index key (`idx:<namespace_id: 16 BE><suffix>`).
        key: Vec<u8>,
        /// Secondary index value bytes.
        value: Vec<u8>,
    },
    /// Delete a secondary index entry (`idx:<ns><suffix>`).
    DeleteIndex {
        /// Secondary index `zr-state` table identifier.
        table: TableId,
        /// Full secondary index key (`idx:<namespace_id: 16 BE><suffix>`).
        key: Vec<u8>,
    },
    /// Schedule or replace a durable timer belonging to the migrating namespace.
    ScheduleTimer(TimerRecord),
    /// Cancel or mark already-fired a durable timer by `timer_id`.
    CancelTimer {
        /// Timer identifier to remove on the target store.
        timer_id: u64,
    },
}

/// One committed WAL delta record belonging to a migrating namespace, replayed
/// idempotently during [`import_namespace_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalDeltaEntry {
    /// Source cluster log sequence number of this committed entry.
    pub lsn: u64,
    /// Owning namespace identifier.
    pub namespace_id: NamespaceId,
    /// Hybrid Logical Clock timestamp of this commit.
    pub hlc_ts: HlcTimestamp,
    /// Optional 256-bit caller idempotency key for duplicate suppression.
    pub idempotency_key: Option<[u8; 32]>,
    /// Cached reply bytes recorded into [`TtlIdempotencyStore`] when `idempotency_key` is set.
    pub reply: Vec<u8>,
    /// Optional explicit idempotency TTL override in milliseconds (`None` uses store default).
    pub idem_ttl_ms: Option<u64>,
    /// State mutation to apply when not already covered by snapshot or idempotency state.
    pub op: WalDeltaOp,
}

/// Summary returned by [`import_namespace_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamespaceImportReport {
    /// Namespace that was imported.
    pub namespace_id: NamespaceId,
    /// Cutover LSN declared by the imported snapshot header.
    pub cutover_lsn: u64,
    /// Number of [`NamespaceSnapshotChunk::KeyScopeData`] entries loaded.
    pub records_loaded: u64,
    /// Number of [`NamespaceSnapshotChunk::SecondaryIndexEntry`] entries loaded.
    pub indexes_loaded: u64,
    /// Number of [`NamespaceSnapshotChunk::DurableTimer`] entries loaded.
    pub timers_loaded: u64,
    /// Number of unexpired [`NamespaceSnapshotChunk::IdempotencyEntry`] entries loaded.
    pub idem_loaded: u64,
    /// Number of `wal_delta` entries applied on top of the snapshot.
    pub delta_applied: u64,
    /// Number of `wal_delta` entries skipped because `entry.lsn <= cutover_lsn`.
    pub delta_skipped_lsn: u64,
    /// Number of `wal_delta` entries skipped because their idempotency key was already recorded.
    pub delta_skipped_idempotent: u64,
    /// Highest source LSN reflected after snapshot import and delta replay.
    pub highest_lsn: u64,
}

/// Batch sizing bounds for streaming and bounded-batch namespace imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceImportOptions {
    /// Maximum estimated key+value payload bytes staged before flushing a batch
    /// to the target store (clamped to `1..=zr_core::limits::RECORD_BYTES`).
    pub max_batch_bytes: usize,
    /// Maximum logical entries staged before flushing a batch to the target
    /// store (clamped to `1..=zr_core::limits::RECORD_ENTRIES / 2`).
    pub max_batch_entries: usize,
}

impl Default for NamespaceImportOptions {
    fn default() -> Self {
        Self {
            max_batch_bytes: DEFAULT_IMPORT_BATCH_BYTES,
            max_batch_entries: DEFAULT_IMPORT_BATCH_ENTRIES,
        }
    }
}

struct StagedDataWrite {
    table: TableId,
    key_scope: KeyScopeId,
    op: Op,
    key: Vec<u8>,
    value: Vec<u8>,
}

struct StagedTimerWrite {
    timer_key: [u8; TIMER_KEY_LEN],
    timer_id_key: [u8; TIMER_ID_INDEX_LEN],
    fire_at_be: [u8; 8],
    encoded: Vec<u8>,
    stale_key: Option<[u8; TIMER_KEY_LEN]>,
}

/// Push-based bounded-batch importer that holds an importing tenant invisible
/// behind a durable [`NS_IMPORT_MARKER_PREFIX`] marker until the final
/// [`NamespaceSnapshotChunk::Trailer`] SHA-256 digest and counts verify.
///
/// Connects directly to [`export_namespace_snapshot_stream`]'s callback on a
/// single thread with zero intermediate snapshot buffering. After each bounded
/// batch commit, drains `while target_store.step()? {}` so `DiskStore` flushes
/// frozen memtables to L0 runs immediately.
pub struct NamespaceBatchImporter {
    namespace_id: NamespaceId,
    header: NamespaceSnapshotHeader,
    options: NamespaceImportOptions,
    max_batch_bytes: usize,
    max_batch_ops: usize,
    hasher: Sha256,
    saw_trailer: bool,
    trailer_digest: Option<[u8; 32]>,
    records_loaded: u64,
    indexes_loaded: u64,
    timers_loaded: u64,
    idem_chunks_seen: u64,
    idem_loaded: u64,
    staged_data: Vec<StagedDataWrite>,
    staged_indexes: Vec<(TableId, Vec<u8>, Vec<u8>)>,
    staged_timers: Vec<StagedTimerWrite>,
    staged_idems: Vec<IdemRecord>,
    staged_bytes: usize,
    staged_ops: usize,
    marker_written: bool,
    data_tables: BTreeSet<TableId>,
    index_tables: BTreeSet<TableId>,
    scratch_timer: Vec<u8>,
}

impl NamespaceBatchImporter {
    /// Starts a bounded-batch import for `namespace_id`, durably writing
    /// [`NS_IMPORT_MARKER_PREFIX`] into `target_wheel.config().table` so the
    /// tenant stays hidden from timer firing, listing, and export until
    /// [`Self::finish`] succeeds.
    pub fn begin<S: StateStore>(
        namespace_id: NamespaceId,
        header: NamespaceSnapshotHeader,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        options: NamespaceImportOptions,
    ) -> Result<Self, NamespaceMigrationError> {
        if header.namespace_id != namespace_id {
            return Err(NamespaceMigrationError::NamespaceMismatch {
                expected: namespace_id,
                found: header.namespace_id,
            });
        }
        let max_batch_bytes = options
            .max_batch_bytes
            .clamp(1, zr_core::limits::RECORD_BYTES);
        let max_batch_ops = options
            .max_batch_entries
            .clamp(1, (zr_core::limits::RECORD_ENTRIES / 2).max(1))
            .saturating_mul(2)
            .min(zr_core::limits::RECORD_ENTRIES);

        let marker_key = encode_ns_import_marker_key(namespace_id);
        let next_lsn = Lsn(target_store.position().0.saturating_add(1));
        let Some(writer) = target_store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "target state store refused namespace import marker write".into(),
            )
            .into());
        };
        writer.put(target_wheel.config().table, &marker_key, &[1u8]);
        target_store.commit_durable()?;
        target_wheel.mark_importing(namespace_id);

        let mut hasher = Sha256::new();
        hash_snapshot_header(&mut hasher, &header);

        Ok(Self {
            namespace_id,
            header,
            options,
            max_batch_bytes,
            max_batch_ops,
            hasher,
            saw_trailer: false,
            trailer_digest: None,
            records_loaded: 0,
            indexes_loaded: 0,
            timers_loaded: 0,
            idem_chunks_seen: 0,
            idem_loaded: 0,
            staged_data: Vec::new(),
            staged_indexes: Vec::new(),
            staged_timers: Vec::new(),
            staged_idems: Vec::new(),
            staged_bytes: 0,
            staged_ops: 0,
            marker_written: true,
            data_tables: BTreeSet::new(),
            index_tables: BTreeSet::new(),
            scratch_timer: Vec::new(),
        })
    }

    /// Active batch sizing options.
    #[inline]
    pub const fn options(&self) -> NamespaceImportOptions {
        self.options
    }

    /// Snapshot header validated at [`Self::begin`].
    #[inline]
    pub const fn header(&self) -> &NamespaceSnapshotHeader {
        &self.header
    }

    /// Validates, hashes, stages, and (when batch bounds are reached) flushes a
    /// single [`NamespaceSnapshotChunk`]. On error, rolls back any partial
    /// writes via bounded purge (leaving the import marker durable if a store
    /// fault prevents cleanup).
    pub fn push_chunk<S: StateStore>(
        &mut self,
        chunk: NamespaceSnapshotChunk,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
        now_ms: u64,
    ) -> Result<(), NamespaceMigrationError> {
        if let Err(err) =
            self.push_chunk_inner(chunk, target_store, target_wheel, target_idem, now_ms)
        {
            let _ = self.rollback_inner(target_store, target_wheel, target_idem);
            return Err(err);
        }
        Ok(())
    }

    fn push_chunk_inner<S: StateStore>(
        &mut self,
        chunk: NamespaceSnapshotChunk,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
        now_ms: u64,
    ) -> Result<(), NamespaceMigrationError> {
        if self.saw_trailer {
            return Err(NamespaceMigrationError::UnexpectedTrailer);
        }
        if let NamespaceSnapshotChunk::Trailer { sha256_or_crc } = chunk {
            self.saw_trailer = true;
            self.trailer_digest = Some(sha256_or_crc);
            return Ok(());
        }

        // Validate chunk membership and compute bounded batch cost before staging.
        let (est_bytes, est_ops) = match &chunk {
            NamespaceSnapshotChunk::KeyScopeData {
                namespace_id,
                key,
                value,
                ..
            } => {
                if *namespace_id != self.namespace_id {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: self.namespace_id,
                        found: *namespace_id,
                    });
                }
                let bytes = (NS_DATA_HEADER_LEN + NS_DATA_TOMBSTONE_HEADER_LEN)
                    .saturating_add(key.len().saturating_mul(2))
                    .saturating_add(value.len());
                (bytes, 2usize)
            }
            NamespaceSnapshotChunk::SecondaryIndexEntry {
                namespace_id,
                key,
                value,
                ..
            } => {
                if *namespace_id != self.namespace_id {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: self.namespace_id,
                        found: *namespace_id,
                    });
                }
                match decode_ns_index_key(key) {
                    Some((kns, _)) if kns == self.namespace_id => {}
                    Some((kns, _)) => {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: self.namespace_id,
                            found: kns,
                        });
                    }
                    None => return Err(NamespaceMigrationError::InvalidIndexKey),
                }
                (key.len().saturating_add(value.len()), 1usize)
            }
            NamespaceSnapshotChunk::DurableTimer { record } => {
                if record.namespace_id != self.namespace_id {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: self.namespace_id,
                        found: record.namespace_id,
                    });
                }
                let bytes = TIMER_KEY_LEN
                    .saturating_add(TIMER_ID_INDEX_LEN)
                    .saturating_add(8)
                    .saturating_add(TIMER_VALUE_HEADER_LEN)
                    .saturating_add(record.routing_key.len())
                    .saturating_add(record.payload.len());
                (bytes, 3usize)
            }
            NamespaceSnapshotChunk::IdempotencyEntry { record } => {
                if record.namespace_id != self.namespace_id {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: self.namespace_id,
                        found: record.namespace_id,
                    });
                }
                let bytes = IDEM_KEY_LEN
                    .saturating_add(IDEM_EXP_KEY_LEN)
                    .saturating_add(IDEM_VALUE_HEADER_LEN)
                    .saturating_add(record.reply.len());
                (bytes, 4usize)
            }
            NamespaceSnapshotChunk::Trailer { .. } => unreachable!(),
        };

        if self.staged_ops > 0
            && (self.staged_bytes.saturating_add(est_bytes) > self.max_batch_bytes
                || self.staged_ops.saturating_add(est_ops) > self.max_batch_ops)
        {
            self.flush_batch(target_store, target_wheel, target_idem, now_ms)?;
        }

        hash_snapshot_chunk(&mut self.hasher, &chunk);

        match chunk {
            NamespaceSnapshotChunk::KeyScopeData {
                key_scope,
                table,
                op,
                key,
                value,
                ..
            } => {
                self.data_tables.insert(table);
                self.staged_data.push(StagedDataWrite {
                    table,
                    key_scope,
                    op,
                    key,
                    value,
                });
                self.records_loaded += 1;
            }
            NamespaceSnapshotChunk::SecondaryIndexEntry {
                table, key, value, ..
            } => {
                self.index_tables.insert(table);
                self.staged_indexes.push((table, key, value));
                self.indexes_loaded += 1;
            }
            NamespaceSnapshotChunk::DurableTimer { record } => {
                let stale_key = if let Some((old_fire_at_ms, owner)) =
                    target_wheel.lookup_owner(target_store, record.timer_id)?
                {
                    if owner != self.namespace_id {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: self.namespace_id,
                            found: owner,
                        });
                    }
                    (old_fire_at_ms != record.fire_at_ms)
                        .then(|| encode_timer_key(old_fire_at_ms, record.timer_id))
                } else {
                    None
                };
                self.scratch_timer.clear();
                record.encode_into(&mut self.scratch_timer)?;
                self.staged_timers.push(StagedTimerWrite {
                    timer_key: encode_timer_key(record.fire_at_ms, record.timer_id),
                    timer_id_key: encode_timer_id_key(record.timer_id),
                    fire_at_be: record.fire_at_ms.to_be_bytes(),
                    encoded: std::mem::take(&mut self.scratch_timer),
                    stale_key,
                });
                self.timers_loaded += 1;
            }
            NamespaceSnapshotChunk::IdempotencyEntry { record } => {
                self.staged_idems.push(record);
                self.idem_chunks_seen += 1;
            }
            NamespaceSnapshotChunk::Trailer { .. } => unreachable!(),
        }

        self.staged_bytes = self.staged_bytes.saturating_add(est_bytes);
        self.staged_ops = self.staged_ops.saturating_add(est_ops);

        if self.staged_bytes >= self.max_batch_bytes || self.staged_ops >= self.max_batch_ops {
            self.flush_batch(target_store, target_wheel, target_idem, now_ms)?;
        }
        Ok(())
    }

    /// Flushes any staged partial batch, verifies the trailer SHA-256 digest and
    /// header counts, replays `wal_delta` idempotently, and only then clears the
    /// durable import-in-progress marker so the tenant becomes visible.
    ///
    /// On verification failure or delta validation error, rolls back all
    /// partial writes via bounded purge before returning the error.
    pub fn finish<S: StateStore>(
        mut self,
        wal_delta: &[WalDeltaEntry],
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
        now_ms: u64,
    ) -> Result<NamespaceImportReport, NamespaceMigrationError> {
        let verify_res = (|| -> Result<(), NamespaceMigrationError> {
            let Some(expected_digest) = self.trailer_digest else {
                return Err(NamespaceMigrationError::MissingTrailer);
            };
            if self.records_loaded != self.header.record_count {
                return Err(NamespaceMigrationError::CountMismatch {
                    kind: "records",
                    expected: self.header.record_count,
                    actual: self.records_loaded,
                });
            }
            if self.indexes_loaded != self.header.index_count {
                return Err(NamespaceMigrationError::CountMismatch {
                    kind: "indexes",
                    expected: self.header.index_count,
                    actual: self.indexes_loaded,
                });
            }
            if self.timers_loaded != self.header.timer_count {
                return Err(NamespaceMigrationError::CountMismatch {
                    kind: "timers",
                    expected: self.header.timer_count,
                    actual: self.timers_loaded,
                });
            }
            if self.idem_chunks_seen != self.header.idem_count {
                return Err(NamespaceMigrationError::CountMismatch {
                    kind: "idempotency",
                    expected: self.header.idem_count,
                    actual: self.idem_chunks_seen,
                });
            }
            let digest = self.hasher.clone().finalize();
            let mut actual_digest = [0u8; 32];
            actual_digest.copy_from_slice(&digest);
            if actual_digest != expected_digest {
                return Err(NamespaceMigrationError::ChecksumMismatch {
                    expected: expected_digest,
                    actual: actual_digest,
                });
            }
            validate_wal_delta(
                self.namespace_id,
                self.header.cutover_lsn,
                wal_delta,
                target_store,
                target_wheel,
            )?;
            Ok(())
        })();

        if let Err(err) = verify_res {
            let _ = self.rollback_inner(target_store, target_wheel, target_idem);
            return Err(err);
        }

        if let Err(err) = self.flush_batch(target_store, target_wheel, target_idem, now_ms) {
            let _ = self.rollback_inner(target_store, target_wheel, target_idem);
            return Err(err);
        }

        let (delta_applied, delta_skipped_lsn, delta_skipped_idempotent, highest_lsn) =
            replay_wal_delta(
                self.namespace_id,
                self.header.cutover_lsn,
                wal_delta,
                target_store,
                target_wheel,
                target_idem,
                now_ms,
            )?;

        // Clear the importing marker ONLY after trailer verification and delta
        // replay succeed so a crash mid-import never exposes partial state.
        if self.marker_written {
            let marker_key = encode_ns_import_marker_key(self.namespace_id);
            let next_lsn = Lsn(target_store.position().0.saturating_add(1));
            let Some(writer) = target_store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "target state store refused namespace import marker clear".into(),
                )
                .into());
            };
            writer.delete(target_wheel.config().table, &marker_key);
            target_store.commit_durable()?;
            target_wheel.clear_importing(self.namespace_id);
            self.marker_written = false;
        }
        while target_store.step()? {}

        target_wheel.reset_prefetch();
        let _ = target_wheel.refill_prefetch(target_store, now_ms)?;

        Ok(NamespaceImportReport {
            namespace_id: self.namespace_id,
            cutover_lsn: self.header.cutover_lsn,
            records_loaded: self.records_loaded,
            indexes_loaded: self.indexes_loaded,
            timers_loaded: self.timers_loaded,
            idem_loaded: self.idem_loaded,
            delta_applied,
            delta_skipped_lsn,
            delta_skipped_idempotent,
            highest_lsn,
        })
    }

    /// Aborts the import and rolls back partial writes via bounded purge,
    /// clearing the importing marker only after cleanup succeeds.
    pub fn abort<S: StateStore>(
        mut self,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
    ) -> Result<(), NamespaceMigrationError> {
        self.rollback_inner(target_store, target_wheel, target_idem)
    }

    fn flush_batch<S: StateStore>(
        &mut self,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
        now_ms: u64,
    ) -> Result<(), NamespaceMigrationError> {
        if !self.staged_data.is_empty()
            || !self.staged_indexes.is_empty()
            || !self.staged_timers.is_empty()
        {
            let timer_table = target_wheel.config().table;
            let next_lsn = Lsn(target_store.position().0.saturating_add(1));
            let Some(writer) = target_store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "target state store refused namespace snapshot import batch".into(),
                )
                .into());
            };
            for row in &self.staged_data {
                let full_key = encode_ns_data_key(self.namespace_id, row.key_scope, &row.key);
                let tomb_key =
                    encode_ns_data_tombstone_key(self.namespace_id, row.key_scope, &row.key);
                match row.op {
                    Op::Put => {
                        writer.delete(row.table, &tomb_key);
                        writer.put(row.table, &full_key, &row.value);
                    }
                    Op::Delete => {
                        writer.delete(row.table, &full_key);
                        writer.put(row.table, &tomb_key, &[]);
                    }
                    Op::Add => {
                        writer.delete(row.table, &tomb_key);
                        if !row.value.is_empty() && row.value.len().is_multiple_of(16) {
                            let (chunks, _) = row.value.as_chunks::<16>();
                            let lanes: Vec<i128> =
                                chunks.iter().map(|c| i128::from_le_bytes(*c)).collect();
                            writer.add(row.table, &full_key, &lanes);
                        } else {
                            writer.put(row.table, &full_key, &row.value);
                        }
                    }
                }
            }
            for (table, key, value) in &self.staged_indexes {
                writer.put(*table, key, value);
            }
            for timer in &self.staged_timers {
                if let Some(ref stale) = timer.stale_key {
                    writer.delete(timer_table, stale);
                }
                writer.put(timer_table, &timer.timer_key, &timer.encoded);
                writer.put(timer_table, &timer.timer_id_key, &timer.fire_at_be);
            }
            target_store.commit_durable()?;
        }

        if !self.staged_idems.is_empty() {
            let loaded = target_idem.import_batch(target_store, &self.staged_idems, now_ms)?;
            self.idem_loaded += loaded as u64;
        }

        self.staged_data.clear();
        self.staged_indexes.clear();
        self.staged_timers.clear();
        self.staged_idems.clear();
        self.staged_bytes = 0;
        self.staged_ops = 0;

        while target_store.step()? {}
        Ok(())
    }

    fn rollback_inner<S: StateStore>(
        &mut self,
        target_store: &mut S,
        target_wheel: &mut DiskTimerWheel,
        target_idem: &mut TtlIdempotencyStore,
    ) -> Result<(), NamespaceMigrationError> {
        self.staged_data.clear();
        self.staged_indexes.clear();
        self.staged_timers.clear();
        self.staged_idems.clear();
        self.staged_bytes = 0;
        self.staged_ops = 0;

        // Chunk range deletions to stay strictly inside `RECORD_RANGE_DELETIONS`.
        let mut range_ops: Vec<(TableId, Vec<u8>, Vec<u8>)> = Vec::new();
        let mut hi_buf = Vec::new();
        for &dt in &self.data_tables {
            let lo = ns_data_prefix(self.namespace_id);
            if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
                range_ops.push((dt, lo.to_vec(), hi_buf.clone()));
            }
            let tomb_lo = ns_data_tombstone_prefix(self.namespace_id);
            if PrefixKey::exclusive_upper_bound(&tomb_lo, &mut hi_buf) {
                range_ops.push((dt, tomb_lo.to_vec(), hi_buf.clone()));
            }
        }
        for &it in &self.index_tables {
            let lo = ns_index_prefix(self.namespace_id);
            if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
                range_ops.push((it, lo.to_vec(), hi_buf.clone()));
            }
        }
        let max_ranges = zr_core::limits::RECORD_RANGE_DELETIONS.max(1);
        for chunk in range_ops.chunks(max_ranges) {
            let next_lsn = Lsn(target_store.position().0.saturating_add(1));
            let Some(writer) = target_store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "target state store refused import rollback range deletion".into(),
                )
                .into());
            };
            for (tbl, lo, hi) in chunk {
                writer.delete_range(*tbl, lo, hi);
            }
            target_store.commit_durable()?;
            while target_store.step()? {}
        }

        let _ = target_wheel.purge_namespace(target_store, self.namespace_id)?;
        let _ = target_idem.purge_namespace(target_store, self.namespace_id)?;

        // Clear the importing marker only after all partial state is purged.
        if self.marker_written {
            let marker_key = encode_ns_import_marker_key(self.namespace_id);
            let next_lsn = Lsn(target_store.position().0.saturating_add(1));
            let Some(writer) = target_store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "target state store refused import marker cleanup on rollback".into(),
                )
                .into());
            };
            writer.delete(target_wheel.config().table, &marker_key);
            target_store.commit_durable()?;
            target_wheel.clear_importing(self.namespace_id);
            self.marker_written = false;
            while target_store.step()? {}
        }
        Ok(())
    }
}

fn validate_wal_delta<S: StateStore>(
    namespace_id: NamespaceId,
    cutover_lsn: u64,
    wal_delta: &[WalDeltaEntry],
    target_store: &S,
    target_wheel: &DiskTimerWheel,
) -> Result<(), NamespaceMigrationError> {
    let mut scratch_timer = Vec::new();
    for entry in wal_delta {
        if entry.namespace_id != namespace_id {
            return Err(NamespaceMigrationError::NamespaceMismatch {
                expected: namespace_id,
                found: entry.namespace_id,
            });
        }
        match &entry.op {
            WalDeltaOp::ScheduleTimer(rec) => {
                if rec.namespace_id != namespace_id {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: namespace_id,
                        found: rec.namespace_id,
                    });
                }
                if entry.lsn > cutover_lsn
                    && let Some((_, owner)) =
                        target_wheel.lookup_owner(target_store, rec.timer_id)?
                    && owner != namespace_id
                {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: namespace_id,
                        found: owner,
                    });
                }
                rec.encode_into(&mut scratch_timer)?;
            }
            WalDeltaOp::PutIndex { key, .. } | WalDeltaOp::DeleteIndex { key, .. } => {
                match decode_ns_index_key(key) {
                    Some((kns, _)) if kns == namespace_id => {}
                    Some((kns, _)) => {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: namespace_id,
                            found: kns,
                        });
                    }
                    None => return Err(NamespaceMigrationError::InvalidIndexKey),
                }
            }
            WalDeltaOp::PutData { .. }
            | WalDeltaOp::DeleteData { .. }
            | WalDeltaOp::CancelTimer { .. } => {}
        }
    }
    Ok(())
}

fn replay_wal_delta<S: StateStore>(
    namespace_id: NamespaceId,
    cutover_lsn: u64,
    wal_delta: &[WalDeltaEntry],
    target_store: &mut S,
    target_wheel: &mut DiskTimerWheel,
    target_idem: &mut TtlIdempotencyStore,
    now_ms: u64,
) -> Result<(u64, u64, u64, u64), NamespaceMigrationError> {
    let mut delta_applied = 0u64;
    let mut delta_skipped_lsn = 0u64;
    let mut delta_skipped_idempotent = 0u64;
    let mut highest_lsn = cutover_lsn;

    for entry in wal_delta {
        if entry.lsn <= cutover_lsn {
            delta_skipped_lsn += 1;
            continue;
        }
        if let Some(key_32) = entry.idempotency_key
            && target_idem
                .peek(target_store, namespace_id, key_32, now_ms)?
                .is_some()
        {
            delta_skipped_idempotent += 1;
            highest_lsn = highest_lsn.max(entry.lsn);
            continue;
        }

        match &entry.op {
            WalDeltaOp::PutData {
                table,
                key_scope,
                key,
                value,
            } => {
                let next_lsn = Lsn(target_store.position().0.saturating_add(1));
                let Some(writer) = target_store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "target state store refused WAL delta PutData".into(),
                    )
                    .into());
                };
                writer.delete(
                    *table,
                    &encode_ns_data_tombstone_key(namespace_id, *key_scope, key),
                );
                writer.put(
                    *table,
                    &encode_ns_data_key(namespace_id, *key_scope, key),
                    value,
                );
                target_store.commit_durable()?;
            }
            WalDeltaOp::DeleteData {
                table,
                key_scope,
                key,
            } => {
                let next_lsn = Lsn(target_store.position().0.saturating_add(1));
                let Some(writer) = target_store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "target state store refused WAL delta DeleteData".into(),
                    )
                    .into());
                };
                writer.delete(*table, &encode_ns_data_key(namespace_id, *key_scope, key));
                writer.put(
                    *table,
                    &encode_ns_data_tombstone_key(namespace_id, *key_scope, key),
                    &[],
                );
                target_store.commit_durable()?;
            }
            WalDeltaOp::PutIndex { table, key, value } => {
                let next_lsn = Lsn(target_store.position().0.saturating_add(1));
                let Some(writer) = target_store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "target state store refused WAL delta PutIndex".into(),
                    )
                    .into());
                };
                writer.put(*table, key, value);
                target_store.commit_durable()?;
            }
            WalDeltaOp::DeleteIndex { table, key } => {
                let next_lsn = Lsn(target_store.position().0.saturating_add(1));
                let Some(writer) = target_store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "target state store refused WAL delta DeleteIndex".into(),
                    )
                    .into());
                };
                writer.delete(*table, key);
                target_store.commit_durable()?;
            }
            WalDeltaOp::ScheduleTimer(record) => {
                if let Err(owner) =
                    target_wheel.schedule_for_namespace(target_store, now_ms, record.clone())?
                {
                    return Err(NamespaceMigrationError::NamespaceMismatch {
                        expected: namespace_id,
                        found: owner,
                    });
                }
            }
            WalDeltaOp::CancelTimer { timer_id } => {
                let _ = target_wheel.cancel_for_namespace(target_store, namespace_id, *timer_id)?;
            }
        }

        if let Some(key_32) = entry.idempotency_key {
            let ttl_ms = entry.idem_ttl_ms.unwrap_or(target_idem.config().ttl_ms);
            target_idem.record_with_ttl(
                target_store,
                namespace_id,
                key_32,
                Lsn(entry.lsn),
                &entry.reply,
                now_ms,
                ttl_ms,
            )?;
        }

        delta_applied += 1;
        highest_lsn = highest_lsn.max(entry.lsn);
        if delta_applied.is_multiple_of(64) {
            while target_store.step()? {}
        }
    }
    while target_store.step()? {}
    Ok((
        delta_applied,
        delta_skipped_lsn,
        delta_skipped_idempotent,
        highest_lsn,
    ))
}

/// Imports a streaming per-namespace snapshot into `target_store` in bounded
/// batches under a durable [`NS_IMPORT_MARKER_PREFIX`] marker, keeping the
/// tenant invisible until the trailer SHA-256 digest verifies and rolling back
/// via bounded purge on failure.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit namespace, header, chunk iterator, delta, target stores, timestamp, and batch options"
)]
pub fn import_namespace_snapshot_stream<S, I>(
    namespace_id: NamespaceId,
    header: &NamespaceSnapshotHeader,
    chunks: I,
    wal_delta: &[WalDeltaEntry],
    target_store: &mut S,
    target_wheel: &mut DiskTimerWheel,
    target_idem: &mut TtlIdempotencyStore,
    now_ms: u64,
    options: NamespaceImportOptions,
) -> Result<NamespaceImportReport, NamespaceMigrationError>
where
    S: StateStore,
    I: IntoIterator<Item = Result<NamespaceSnapshotChunk, NamespaceMigrationError>>,
{
    let mut importer = NamespaceBatchImporter::begin(
        namespace_id,
        header.clone(),
        target_store,
        target_wheel,
        options,
    )?;
    for item in chunks {
        let chunk = match item {
            Ok(c) => c,
            Err(err) => {
                let _ = importer.abort(target_store, target_wheel, target_idem);
                return Err(err);
            }
        };
        importer.push_chunk(chunk, target_store, target_wheel, target_idem, now_ms)?;
    }
    importer.finish(wal_delta, target_store, target_wheel, target_idem, now_ms)
}

/// Validates a per-namespace snapshot and final cutover `wal_delta`, loads all
/// key scopes, secondary indexes, durable timers, and idempotency entries into
/// the target store in bounded batches under a durable
/// [`NS_IMPORT_MARKER_PREFIX`] marker, and replays `wal_delta` idempotently
/// (skipping any entry already covered by idempotency state or `<= cutover_lsn`).
#[allow(
    clippy::too_many_arguments,
    reason = "explicit namespace, snapshot header/chunks, delta, target stores, and timestamp"
)]
pub fn import_namespace_snapshot<S: StateStore>(
    namespace_id: NamespaceId,
    header: &NamespaceSnapshotHeader,
    chunks: &[NamespaceSnapshotChunk],
    wal_delta: &[WalDeltaEntry],
    target_store: &mut S,
    target_wheel: &mut DiskTimerWheel,
    target_idem: &mut TtlIdempotencyStore,
    now_ms: u64,
) -> Result<NamespaceImportReport, NamespaceMigrationError> {
    // 1. Pre-validate the entire snapshot stream, WAL delta, and timer
    //    ownership WITHOUT allocating payload buffers or mutating target state.
    verify_namespace_snapshot(namespace_id, header, chunks)?;
    validate_wal_delta(
        namespace_id,
        header.cutover_lsn,
        wal_delta,
        target_store,
        target_wheel,
    )?;
    let mut scratch_timer = Vec::new();
    for chunk in &chunks[..chunks.len() - 1] {
        if let NamespaceSnapshotChunk::DurableTimer { record } = chunk {
            if let Some((_, owner)) = target_wheel.lookup_owner(target_store, record.timer_id)?
                && owner != namespace_id
            {
                return Err(NamespaceMigrationError::NamespaceMismatch {
                    expected: namespace_id,
                    found: owner,
                });
            }
            record.encode_into(&mut scratch_timer)?;
        }
    }

    // 2. Delegate application to the bounded-batch streaming importer.
    import_namespace_snapshot_stream(
        namespace_id,
        header,
        chunks.iter().cloned().map(Ok),
        wal_delta,
        target_store,
        target_wheel,
        target_idem,
        now_ms,
        NamespaceImportOptions::default(),
    )
}

/// Seals all live key-scope entries for `namespace_id` in `store` (`data_table`)
/// into per-[`KeyScopeId`] Layer-1 [`SealedRunImage`] files encrypted under `sealer`.
pub fn seal_namespace_key_scopes<S: StateStore>(
    namespace_id: NamespaceId,
    data_table: TableId,
    store: &S,
    settings: &Settings,
    sealer: &(impl BlockSealer + ?Sized),
    mut alloc_file_id: impl FnMut(KeyScopeId) -> Result<FileId, FormatError>,
    position: u64,
) -> Result<Vec<SealedRunImage>, NamespaceMigrationError> {
    type ScopeKvList = Vec<(Vec<u8>, Vec<u8>)>;
    let mut by_scope: BTreeMap<KeyScopeId, ScopeKvList> = BTreeMap::new();
    let lo = ns_data_prefix(namespace_id);
    let mut hi_buf = Vec::new();
    let hi_bound = if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
        Bound::Excluded(hi_buf.as_slice())
    } else {
        Bound::Unbounded
    };

    let version = store.version();
    let _ = version.range(
        data_table,
        KeyRange::new(Bound::Included(lo.as_slice()), hi_bound),
        usize::MAX,
        &mut |k, v| {
            if let Some((kns, key_scope, _)) = decode_ns_data_key(k)
                && kns == namespace_id
            {
                by_scope
                    .entry(key_scope)
                    .or_default()
                    .push((encode_key(data_table, k), v.to_vec()));
            }
        },
    )?;
    drop(version);

    let mut images = Vec::with_capacity(by_scope.len());
    for (key_scope, entries) in by_scope {
        if entries.is_empty() {
            continue;
        }
        let id = alloc_file_id(key_scope)?;
        let spec = RunSpec {
            id,
            level: 0,
            last_level: false,
            last: true,
            first_position: position,
            last_position: position,
            inputs: Vec::new(),
        };
        let mut builder =
            RunBuilder::with_capacity(spec, settings, (settings.block_size as usize) * 4);
        for (ikey, val) in &entries {
            builder.add(Op::Put, ikey, val)?;
        }
        let image = builder.finish_sealed(BlockScope::new(namespace_id, key_scope), sealer)?;
        images.push(image);
    }
    Ok(images)
}

/// Filter table recording namespaces tombstoned via [`drop_namespace`] so
/// subsequent compaction physically reclaims all run-file space belonging to
/// dropped namespaces without touching neighboring namespaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DroppedNamespaces {
    dropped: BTreeMap<NamespaceId, u64>,
}

impl DroppedNamespaces {
    /// Creates an empty dropped-namespace compaction filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `namespace_id` as dropped at `drop_lsn` (monotonically keeping
    /// the highest LSN if already dropped). Returns any previously recorded drop LSN.
    pub fn mark_dropped(&mut self, namespace_id: NamespaceId, drop_lsn: u64) -> Option<u64> {
        let prev = self.dropped.get(&namespace_id).copied();
        let next = prev.map_or(drop_lsn, |old| old.max(drop_lsn));
        self.dropped.insert(namespace_id, next);
        prev
    }

    /// Removes `namespace_id` from the dropped filter (for example once all
    /// obsolete runs containing it have been compacted away).
    pub fn unmark(&mut self, namespace_id: NamespaceId) -> Option<u64> {
        self.dropped.remove(&namespace_id)
    }

    /// Returns `true` if `namespace_id` is currently marked dropped.
    #[inline]
    pub fn is_dropped(&self, namespace_id: NamespaceId) -> bool {
        self.dropped.contains_key(&namespace_id)
    }

    /// Returns the drop LSN recorded for `namespace_id`, if dropped.
    #[inline]
    pub fn drop_lsn(&self, namespace_id: NamespaceId) -> Option<u64> {
        self.dropped.get(&namespace_id).copied()
    }

    /// Number of namespaces currently tombstoned for compaction reclamation.
    #[inline]
    pub fn len(&self) -> usize {
        self.dropped.len()
    }

    /// Returns `true` when no namespaces are marked dropped.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.dropped.is_empty()
    }

    /// Iterates `(namespace_id, drop_lsn)` pairs in ascending [`NamespaceId`] order.
    pub fn iter(&self) -> impl Iterator<Item = (NamespaceId, u64)> + '_ {
        self.dropped.iter().map(|(&ns, &lsn)| (ns, lsn))
    }

    /// Returns `true` if `internal_key` (`<table_be_2><user_key>`) belongs to a
    /// dropped namespace based on its key encoding (`ns:`, `idx:`, `idem:`, or
    /// `idem_exp:`).
    pub fn matches_internal_key(&self, internal_key: &[u8]) -> bool {
        if self.dropped.is_empty() || internal_key.len() < 2 {
            return false;
        }
        let user_key = &internal_key[2..];
        if let Some((ns, _, _)) = decode_ns_data_key(user_key) {
            return self.is_dropped(ns);
        }
        if let Some((ns, _, _)) = decode_ns_data_tombstone_key(user_key) {
            return self.is_dropped(ns);
        }
        if let Some((ns, _)) = decode_ns_index_key(user_key) {
            return self.is_dropped(ns);
        }
        if let Some((ns, _)) = decode_idem_key(user_key) {
            return self.is_dropped(ns);
        }
        if let Some((_, _, ns)) = decode_idem_exp_key(user_key) {
            return self.is_dropped(ns);
        }
        false
    }

    /// Returns `true` if the half-open internal-key range `[start, end)` lies
    /// strictly within namespaces marked dropped so every key covered by the
    /// range belongs exclusively to dropped namespaces.
    pub fn matches_internal_range(&self, start: &[u8], end: &[u8]) -> bool {
        if self.dropped.is_empty() || start >= end {
            return false;
        }
        let (Some(start_table), Some(end_table)) = (table_of(start), table_of(end)) else {
            return false;
        };
        if start_table != end_table {
            return false;
        }
        let su = &start[2..];
        let eu = &end[2..];
        self.user_range_within_dropped(su, eu, NS_DATA_PREFIX)
            || self.user_range_within_dropped(su, eu, NS_DATA_TOMBSTONE_PREFIX)
            || self.user_range_within_dropped(su, eu, IDX_KEY_PREFIX)
            || self.user_range_within_dropped(su, eu, IDEM_KEY_PREFIX)
    }

    fn user_range_within_dropped(&self, start: &[u8], end: &[u8], prefix: &[u8]) -> bool {
        let header_len = prefix.len() + NamespaceId::ENCODED_LEN;
        if start.len() < header_len || &start[..prefix.len()] != prefix {
            return false;
        }
        let Some(mut cur_ns) = NamespaceId::from_slice(&start[prefix.len()..header_len]) else {
            return false;
        };
        let mut bound = Vec::with_capacity(header_len);
        loop {
            if !self.is_dropped(cur_ns) {
                return false;
            }
            if let Some(next_raw) = cur_ns.get().checked_add(1) {
                bound.clear();
                bound.extend_from_slice(prefix);
                bound.extend_from_slice(&next_raw.to_be_bytes());
                if end <= bound.as_slice() {
                    return true;
                }
                cur_ns = NamespaceId::new(next_raw);
            } else {
                bound.clear();
                bound.extend_from_slice(prefix);
                bound.extend_from_slice(&cur_ns.to_be_bytes());
                let mut hi = Vec::new();
                return PrefixKey::exclusive_upper_bound(&bound, &mut hi) && end <= hi.as_slice();
            }
        }
    }

    /// Returns `true` if the `(internal_key, value)` entry belongs to a dropped
    /// namespace, inspecting both key prefixes (`ns:`, `idx:`, `idem:`, `idem_exp:`)
    /// and durable timer value headers (`timer:` via [`decode_timer_namespace`]).
    pub fn matches_entry(&self, internal_key: &[u8], value: &[u8]) -> bool {
        if self.matches_internal_key(internal_key) {
            return true;
        }
        if internal_key.len() >= 2
            && decode_timer_key(&internal_key[2..]).is_some()
            && let Some(ns) = decode_timer_namespace(value)
        {
            return self.is_dropped(ns);
        }
        false
    }
}

/// Summary returned by [`drop_namespace`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DropNamespaceReport {
    /// Namespace that was dropped and tombstoned.
    pub namespace_id: NamespaceId,
    /// Log sequence number recorded for the drop tombstone.
    pub drop_lsn: u64,
    /// Number of namespace data key ranges deleted in the live state store.
    pub data_ranges_deleted: usize,
    /// Number of secondary index key ranges deleted in the live state store.
    pub index_ranges_deleted: usize,
    /// Number of durable timers purged from the wheel and state store.
    pub timers_purged: usize,
    /// Number of idempotency entries purged from RAM and spillover.
    pub idem_purged: usize,
}

/// Tombstones `namespace_id` in `dropped` and removes all live data ranges,
/// secondary index ranges, durable timers, and idempotency records belonging
/// to `namespace_id` without disturbing any neighboring namespace.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit namespace, drop LSN, filter table, live store, tables, timer wheel, and idempotency store"
)]
pub fn drop_namespace<S: StateStore>(
    namespace_id: NamespaceId,
    drop_lsn: u64,
    dropped: &mut DroppedNamespaces,
    store: &mut S,
    data_table: Option<TableId>,
    index_table: Option<TableId>,
    wheel: &mut DiskTimerWheel,
    idem: &mut TtlIdempotencyStore,
) -> Result<DropNamespaceReport, StoreError> {
    dropped.mark_dropped(namespace_id, drop_lsn);

    let mut data_ranges_deleted = 0usize;
    let mut index_ranges_deleted = 0usize;

    if data_table.is_some() || index_table.is_some() {
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused namespace drop range deletion".into(),
            ));
        };
        let mut hi_buf = Vec::new();
        if let Some(dt) = data_table {
            let lo = ns_data_prefix(namespace_id);
            if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
                writer.delete_range(dt, &lo, &hi_buf);
                data_ranges_deleted += 1;
            }
            let tomb_lo = ns_data_tombstone_prefix(namespace_id);
            if PrefixKey::exclusive_upper_bound(&tomb_lo, &mut hi_buf) {
                writer.delete_range(dt, &tomb_lo, &hi_buf);
            }
        }
        if let Some(it) = index_table {
            let lo = ns_index_prefix(namespace_id);
            if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
                writer.delete_range(it, &lo, &hi_buf);
                index_ranges_deleted += 1;
            }
        }
        store.commit_durable()?;
    }

    let timers_purged = wheel.purge_namespace(store, namespace_id)?;
    let idem_purged = idem.purge_namespace(store, namespace_id)?;

    if wheel.is_namespace_importing(store, namespace_id)? {
        let marker_key = encode_ns_import_marker_key(namespace_id);
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused namespace import marker cleanup".into(),
            ));
        };
        writer.delete(wheel.config().table, &marker_key);
        store.commit_durable()?;
        wheel.clear_importing(namespace_id);
        while store.step()? {}
    }

    Ok(DropNamespaceReport {
        namespace_id,
        drop_lsn,
        data_ranges_deleted,
        index_ranges_deleted,
        timers_purged,
        idem_purged,
    })
}

/// Summary returned by [`compact_dropping_namespaces`] when reclaiming run-file
/// space across shared runs.
#[derive(Debug)]
pub struct NamespaceCompactionReport {
    /// Newly compacted run excluding all dropped namespaces, or `None` when
    /// every entry was reclaimed.
    pub output: Option<BuiltRun>,
    /// Number of entries retained for active namespaces.
    pub entries_kept: u64,
    /// Number of entries physically dropped for tombstoned namespaces.
    pub entries_dropped: u64,
    /// Combined byte length of all input runs.
    pub input_bytes: u64,
    /// Byte length of the compacted output run (`0` when `output` is `None`).
    pub output_bytes: u64,
    /// Physical bytes reclaimed (`input_bytes.saturating_sub(output_bytes)`).
    pub bytes_reclaimed: u64,
}

/// Compacts shared `zr-state` runs `inputs` (ordered newest to oldest) while
/// physically discarding every entry belonging to a namespace recorded in
/// `dropped`, reclaiming run-file space without touching neighboring namespaces.
pub fn compact_dropping_namespaces(
    inputs: &[(&Run, &dyn Blocks)],
    dropped: &DroppedNamespaces,
    spec: RunSpec,
    settings: &Settings,
    drop_tombstones: bool,
) -> Result<NamespaceCompactionReport, NamespaceMigrationError> {
    if inputs.is_empty() {
        return Err(FormatError::Refused {
            what: "namespace drop compaction",
            why: "at least one input run is required",
        }
        .into());
    }

    let input_bytes: u64 = inputs.iter().map(|(r, _)| r.layout().file_len()).sum();
    let mut merged: BTreeMap<Vec<u8>, (Op, Vec<u8>)> = BTreeMap::new();
    let mut covering_above: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut all_ranges: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for &(run, blocks) in inputs {
        let cursor = run.cursor(blocks, &[])?;
        for item in cursor {
            let entry = item?;
            if erase::covers(&covering_above, &entry.key) {
                continue;
            }
            match merged.get_mut(&entry.key) {
                Some((existing_op, existing_val)) => {
                    if *existing_op == Op::Add {
                        match entry.op {
                            Op::Add => add_counter_bytes(existing_val, &entry.value),
                            Op::Put => {
                                let mut base = entry.value;
                                add_counter_bytes(&mut base, existing_val);
                                *existing_op = Op::Put;
                                *existing_val = base;
                            }
                            Op::Delete => {
                                *existing_op = Op::Put;
                            }
                        }
                    }
                }
                None => {
                    merged.insert(entry.key, (entry.op, entry.value));
                }
            }
        }
        let run_ranges = run.ranges();
        if !run_ranges.is_empty() {
            covering_above.extend_from_slice(run_ranges);
            covering_above = erase::coalesce(covering_above);
            all_ranges.extend_from_slice(run_ranges);
        }
    }

    all_ranges = erase::coalesce(all_ranges);

    let mut builder = RunBuilder::with_capacity(spec, settings, settings.block_size as usize * 8);
    let mut entries_kept = 0u64;
    let mut entries_dropped = 0u64;

    for (key, (op, value)) in merged {
        if dropped.matches_entry(&key, &value) {
            entries_dropped += 1;
            continue;
        }
        match op {
            Op::Delete => {
                if !drop_tombstones {
                    builder.add(Op::Delete, &key, &[])?;
                    entries_kept += 1;
                }
            }
            Op::Put => {
                builder.add(Op::Put, &key, &value)?;
                entries_kept += 1;
            }
            Op::Add => {
                builder.add(Op::Add, &key, &value)?;
                entries_kept += 1;
            }
        }
    }

    // Retain all range tombstones whenever `!drop_tombstones` so lower-level keys
    // can never resurrect; when `drop_tombstones` is set, only drop ranges whose
    // bounds lie strictly within dropped namespaces (never dropping ranges that
    // span into active namespaces).
    for (start, end) in &all_ranges {
        if !drop_tombstones || !dropped.matches_internal_range(start, end) {
            builder.add_range(start, end)?;
        }
    }

    let output = if builder.is_empty() {
        None
    } else {
        Some(builder.finish()?)
    };
    let output_bytes = output.as_ref().map_or(0, |b| b.image.len() as u64);
    let bytes_reclaimed = input_bytes.saturating_sub(output_bytes);

    Ok(NamespaceCompactionReport {
        output,
        entries_kept,
        entries_dropped,
        input_bytes,
        output_bytes,
        bytes_reclaimed,
    })
}

/// Summary returned by [`compact_sealed_runs_dropping_namespaces`].
#[derive(Debug)]
pub struct SealedNamespaceCompactionReport {
    /// Underlying [`SealedCompactionOutcome`], or `None` when the entire
    /// scope's namespace was dropped outright without decrypting.
    pub outcome: Option<SealedCompactionOutcome>,
    /// Total encrypted bytes across all input runs.
    pub input_bytes: u64,
    /// Total encrypted bytes in the compacted output run (`0` when fully reclaimed).
    pub output_bytes: u64,
    /// Encrypted bytes reclaimed (`input_bytes.saturating_sub(output_bytes)`).
    pub bytes_reclaimed: u64,
    /// `true` when the entire scope belonged to a dropped namespace and was
    /// reclaimed without decrypting any block.
    pub dropped_whole_scope: bool,
}

/// Compacts sealed runs `inputs` (ordered newest to oldest) while dropping all
/// entries belonging to any namespace recorded in `dropped`.
///
/// When `inputs` belong to a namespace already present in `dropped`, the entire
/// run set is discarded immediately without decrypting or touching any key,
/// reclaiming 100% of its run-file bytes. For shared scopes, delegates to
/// [`compact_sealed_runs_with`] with a [`ValueCompaction::Drop`] filter.
pub fn compact_sealed_runs_dropping_namespaces(
    inputs: &[&SealedRunImage],
    dropped: &DroppedNamespaces,
    spec: RunSpec,
    settings: &Settings,
    sealer: &(impl BlockSealer + ?Sized),
    opts: SealedCompactionOptions,
) -> Result<SealedNamespaceCompactionReport, SealedRunError> {
    let Some(first) = inputs.first() else {
        return Err(FormatError::Refused {
            what: "sealed namespace drop compaction",
            why: "at least one input run is required",
        }
        .into());
    };
    let scope = first.scope;
    for input in inputs {
        if input.scope != scope {
            return Err(FormatError::Refused {
                what: "sealed namespace drop compaction",
                why: "all input runs must belong to the same (namespace_id, key_scope)",
            }
            .into());
        }
    }
    let input_bytes: u64 = inputs.iter().map(|r| r.bytes.len() as u64).sum();

    if dropped.is_dropped(scope.namespace_id) {
        return Ok(SealedNamespaceCompactionReport {
            outcome: None,
            input_bytes,
            output_bytes: 0,
            bytes_reclaimed: input_bytes,
            dropped_whole_scope: true,
        });
    }

    let outcome = compact_sealed_runs_with(inputs, spec, settings, sealer, opts, |key, val| {
        if dropped.matches_entry(key, val) {
            Ok(ValueCompaction::Drop)
        } else {
            Ok(ValueCompaction::Keep(val.to_vec()))
        }
    })?;
    let output_bytes = outcome.output.as_ref().map_or(0, |r| r.bytes.len() as u64);
    let bytes_reclaimed = input_bytes.saturating_sub(output_bytes);
    Ok(SealedNamespaceCompactionReport {
        outcome: Some(outcome),
        input_bytes,
        output_bytes,
        bytes_reclaimed,
        dropped_whole_scope: false,
    })
}

/// Summary returned by [`reclaim_dropped_sealed_runs`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SealedReclaimReport {
    /// Number of dropped-namespace sealed runs physically removed.
    pub runs_removed: usize,
    /// Number of active-namespace sealed runs retained untouched.
    pub runs_kept: usize,
    /// Total sealed run bytes before reclamation.
    pub bytes_before: u64,
    /// Total sealed run bytes remaining after reclamation.
    pub bytes_after: u64,
    /// Physical bytes reclaimed by unlinking dropped-namespace sealed runs.
    pub bytes_reclaimed: u64,
}

/// Physically removes all [`SealedRunImage`] files belonging to namespaces in
/// `dropped` from `runs` (and unlinks their backing files in `dir` when
/// supplied), leaving every active namespace's sealed runs completely untouched.
pub fn reclaim_dropped_sealed_runs(
    runs: &mut Vec<(String, SealedRunImage)>,
    dropped: &DroppedNamespaces,
    dir: Option<&dyn Dir>,
) -> Result<SealedReclaimReport, io::Error> {
    let mut report = SealedReclaimReport::default();
    let mut removed_any_file = false;
    let mut idx = 0usize;

    while idx < runs.len() {
        let on_disk_len = match dir {
            Some(d) => match d.exists(&runs[idx].0) {
                Ok(true) => match d.open(&runs[idx].0).and_then(|f| f.len()) {
                    Ok(len) => Some(len),
                    Err(err) => {
                        if removed_any_file {
                            let _ = d.sync();
                        }
                        return Err(err);
                    }
                },
                Ok(false) => None,
                Err(err) => {
                    if removed_any_file {
                        let _ = d.sync();
                    }
                    return Err(err);
                }
            },
            None => None,
        };
        let bytes_len = on_disk_len.unwrap_or(runs[idx].1.bytes.len() as u64);
        report.bytes_before = report.bytes_before.saturating_add(bytes_len);

        if dropped.is_dropped(runs[idx].1.scope.namespace_id) {
            if let Some(d) = dir
                && on_disk_len.is_some()
            {
                if let Err(err) = d.remove(&runs[idx].0) {
                    if removed_any_file {
                        let _ = d.sync();
                    }
                    return Err(err);
                }
                removed_any_file = true;
            }
            runs.remove(idx);
            report.runs_removed += 1;
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(bytes_len);
        } else {
            report.runs_kept += 1;
            report.bytes_after = report.bytes_after.saturating_add(bytes_len);
            idx += 1;
        }
    }

    if removed_any_file && let Some(d) = dir {
        d.sync()?;
    }

    Ok(report)
}

fn add_counter_bytes(acc: &mut Vec<u8>, delta: &[u8]) {
    let len = acc.len().max(delta.len());
    acc.resize(len, 0);
    let (a_chunks, _) = acc.as_chunks_mut::<16>();
    let (d_chunks, _) = delta.as_chunks::<16>();
    for (a_chunk, d_chunk) in a_chunks.iter_mut().zip(d_chunks.iter()) {
        let a = i128::from_le_bytes(*a_chunk);
        let d = i128::from_le_bytes(*d_chunk);
        *a_chunk = a.wrapping_add(d).to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemStore;
    use crate::format::TableSettings;
    use crate::idem_store::{IDEM_TABLE_ID, TtlIdemConfig, idem_table_spec};
    use crate::run::Image;
    use crate::timer_wheel::{TIMER_TABLE_ID, TimerWheelConfig, timer_table_spec};
    use zr_core::TableSpec;

    const DATA_TABLE: TableId = TableId(1);
    const IDX_TABLE: TableId = TableId(2);

    fn make_store() -> MemStore {
        MemStore::new(&[
            TableSpec::records(DATA_TABLE, "data").filter_bits(10),
            TableSpec::records(IDX_TABLE, "idx").filter_bits(10),
            timer_table_spec(TIMER_TABLE_ID),
            idem_table_spec(IDEM_TABLE_ID),
        ])
    }

    #[test]
    fn export_import_and_drop_isolate_single_namespace_with_idempotent_delta() {
        let mut src = make_store();
        let mut src_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let mut src_idem = TtlIdempotencyStore::new(TtlIdemConfig {
            ram_capacity: 2,
            ttl_ms: 60_000,
            ..TtlIdemConfig::default()
        });

        let ns_a = NamespaceId::new(10);
        let ns_b = NamespaceId::new(20);
        let sc1 = KeyScopeId::new(1);
        let sc2 = KeyScopeId::new(2);

        // Populate both ns_a and ns_b.
        {
            let w = src.record(Lsn(1)).unwrap();
            w.put(DATA_TABLE, &encode_ns_data_key(ns_a, sc1, b"k1"), b"v1");
            w.put(DATA_TABLE, &encode_ns_data_key(ns_a, sc2, b"k2"), b"v2");
            w.put(
                DATA_TABLE,
                &encode_ns_data_key(ns_b, sc1, b"other"),
                b"stay",
            );
            w.put(IDX_TABLE, &encode_ns_index_key(ns_a, b"email:a"), b"k1");
            w.put(IDX_TABLE, &encode_ns_index_key(ns_b, b"email:b"), b"other");
            src.publish();
        }

        src_wheel
            .schedule(
                &mut src,
                1_000,
                TimerRecord::new(5_000, 101, ns_a, b"k1".to_vec(), b"t-a".to_vec()),
            )
            .unwrap();
        src_wheel
            .schedule(
                &mut src,
                1_000,
                TimerRecord::new(5_000, 202, ns_b, b"other".to_vec(), b"t-b".to_vec()),
            )
            .unwrap();

        let idem_a1 = [1u8; 32];
        let idem_a2 = [2u8; 32];
        let idem_b1 = [9u8; 32];
        src_idem
            .record(&mut src, ns_a, idem_a1, Lsn(2), b"rep-a1", 1_000)
            .unwrap();
        src_idem
            .record(&mut src, ns_b, idem_b1, Lsn(3), b"rep-b1", 1_000)
            .unwrap();
        src_idem
            .record(&mut src, ns_a, idem_a2, Lsn(4), b"rep-a2", 1_000)
            .unwrap();

        let snap = export_namespace_snapshot(
            ns_a,
            &src,
            &src_wheel,
            &src_idem,
            &NamespaceExportConfig {
                data_table: Some(DATA_TABLE),
                index_table: Some(IDX_TABLE),
                sealed_runs: &[],
                sealer: None,
                index_memtables: &[],
                now_ms: 1_500,
                cutover_lsn: 10,
                hlc_ts: HlcTimestamp::new(1_500_000, 1, 1),
            },
        )
        .unwrap();

        assert_eq!(snap.header.namespace_id, ns_a);
        assert_eq!(snap.header.record_count, 2);
        assert_eq!(snap.header.index_count, 1);
        assert_eq!(snap.header.timer_count, 1);
        assert_eq!(snap.header.idem_count, 2);
        assert_eq!(snap.header.key_scopes, vec![sc1, sc2]);

        // Import onto target with overlapping LSN, duplicate idem key, and fresh delta write.
        let mut dst = make_store();
        let mut dst_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let mut dst_idem = TtlIdempotencyStore::new(TtlIdemConfig {
            ram_capacity: 4,
            ttl_ms: 60_000,
            ..TtlIdemConfig::default()
        });

        let delta = vec![
            // LSN <= cutover_lsn (10): must be skipped.
            WalDeltaEntry {
                lsn: 8,
                namespace_id: ns_a,
                hlc_ts: HlcTimestamp::new(1_500_000, 2, 1),
                idempotency_key: None,
                reply: Vec::new(),
                idem_ttl_ms: None,
                op: WalDeltaOp::PutData {
                    table: DATA_TABLE,
                    key_scope: sc1,
                    key: b"k1".to_vec(),
                    value: b"stale-overwrite".to_vec(),
                },
            },
            // Duplicate idempotency key already present in snapshot: must be skipped.
            WalDeltaEntry {
                lsn: 11,
                namespace_id: ns_a,
                hlc_ts: HlcTimestamp::new(1_500_100, 0, 1),
                idempotency_key: Some(idem_a1),
                reply: b"rep-a1".to_vec(),
                idem_ttl_ms: None,
                op: WalDeltaOp::PutData {
                    table: DATA_TABLE,
                    key_scope: sc1,
                    key: b"k1".to_vec(),
                    value: b"dup-overwrite".to_vec(),
                },
            },
            // Genuine post-cutover delta write: must apply.
            WalDeltaEntry {
                lsn: 12,
                namespace_id: ns_a,
                hlc_ts: HlcTimestamp::new(1_500_200, 0, 1),
                idempotency_key: Some([3u8; 32]),
                reply: b"rep-a3".to_vec(),
                idem_ttl_ms: None,
                op: WalDeltaOp::PutData {
                    table: DATA_TABLE,
                    key_scope: sc2,
                    key: b"k3".to_vec(),
                    value: b"v3-delta".to_vec(),
                },
            },
        ];

        let report = import_namespace_snapshot(
            ns_a,
            &snap.header,
            &snap.chunks,
            &delta,
            &mut dst,
            &mut dst_wheel,
            &mut dst_idem,
            1_500,
        )
        .unwrap();
        assert_eq!(report.records_loaded, 2);
        assert_eq!(report.indexes_loaded, 1);
        assert_eq!(report.timers_loaded, 1);
        assert_eq!(report.idem_loaded, 2);
        assert_eq!(report.delta_skipped_lsn, 1);
        assert_eq!(report.delta_skipped_idempotent, 1);
        assert_eq!(report.delta_applied, 1);

        let mut buf = Vec::new();
        assert!(
            dst.version()
                .get(DATA_TABLE, &encode_ns_data_key(ns_a, sc1, b"k1"), &mut buf)
                .unwrap()
        );
        assert_eq!(buf, b"v1");
        buf.clear();
        assert!(
            dst.version()
                .get(DATA_TABLE, &encode_ns_data_key(ns_a, sc2, b"k3"), &mut buf)
                .unwrap()
        );
        assert_eq!(buf, b"v3-delta");
        buf.clear();
        assert!(
            !dst.version()
                .get(
                    DATA_TABLE,
                    &encode_ns_data_key(ns_b, sc1, b"other"),
                    &mut buf
                )
                .unwrap()
        );

        // Drop ns_a on source and verify ns_b remains completely intact.
        let mut dropped = DroppedNamespaces::new();
        let drop_rep = drop_namespace(
            ns_a,
            12,
            &mut dropped,
            &mut src,
            Some(DATA_TABLE),
            Some(IDX_TABLE),
            &mut src_wheel,
            &mut src_idem,
        )
        .unwrap();
        assert_eq!(drop_rep.timers_purged, 1);
        assert!(drop_rep.idem_purged >= 2);
        assert!(
            src_wheel
                .list_by_namespace(&src, ns_a, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            src_wheel.list_by_namespace(&src, ns_b, 10).unwrap().len(),
            1
        );
        assert!(
            src_idem
                .get(&mut src, ns_b, idem_b1, 1_500)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn compact_dropping_namespaces_reclaims_run_bytes_and_preserves_neighbors() {
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(DATA_TABLE.0)],
            ..Settings::default()
        };
        let ns_drop = NamespaceId::new(1);
        let ns_keep = NamespaceId::new(2);
        let sc = KeyScopeId::new(7);

        let spec1 = RunSpec {
            id: FileId::new(1, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 1,
            last_position: 100,
            inputs: Vec::new(),
        };
        let mut builder = RunBuilder::with_capacity(spec1, &settings, 64 * 1024);
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for i in 0..80u32 {
            rows.push((
                encode_ns_internal_key(DATA_TABLE, ns_drop, sc, format!("drop-{i:04}").as_bytes()),
                vec![0xAAu8; 512],
            ));
        }
        for i in 0..5u32 {
            rows.push((
                encode_ns_internal_key(DATA_TABLE, ns_keep, sc, format!("keep-{i:04}").as_bytes()),
                b"alive".to_vec(),
            ));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, v) in &rows {
            builder.add(Op::Put, k, v).unwrap();
        }
        let built = builder.finish().unwrap();
        let img = Image {
            bytes: &built.image,
            block_size: settings.block_size as usize,
        };
        let run = Run::open(
            &img,
            built.footer.id,
            built.image.len() as u64,
            settings.block_size as usize,
            settings.parity,
        )
        .unwrap();

        let mut dropped = DroppedNamespaces::new();
        dropped.mark_dropped(ns_drop, 100);

        let out_spec = RunSpec {
            id: FileId::new(2, 1, 0).unwrap(),
            level: 1,
            last_level: true,
            last: true,
            first_position: 1,
            last_position: 100,
            inputs: vec![built.footer.id],
        };
        let rep = compact_dropping_namespaces(&[(&run, &img)], &dropped, out_spec, &settings, true)
            .unwrap();
        assert_eq!(rep.entries_dropped, 80);
        assert_eq!(rep.entries_kept, 5);
        assert!(rep.output_bytes < rep.input_bytes);
        assert!(rep.bytes_reclaimed > 0);
        assert!(rep.output.is_some());
    }

    #[test]
    fn import_isolates_cross_namespace_timer_ownership_for_snapshot_and_deltas() {
        let mut src = make_store();
        let mut src_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let src_idem = TtlIdempotencyStore::new(TtlIdemConfig::default());

        let ns_a = NamespaceId::new(10);
        let ns_b = NamespaceId::new(20);
        let sc = KeyScopeId::new(1);

        {
            let w = src.record(Lsn(1)).unwrap();
            w.put(DATA_TABLE, &encode_ns_data_key(ns_a, sc, b"k1"), b"v1");
            src.publish();
        }
        src_wheel
            .schedule(
                &mut src,
                1_000,
                TimerRecord::new(5_000, 101, ns_a, b"k1".to_vec(), b"t-a".to_vec()),
            )
            .unwrap();

        let snap_colliding = export_namespace_snapshot(
            ns_a,
            &src,
            &src_wheel,
            &src_idem,
            &NamespaceExportConfig {
                data_table: Some(DATA_TABLE),
                index_table: Some(IDX_TABLE),
                sealed_runs: &[],
                sealer: None,
                index_memtables: &[],
                now_ms: 1_500,
                cutover_lsn: 10,
                hlc_ts: HlcTimestamp::new(1_500_000, 1, 1),
            },
        )
        .unwrap();

        // Target already has foreign timers 101 and 303 owned by `ns_b`.
        let mut dst = make_store();
        let mut dst_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let mut dst_idem = TtlIdempotencyStore::new(TtlIdemConfig::default());
        dst_wheel
            .schedule(
                &mut dst,
                1_000,
                TimerRecord::new(5_000, 101, ns_b, b"b1".to_vec(), b"stay-101".to_vec()),
            )
            .unwrap();
        dst_wheel
            .schedule(
                &mut dst,
                1_000,
                TimerRecord::new(6_000, 303, ns_b, b"b2".to_vec(), b"stay-303".to_vec()),
            )
            .unwrap();

        // 1. Snapshot DurableTimer colliding with foreign timer 101 must fail atomically.
        let err = import_namespace_snapshot(
            ns_a,
            &snap_colliding.header,
            &snap_colliding.chunks,
            &[],
            &mut dst,
            &mut dst_wheel,
            &mut dst_idem,
            1_500,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            NamespaceMigrationError::NamespaceMismatch {
                expected,
                found,
            } if expected == ns_a && found == ns_b
        ));
        assert_eq!(
            dst_wheel.lookup_owner(&dst, 101).unwrap(),
            Some((5_000, ns_b))
        );
        let mut buf = Vec::new();
        assert!(
            !dst.version()
                .get(DATA_TABLE, &encode_ns_data_key(ns_a, sc, b"k1"), &mut buf)
                .unwrap()
        );

        // Export a snapshot with a non-colliding timer (202) to test WAL delta isolation.
        src_wheel.cancel(&mut src, 101).unwrap();
        src_wheel
            .schedule(
                &mut src,
                1_000,
                TimerRecord::new(5_500, 202, ns_a, b"k1".to_vec(), b"t-a2".to_vec()),
            )
            .unwrap();
        let snap_clean = export_namespace_snapshot(
            ns_a,
            &src,
            &src_wheel,
            &src_idem,
            &NamespaceExportConfig {
                data_table: Some(DATA_TABLE),
                index_table: Some(IDX_TABLE),
                sealed_runs: &[],
                sealer: None,
                index_memtables: &[],
                now_ms: 1_500,
                cutover_lsn: 10,
                hlc_ts: HlcTimestamp::new(1_500_000, 2, 1),
            },
        )
        .unwrap();

        // 2. WalDeltaOp::ScheduleTimer colliding with foreign timer 101 must fail atomically.
        let bad_delta = vec![WalDeltaEntry {
            lsn: 11,
            namespace_id: ns_a,
            hlc_ts: HlcTimestamp::new(1_500_100, 0, 1),
            idempotency_key: None,
            reply: Vec::new(),
            idem_ttl_ms: None,
            op: WalDeltaOp::ScheduleTimer(TimerRecord::new(
                7_000,
                101,
                ns_a,
                b"k1".to_vec(),
                b"clobber".to_vec(),
            )),
        }];
        let err = import_namespace_snapshot(
            ns_a,
            &snap_clean.header,
            &snap_clean.chunks,
            &bad_delta,
            &mut dst,
            &mut dst_wheel,
            &mut dst_idem,
            1_500,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            NamespaceMigrationError::NamespaceMismatch {
                expected,
                found,
            } if expected == ns_a && found == ns_b
        ));
        assert_eq!(
            dst_wheel.lookup_owner(&dst, 101).unwrap(),
            Some((5_000, ns_b))
        );

        // 3. WalDeltaOp::CancelTimer for foreign timer 303 must leave ns_b's timer intact.
        let cancel_foreign_delta = vec![WalDeltaEntry {
            lsn: 12,
            namespace_id: ns_a,
            hlc_ts: HlcTimestamp::new(1_500_200, 0, 1),
            idempotency_key: None,
            reply: Vec::new(),
            idem_ttl_ms: None,
            op: WalDeltaOp::CancelTimer { timer_id: 303 },
        }];
        let rep = import_namespace_snapshot(
            ns_a,
            &snap_clean.header,
            &snap_clean.chunks,
            &cancel_foreign_delta,
            &mut dst,
            &mut dst_wheel,
            &mut dst_idem,
            1_500,
        )
        .unwrap();
        assert_eq!(rep.timers_loaded, 1);
        assert_eq!(
            dst_wheel.lookup_owner(&dst, 303).unwrap(),
            Some((6_000, ns_b))
        );
        assert_eq!(
            dst_wheel.lookup_owner(&dst, 202).unwrap(),
            Some((5_500, ns_a))
        );
    }

    #[test]
    fn compact_dropping_namespaces_retains_ranges_when_not_dropping_tombstones_or_spanning_active()
    {
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(DATA_TABLE.0)],
            ..Settings::default()
        };
        let ns_drop = NamespaceId::new(1);
        let ns_keep = NamespaceId::new(2);
        let ns_drop2 = NamespaceId::new(3);
        let sc = KeyScopeId::new(7);

        let r_dropped_start = encode_ns_internal_key(DATA_TABLE, ns_drop, sc, b"a");
        let r_dropped_end = encode_ns_internal_key(DATA_TABLE, ns_drop, sc, b"m");
        let r_spanning_start = encode_ns_internal_key(DATA_TABLE, ns_drop, sc, b"x");
        let r_spanning_end = encode_ns_internal_key(DATA_TABLE, ns_keep, sc, b"d");

        let spec1 = RunSpec {
            id: FileId::new(1, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 1,
            last_position: 100,
            inputs: Vec::new(),
        };
        let mut builder = RunBuilder::with_capacity(spec1, &settings, 64 * 1024);
        builder
            .add(
                Op::Put,
                &encode_ns_internal_key(DATA_TABLE, ns_keep, sc, b"z"),
                b"alive",
            )
            .unwrap();
        builder.add_range(&r_dropped_start, &r_dropped_end).unwrap();
        builder
            .add_range(&r_spanning_start, &r_spanning_end)
            .unwrap();
        let built = builder.finish().unwrap();
        let img = Image {
            bytes: &built.image,
            block_size: settings.block_size as usize,
        };
        let run = Run::open(
            &img,
            built.footer.id,
            built.image.len() as u64,
            settings.block_size as usize,
            settings.parity,
        )
        .unwrap();

        let mut dropped = DroppedNamespaces::new();
        dropped.mark_dropped(ns_drop, 100);
        dropped.mark_dropped(ns_drop2, 100);

        // Verify range ownership predicate on full-namespace and cross-namespace ranges.
        let ns_drop_lo = encode_key(DATA_TABLE, &ns_data_prefix(ns_drop));
        let mut ns_drop_hi_u = Vec::new();
        assert!(PrefixKey::exclusive_upper_bound(
            &ns_data_prefix(ns_drop),
            &mut ns_drop_hi_u
        ));
        let ns_drop_hi = encode_key(DATA_TABLE, &ns_drop_hi_u);
        assert!(dropped.matches_internal_range(&ns_drop_lo, &ns_drop_hi));
        assert!(dropped.matches_internal_range(&r_dropped_start, &r_dropped_end));
        assert!(!dropped.matches_internal_range(&r_spanning_start, &r_spanning_end));
        // Spanning across active ns_keep between dropped ns_drop and ns_drop2 must be false.
        let ns_drop2_lo = encode_key(DATA_TABLE, &ns_data_prefix(ns_drop2));
        assert!(!dropped.matches_internal_range(&ns_drop_lo, &ns_drop2_lo));

        // 1. `!drop_tombstones`: BOTH range tombstones MUST be retained so lower levels
        //    cannot resurrect deleted keys.
        let spec_non_bottom = RunSpec {
            id: FileId::new(2, 1, 0).unwrap(),
            level: 1,
            last_level: false,
            last: true,
            first_position: 1,
            last_position: 100,
            inputs: vec![built.footer.id],
        };
        let rep_keep = compact_dropping_namespaces(
            &[(&run, &img)],
            &dropped,
            spec_non_bottom,
            &settings,
            false,
        )
        .unwrap();
        let out_keep = rep_keep.output.expect("non-bottom compacted run");
        let out_keep_img = Image {
            bytes: &out_keep.image,
            block_size: settings.block_size as usize,
        };
        let out_keep_run = Run::open(
            &out_keep_img,
            out_keep.footer.id,
            out_keep.image.len() as u64,
            settings.block_size as usize,
            settings.parity,
        )
        .unwrap();
        assert_eq!(
            out_keep_run.ranges(),
            &[
                (r_dropped_start.clone(), r_dropped_end.clone()),
                (r_spanning_start.clone(), r_spanning_end.clone()),
            ]
        );

        // 2. `drop_tombstones == true`: drop the range strictly inside `ns_drop`,
        //    but RETAIN the range spanning into active `ns_keep`.
        let spec_bottom = RunSpec {
            id: FileId::new(3, 1, 0).unwrap(),
            level: 1,
            last_level: true,
            last: true,
            first_position: 1,
            last_position: 100,
            inputs: vec![built.footer.id],
        };
        let rep_drop =
            compact_dropping_namespaces(&[(&run, &img)], &dropped, spec_bottom, &settings, true)
                .unwrap();
        let out_drop = rep_drop.output.expect("bottom compacted run");
        let out_drop_img = Image {
            bytes: &out_drop.image,
            block_size: settings.block_size as usize,
        };
        let out_drop_run = Run::open(
            &out_drop_img,
            out_drop.footer.id,
            out_drop.image.len() as u64,
            settings.block_size as usize,
            settings.parity,
        )
        .unwrap();
        assert_eq!(out_drop_run.ranges(), &[(r_spanning_start, r_spanning_end)]);
    }

    #[test]
    fn reclaim_dropped_sealed_runs_handles_partial_remove_open_exists_and_sync_faults() {
        use std::sync::{Arc, Mutex};
        use zr_io::{DirLock, File, Pending};

        #[derive(Default)]
        struct FaultState {
            files: BTreeMap<String, Vec<u8>>,
            exists_calls: BTreeMap<String, usize>,
            fail_exists: Option<String>,
            fail_open: Option<String>,
            fail_remove: Option<String>,
            fail_sync: bool,
            syncs: usize,
        }

        struct FaultDir(Arc<Mutex<FaultState>>);

        struct FaultFile(u64);

        impl File for FaultFile {
            fn len(&self) -> io::Result<u64> {
                Ok(self.0)
            }
            fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn sync(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn set_len(&mut self, _: u64) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn begin_write_sync(&mut self, _: u64, _: zr_io::IoBuf) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
                None
            }
            fn wait_write_sync(&mut self, _: std::time::Duration) {}
            fn write_unit(&self) -> usize {
                1
            }
        }

        impl Dir for FaultDir {
            fn list(&self) -> io::Result<Vec<String>> {
                Ok(self.0.lock().unwrap().files.keys().cloned().collect())
            }
            fn exists(&self, name: &str) -> io::Result<bool> {
                let mut st = self.0.lock().unwrap();
                *st.exists_calls.entry(name.to_owned()).or_default() += 1;
                if st.fail_exists.as_deref() == Some(name) {
                    return Err(io::Error::other("injected exists failure"));
                }
                Ok(st.files.contains_key(name))
            }
            fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
                let st = self.0.lock().unwrap();
                if st.fail_open.as_deref() == Some(name) {
                    return Err(io::Error::other("injected open failure"));
                }
                let data = st
                    .files
                    .get(name)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                Ok(Box::new(FaultFile(data.len() as u64)))
            }
            fn create(&self, _: &str) -> io::Result<Box<dyn File>> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn remove(&self, name: &str) -> io::Result<()> {
                let mut st = self.0.lock().unwrap();
                if st.fail_remove.as_deref() == Some(name) {
                    return Err(io::Error::other("injected remove failure"));
                }
                st.files
                    .remove(name)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                Ok(())
            }
            fn rename(&self, _: &str, _: &str) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn sync(&self) -> io::Result<()> {
                let mut st = self.0.lock().unwrap();
                st.syncs += 1;
                if st.fail_sync {
                    return Err(io::Error::other("injected sync failure"));
                }
                Ok(())
            }
            fn begin_sync(&self) -> Box<dyn Pending> {
                Box::new(zr_io::Ready(Some(self.sync())))
            }
            fn subdir(&self, _: &str) -> io::Result<Arc<dyn Dir>> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn begin_prepare(&self, _: &str, _: u64) -> Box<dyn Pending> {
                Box::new(zr_io::Ready(Some(Err(io::Error::from(
                    io::ErrorKind::Unsupported,
                )))))
            }
            fn lock(&self, _: &str) -> io::Result<Option<DirLock>> {
                Ok(None)
            }
            fn lock_anywhere(&self, _: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
                Ok((None, None))
            }
            fn write_unit(&self) -> usize {
                1
            }
        }

        let dummy_img = |id: u64, ns: NamespaceId, size: usize| SealedRunImage {
            id: FileId::new(id, 0, 0).unwrap(),
            scope: BlockScope::new(ns, KeyScopeId::new(1)),
            plain_block_size: 4096,
            parity: crate::format::Parity::OneInSixteen,
            total_blocks: 1,
            header: crate::sealed_block::BlockSealHeader::new(ns, KeyScopeId::new(1), 1, 1),
            bytes: vec![0u8; size],
        };

        let ns_keep = NamespaceId::new(1);
        let ns_drop = NamespaceId::new(2);
        let mut dropped = DroppedNamespaces::new();
        dropped.mark_dropped(ns_drop, 10);

        // 1. Failing remove on 2nd dropped run calls best-effort sync, keeps active + 2nd dropped run,
        //    checks `exists` only once per file, and succeeds cleanly on retry.
        let state = Arc::new(Mutex::new(FaultState::default()));
        {
            let mut st = state.lock().unwrap();
            st.files.insert("keep.srun".into(), vec![1u8; 32]);
            st.files.insert("drop1.srun".into(), vec![2u8; 40]);
            st.files.insert("drop2.srun".into(), vec![3u8; 48]);
            st.fail_remove = Some("drop2.srun".into());
        }
        let dir = FaultDir(Arc::clone(&state));
        let mut runs = vec![
            ("keep.srun".to_owned(), dummy_img(1, ns_keep, 32)),
            ("drop1.srun".to_owned(), dummy_img(2, ns_drop, 40)),
            ("drop2.srun".to_owned(), dummy_img(3, ns_drop, 48)),
        ];
        assert!(reclaim_dropped_sealed_runs(&mut runs, &dropped, Some(&dir)).is_err());
        {
            let st = state.lock().unwrap();
            assert_eq!(st.syncs, 1, "must best-effort sync after partial unlink");
            assert_eq!(st.exists_calls["keep.srun"], 1);
            assert_eq!(st.exists_calls["drop1.srun"], 1);
            assert_eq!(st.exists_calls["drop2.srun"], 1);
            assert!(!st.files.contains_key("drop1.srun"));
            assert!(st.files.contains_key("drop2.srun"));
            assert!(st.files.contains_key("keep.srun"));
        }
        assert_eq!(
            runs.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["keep.srun", "drop2.srun"]
        );

        state.lock().unwrap().fail_remove = None;
        let rep = reclaim_dropped_sealed_runs(&mut runs, &dropped, Some(&dir)).unwrap();
        assert_eq!(rep.runs_removed, 1);
        assert_eq!(rep.runs_kept, 1);
        assert_eq!(rep.bytes_reclaimed, 48);
        assert_eq!(
            runs.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["keep.srun"]
        );

        // 2. Failing `open` and `exists` after removing an earlier dropped run still best-effort syncs.
        for inject_open in [true, false] {
            let state = Arc::new(Mutex::new(FaultState::default()));
            {
                let mut st = state.lock().unwrap();
                st.files.insert("d1.srun".into(), vec![0u8; 16]);
                st.files.insert("d2.srun".into(), vec![0u8; 24]);
                st.files.insert("k1.srun".into(), vec![0u8; 32]);
                if inject_open {
                    st.fail_open = Some("d2.srun".into());
                } else {
                    st.fail_exists = Some("d2.srun".into());
                }
            }
            let dir = FaultDir(Arc::clone(&state));
            let mut runs = vec![
                ("d1.srun".to_owned(), dummy_img(4, ns_drop, 16)),
                ("d2.srun".to_owned(), dummy_img(5, ns_drop, 24)),
                ("k1.srun".to_owned(), dummy_img(6, ns_keep, 32)),
            ];
            assert!(reclaim_dropped_sealed_runs(&mut runs, &dropped, Some(&dir)).is_err());
            assert_eq!(state.lock().unwrap().syncs, 1);
            assert_eq!(
                runs.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
                vec!["d2.srun", "k1.srun"]
            );
        }

        // 3. Failing final `sync` surfaces the error while preserving active runs and dropping unlinked ones.
        let state = Arc::new(Mutex::new(FaultState::default()));
        {
            let mut st = state.lock().unwrap();
            st.files.insert("d_only.srun".into(), vec![0u8; 20]);
            st.files.insert("keep_final.srun".into(), vec![0u8; 30]);
            st.fail_sync = true;
        }
        let dir = FaultDir(Arc::clone(&state));
        let mut runs = vec![
            ("d_only.srun".to_owned(), dummy_img(7, ns_drop, 20)),
            ("keep_final.srun".to_owned(), dummy_img(8, ns_keep, 30)),
        ];
        assert!(reclaim_dropped_sealed_runs(&mut runs, &dropped, Some(&dir)).is_err());
        assert_eq!(state.lock().unwrap().syncs, 1);
        assert_eq!(
            runs.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["keep_final.srun"]
        );
    }
}
