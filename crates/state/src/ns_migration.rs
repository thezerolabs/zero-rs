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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::ops::Bound;

use sha2::{Digest, Sha256};
use zr_base::{HlcTimestamp, KeyScopeId, NamespaceId};
use zr_core::{KeyRange, Lsn, StateStore, StoreError, TableId};
use zr_io::Dir;

use crate::block::Op;
use crate::disk::encode_key;
use crate::erase;
use crate::format::{FileId, FormatError, Settings, table_of};
use crate::idem_store::{
    IDEM_KEY_PREFIX, IdemRecord, TtlIdempotencyStore, decode_idem_exp_key, decode_idem_key,
};
use crate::prefix_index::{IDX_KEY_PREFIX, PrefixKey, PrefixMemTable};
use crate::run::{Blocks, BuiltRun, Run, RunBuilder, RunError, RunSpec};
use crate::sealed_block::{
    BlockScope, BlockSealer, SealedCompactionOptions, SealedCompactionOutcome, SealedRun,
    SealedRunError, SealedRunImage, ValueCompaction, compact_sealed_runs_with,
};
use crate::timer_wheel::{
    DiskTimerWheel, TIMER_ID_INDEX_LEN, TIMER_KEY_LEN, TimerRecord, decode_timer_key,
    decode_timer_namespace, encode_timer_id_key, encode_timer_key,
};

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

/// Computes the deterministic SHA-256 integrity digest over `header` and all
/// non-trailer `body_chunks`.
pub fn compute_snapshot_digest(
    header: &NamespaceSnapshotHeader,
    body_chunks: &[NamespaceSnapshotChunk],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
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

    for chunk in body_chunks {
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

/// Exports ALL state belonging strictly to `namespace_id` — every [`KeyScopeId`]
/// data entry (from both sealed multi-scope runs and the live state store),
/// secondary `idx:<ns>` index entries, durable timers (via
/// [`DiskTimerWheel::list_by_namespace`]), and unexpired [`TtlIdempotencyStore`]
/// records — without touching, decrypting, or leaking any other namespace.
pub fn export_namespace_snapshot<S: StateStore>(
    namespace_id: NamespaceId,
    store: &S,
    wheel: &DiskTimerWheel,
    idem: &TtlIdempotencyStore,
    cfg: &NamespaceExportConfig<'_>,
) -> Result<NamespaceSnapshot, NamespaceMigrationError> {
    type ScopeDataKey = (KeyScopeId, TableId, Vec<u8>);
    type ScopeDataVal = (Op, Vec<u8>);
    let mut data_map: BTreeMap<ScopeDataKey, ScopeDataVal> = BTreeMap::new();
    let mut index_map: BTreeMap<(TableId, Vec<u8>), Vec<u8>> = BTreeMap::new();

    // 1. Collect live entries from sealed runs belonging strictly to `namespace_id`.
    let mut runs_by_scope: BTreeMap<KeyScopeId, Vec<&SealedRunImage>> = BTreeMap::new();
    for &run in cfg.sealed_runs {
        if run.scope.namespace_id == namespace_id {
            runs_by_scope
                .entry(run.scope.key_scope)
                .or_default()
                .push(run);
        }
    }

    if !runs_by_scope.is_empty() {
        let Some(sealer) = cfg.sealer else {
            return Err(NamespaceMigrationError::MissingSealer { namespace_id });
        };
        for (key_scope, scope_runs) in runs_by_scope {
            let mut covering_above: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut seen_data: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
            let mut seen_index: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();

            for run in scope_runs {
                let opened = SealedRun::open(run, sealer)?;
                let entries = opened.scan_range(&[], None)?;
                for entry in entries {
                    if erase::covers(&covering_above, &entry.key) {
                        continue;
                    }
                    let Some(table_u16) = table_of(&entry.key) else {
                        continue;
                    };
                    let table = TableId(table_u16);
                    let raw_user_key = &entry.key[2..];

                    if cfg.index_table == Some(table)
                        && decode_ns_index_key(raw_user_key)
                            .is_some_and(|(kns, _)| kns == namespace_id)
                    {
                        let idx_key = raw_user_key.to_vec();
                        if seen_index.insert((table, idx_key.clone())) && entry.op != Op::Delete {
                            index_map.insert((table, idx_key), entry.value);
                        }
                        continue;
                    }

                    let user_key = match decode_ns_data_key(raw_user_key) {
                        Some((kns, ksc, inner)) if kns == namespace_id && ksc == key_scope => {
                            inner.to_vec()
                        }
                        Some((kns, _, _)) if kns != namespace_id => continue,
                        _ => raw_user_key.to_vec(),
                    };

                    let data_k = (key_scope, table, user_key.clone());
                    if !seen_data.insert((table, user_key)) {
                        if let Some((existing_op, existing_val)) = data_map.get_mut(&data_k)
                            && *existing_op == Op::Add
                        {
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
                    } else if entry.op != Op::Delete {
                        data_map.insert(data_k, (entry.op, entry.value));
                    }
                }

                let run_ranges = opened.run().ranges();
                if !run_ranges.is_empty() {
                    covering_above.extend_from_slice(run_ranges);
                    covering_above = erase::coalesce(covering_above);
                }
            }
        }
    }

    // 2. Overlay post-seal deletion tombstones (`ns_del:`) and live key-scope
    //    data (`ns:`) stored directly in `store`.
    let version = store.version();
    if let Some(data_table) = cfg.data_table {
        let tomb_lo = ns_data_tombstone_prefix(namespace_id);
        let mut tomb_hi_buf = Vec::new();
        let tomb_hi_bound = if PrefixKey::exclusive_upper_bound(&tomb_lo, &mut tomb_hi_buf) {
            Bound::Excluded(tomb_hi_buf.as_slice())
        } else {
            Bound::Unbounded
        };
        let _ = version.range(
            data_table,
            KeyRange::new(Bound::Included(tomb_lo.as_slice()), tomb_hi_bound),
            usize::MAX,
            &mut |k, _| {
                if let Some((kns, key_scope, user_key)) = decode_ns_data_tombstone_key(k)
                    && kns == namespace_id
                {
                    data_map.remove(&(key_scope, data_table, user_key.to_vec()));
                }
            },
        )?;

        let lo = ns_data_prefix(namespace_id);
        let mut hi_buf = Vec::new();
        let hi_bound = if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
            Bound::Excluded(hi_buf.as_slice())
        } else {
            Bound::Unbounded
        };
        let _ = version.range(
            data_table,
            KeyRange::new(Bound::Included(lo.as_slice()), hi_bound),
            usize::MAX,
            &mut |k, v| {
                if let Some((kns, key_scope, user_key)) = decode_ns_data_key(k)
                    && kns == namespace_id
                {
                    data_map.insert(
                        (key_scope, data_table, user_key.to_vec()),
                        (Op::Put, v.to_vec()),
                    );
                }
            },
        )?;
    }

    // 3. Collect secondary index entries (`idx:<ns><suffix>`) from `store` and
    //    optional `PrefixMemTable` layers (applying memtable tombstones in
    //    oldest-to-newest order so newer memtable deletions remove older store rows).
    if let Some(index_table) = cfg.index_table {
        let idx_lo = ns_index_prefix(namespace_id);
        let mut idx_hi_buf = Vec::new();
        let idx_hi_bound = if PrefixKey::exclusive_upper_bound(&idx_lo, &mut idx_hi_buf) {
            Bound::Excluded(idx_hi_buf.as_slice())
        } else {
            Bound::Unbounded
        };
        let _ = version.range(
            index_table,
            KeyRange::new(Bound::Included(idx_lo.as_slice()), idx_hi_bound),
            usize::MAX,
            &mut |k, v| {
                if decode_ns_index_key(k).is_some_and(|(kns, _)| kns == namespace_id) {
                    index_map.insert((index_table, k.to_vec()), v.to_vec());
                }
            },
        )?;

        for &mem in cfg.index_memtables.iter().rev() {
            mem.overlay_index_prefix(index_table, &idx_lo, &mut index_map);
        }
    }
    drop(version);

    // 4. Collect durable timers strictly for `namespace_id`.
    let timers = wheel.list_by_namespace(store, namespace_id, usize::MAX)?;

    // 5. Collect unexpired idempotency entries strictly for `namespace_id`.
    let idems = idem.list_by_namespace(store, namespace_id, cfg.now_ms)?;

    // 6. Assemble deterministic sorted chunks, header, and SHA-256 trailer.
    let mut key_scopes_set: BTreeSet<KeyScopeId> = BTreeSet::new();
    for &(scope, _, _) in data_map.keys() {
        key_scopes_set.insert(scope);
    }
    let key_scopes: Vec<KeyScopeId> = key_scopes_set.into_iter().collect();

    let record_count = data_map.len() as u64;
    let index_count = index_map.len() as u64;
    let timer_count = timers.len() as u64;
    let idem_count = idems.len() as u64;

    let total_chunks = data_map.len() + index_map.len() + timers.len() + idems.len() + 1;
    let mut chunks = Vec::with_capacity(total_chunks);

    for ((key_scope, table, key), (op, value)) in data_map {
        chunks.push(NamespaceSnapshotChunk::KeyScopeData {
            namespace_id,
            key_scope,
            table,
            op,
            key,
            value,
        });
    }
    for ((table, key), value) in index_map {
        chunks.push(NamespaceSnapshotChunk::SecondaryIndexEntry {
            namespace_id,
            table,
            key,
            value,
        });
    }
    for record in timers {
        chunks.push(NamespaceSnapshotChunk::DurableTimer { record });
    }
    for record in idems {
        chunks.push(NamespaceSnapshotChunk::IdempotencyEntry { record });
    }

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
    let sha256_or_crc = compute_snapshot_digest(&header, &chunks);
    chunks.push(NamespaceSnapshotChunk::Trailer { sha256_or_crc });

    Ok(NamespaceSnapshot { header, chunks })
}

/// Streaming variant of [`export_namespace_snapshot`] that invokes `emit` for
/// every chunk in canonical order (ending with [`NamespaceSnapshotChunk::Trailer`])
/// and returns the finalized [`NamespaceSnapshotHeader`].
pub fn export_namespace_snapshot_stream<S: StateStore>(
    namespace_id: NamespaceId,
    store: &S,
    wheel: &DiskTimerWheel,
    idem: &TtlIdempotencyStore,
    cfg: &NamespaceExportConfig<'_>,
    mut emit: impl FnMut(NamespaceSnapshotChunk),
) -> Result<NamespaceSnapshotHeader, NamespaceMigrationError> {
    let snapshot = export_namespace_snapshot(namespace_id, store, wheel, idem, cfg)?;
    for chunk in snapshot.chunks {
        emit(chunk);
    }
    Ok(snapshot.header)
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

/// Validates a per-namespace snapshot and final cutover `wal_delta`, atomically
/// loads all key scopes, secondary indexes, durable timers, and idempotency
/// entries into the target store, and replays `wal_delta` idempotently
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
    // 1. Validate the entire snapshot stream BEFORE mutating target state.
    verify_namespace_snapshot(namespace_id, header, chunks)?;

    // 2. Validate every WAL delta entry BEFORE mutating target state.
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
                if entry.lsn > header.cutover_lsn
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

    // 3. Pre-validate timer ownership and pre-encode all snapshot durable
    //    timers so ownership conflicts or encoding failures cannot leave a
    //    partial load in `target_store`.
    let body = &chunks[..chunks.len() - 1];
    type EncodedTimerRow = (
        [u8; TIMER_KEY_LEN],
        [u8; TIMER_ID_INDEX_LEN],
        [u8; 8],
        Vec<u8>,
    );
    let mut encoded_timers: Vec<EncodedTimerRow> = Vec::with_capacity(header.timer_count as usize);
    let mut stale_timer_keys: Vec<[u8; TIMER_KEY_LEN]> = Vec::new();
    let mut idem_records: Vec<IdemRecord> = Vec::with_capacity(header.idem_count as usize);
    for chunk in body {
        match chunk {
            NamespaceSnapshotChunk::DurableTimer { record } => {
                if let Some((old_fire_at_ms, owner)) =
                    target_wheel.lookup_owner(target_store, record.timer_id)?
                {
                    if owner != namespace_id {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: namespace_id,
                            found: owner,
                        });
                    }
                    if old_fire_at_ms != record.fire_at_ms {
                        stale_timer_keys.push(encode_timer_key(old_fire_at_ms, record.timer_id));
                    }
                }
                let mut val = Vec::new();
                record.encode_into(&mut val)?;
                encoded_timers.push((
                    encode_timer_key(record.fire_at_ms, record.timer_id),
                    encode_timer_id_key(record.timer_id),
                    record.fire_at_ms.to_be_bytes(),
                    val,
                ));
            }
            NamespaceSnapshotChunk::IdempotencyEntry { record } => {
                idem_records.push(record.clone());
            }
            _ => {}
        }
    }

    // 4. Atomically write all key-scope data, secondary indexes, and durable
    //    timers into `target_store` under a single published version.
    let timer_table = target_wheel.config().table;
    let mut records_loaded = 0u64;
    let mut indexes_loaded = 0u64;
    let timers_loaded = encoded_timers.len() as u64;

    if header.record_count > 0 || header.index_count > 0 || !encoded_timers.is_empty() {
        let next_lsn = Lsn(target_store.position().0.saturating_add(1));
        let Some(writer) = target_store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "target state store refused namespace snapshot import record".into(),
            )
            .into());
        };

        for chunk in body {
            match chunk {
                NamespaceSnapshotChunk::KeyScopeData {
                    key_scope,
                    table,
                    op,
                    key,
                    value,
                    ..
                } => {
                    let full_key = encode_ns_data_key(namespace_id, *key_scope, key);
                    let tomb_key = encode_ns_data_tombstone_key(namespace_id, *key_scope, key);
                    match *op {
                        Op::Put => {
                            writer.delete(*table, &tomb_key);
                            writer.put(*table, &full_key, value);
                        }
                        Op::Delete => {
                            writer.delete(*table, &full_key);
                            writer.put(*table, &tomb_key, &[]);
                        }
                        Op::Add => {
                            writer.delete(*table, &tomb_key);
                            if !value.is_empty() && value.len().is_multiple_of(16) {
                                let (chunks, _) = value.as_chunks::<16>();
                                let lanes: Vec<i128> =
                                    chunks.iter().map(|c| i128::from_le_bytes(*c)).collect();
                                writer.add(*table, &full_key, &lanes);
                            } else {
                                writer.put(*table, &full_key, value);
                            }
                        }
                    }
                    records_loaded += 1;
                }
                NamespaceSnapshotChunk::SecondaryIndexEntry {
                    table, key, value, ..
                } => {
                    writer.put(*table, key, value);
                    indexes_loaded += 1;
                }
                _ => {}
            }
        }

        for stale_key in &stale_timer_keys {
            writer.delete(timer_table, stale_key);
        }
        for (t_key, id_key, fire_ms_bytes, val) in &encoded_timers {
            writer.put(timer_table, t_key, val);
            writer.put(timer_table, id_key, fire_ms_bytes);
        }
        target_store.commit_durable()?;
    }

    // Refresh the target timer wheel prefetch map so imported timers become visible.
    target_wheel.reset_prefetch();
    let _ = target_wheel.refill_prefetch(target_store, now_ms)?;

    // 5. Load all unexpired idempotency records into `target_idem`.
    let mut idem_loaded = 0u64;
    for rec in idem_records {
        if target_idem.import_entry(target_store, rec, now_ms)? {
            idem_loaded += 1;
        }
    }

    // 6. Replay the final cutover `wal_delta` idempotently.
    let mut delta_applied = 0u64;
    let mut delta_skipped_lsn = 0u64;
    let mut delta_skipped_idempotent = 0u64;
    let mut highest_lsn = header.cutover_lsn;

    for entry in wal_delta {
        if entry.lsn <= header.cutover_lsn {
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
    }

    Ok(NamespaceImportReport {
        namespace_id,
        cutover_lsn: header.cutover_lsn,
        records_loaded,
        indexes_loaded,
        timers_loaded,
        idem_loaded,
        delta_applied,
        delta_skipped_lsn,
        delta_skipped_idempotent,
        highest_lsn,
    })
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
    let mut retained = Vec::with_capacity(runs.len());
    let mut removed_any_file = false;

    let mut iter = std::mem::take(runs).into_iter();
    while let Some((name, image)) = iter.next() {
        let len_res: Result<u64, io::Error> = (|| match dir {
            Some(d) if d.exists(&name)? => d.open(&name)?.len(),
            _ => Ok(image.bytes.len() as u64),
        })();
        let on_disk_len = match len_res {
            Ok(len) => len,
            Err(err) => {
                retained.push((name, image));
                retained.extend(iter);
                *runs = retained;
                return Err(err);
            }
        };
        report.bytes_before = report.bytes_before.saturating_add(on_disk_len);

        if dropped.is_dropped(image.scope.namespace_id) {
            if let Some(d) = dir {
                let unlink_res: Result<bool, io::Error> = (|| {
                    if d.exists(&name)? {
                        d.remove(&name)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })();
                match unlink_res {
                    Ok(removed) => removed_any_file |= removed,
                    Err(err) => {
                        retained.push((name, image));
                        retained.extend(iter);
                        *runs = retained;
                        return Err(err);
                    }
                }
            }
            report.runs_removed += 1;
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(on_disk_len);
        } else {
            report.runs_kept += 1;
            report.bytes_after = report.bytes_after.saturating_add(on_disk_len);
            retained.push((name, image));
        }
    }

    *runs = retained;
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
}
