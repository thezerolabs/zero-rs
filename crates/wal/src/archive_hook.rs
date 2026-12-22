//! Sealed WAL segment archival callback and WORM PITR/DR replay.
//!
//! Whenever a [`Wal`](crate::Wal) rotates out of a full segment (or when a
//! caller explicitly seals the active segment), it can emit an immutable,
//! self-verifying [`SealedWalSegment`] to a registered [`WalArchiveCallback`].
//!
//! # Envelope Format
//!
//! [`SealedWalSegment::bytes`] wraps the exact used WAL segment prefix
//! (`0..used_len`, from the 64-byte WAL segment header through the end of the
//! last durable batch, excluding unused trailing zeros or stale earlier-life
//! bytes from reused pool segments) in a self-verifying binary envelope:
//!
//! | Offset | Length | Field |
//! |--------|--------|-------|
//! | `0` | `8` | Envelope magic `ZRWS\0\0\0\x01` |
//! | `8` | `8` | `segment_seq` (big-endian `u64`) |
//! | `16` | `8` | `first_lsn` (big-endian `u64`) |
//! | `24` | `8` | `last_lsn` (big-endian `u64`) |
//! | `32` | `8` | `payload_len` (big-endian `u64`) |
//! | `40` | `32` | `content_sha256` (SHA-256 of the raw WAL segment bytes) |
//! | `72` | `4` | `payload_crc32c` (CRC-32C of the raw WAL segment bytes, BE) |
//! | `76` | `4` | `header_crc32c` (CRC-32C of header bytes `0..76`, BE) |
//! | `80` | `payload_len` | Raw WAL segment bytes (`SegHeader` + durable batches) |
//! | `80 + payload_len` | `4` | Trailer magic `ZRW$` |
//! | `84 + payload_len` | `4` | `envelope_crc32c` (CRC-32C of bytes `0..84+payload_len`, BE) |
//!
//! [`WormArchiveSink`], [`MemWormArchive`], and [`DirWormArchive`] enforce
//! write-once-read-many (WORM) immutability: re-archiving an already-present
//! `segment_seq` succeeds idempotently only when byte-identical and otherwise
//! fails with [`ArchiveHookError::WormOverwriteRejected`].
//! [`replay_archived_segments`] validates every envelope checksum, SHA-256
//! digest, WAL batch seal, body CRC-32C, LSN continuity, and cross-segment
//! hash chain to reconstruct exact point-in-time state on a fresh recovery
//! instance.
//!
//! Note: the envelope CRC-32C checksums and unkeyed SHA-256 digest detect
//! accidental corruption, truncation, and silent bit-rot; they are not keyed
//! MACs and do not defend against an adversary who can rewrite both payload
//! bytes and checksums inside the archive files.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Lsn, PartitionId};
use zr_io::{Dir, File};

use crate::format::{
    ArchivedMark, FRAME_HEADER, Format, LogSecret, Peek, SEG_HEADER, Seal, SegHeader, SegKind,
    check_body, encode_frame, peek_frame, records_of, segment_name,
};
use crate::wal::{padding, unit_of, wait as wait_pending, write_archived_mark};

/// Magic bytes and format version (`1`) of a sealed WAL segment envelope.
const ENVELOPE_MAGIC: [u8; 8] = *b"ZRWS\0\0\0\x01";

/// Trailing end-of-envelope sentinel bytes.
const TRAILER_MAGIC: [u8; 4] = *b"ZRW$";

/// Exact byte length of the fixed header at the front of [`SealedWalSegment::bytes`].
pub const SEALED_ENVELOPE_HEADER_LEN: usize = 80;

/// Exact byte length of the fixed trailer at the end of [`SealedWalSegment::bytes`].
pub const SEALED_ENVELOPE_TRAILER_LEN: usize = 8;

/// Maximum attempts to allocate a fresh temporary file name in a WORM directory.
const MAX_TEMP_ATTEMPTS: usize = 1024;

const _: () = assert!(SEALED_ENVELOPE_HEADER_LEN == 80);
const _: () = assert!(SEALED_ENVELOPE_TRAILER_LEN == 8);

/// Immutable, checksummed, self-verifying sealed WAL segment suitable for WORM
/// object-lock archival and asynchronous cross-region disaster-recovery shipping.
///
/// Envelope checksums and the unkeyed SHA-256 digest guard against accidental
/// corruption and bit-rot, not an adversary able to rewrite archive files.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedWalSegment {
    /// Monotonic WAL segment sequence number.
    pub segment_seq: u64,
    /// First durable LSN present in this sealed segment.
    pub first_lsn: u64,
    /// Last durable LSN present in this sealed segment.
    pub last_lsn: u64,
    /// SHA-256 digest of the raw WAL segment bytes wrapped inside [`Self::bytes`].
    pub content_sha256: [u8; 32],
    /// Self-verifying binary envelope containing the header, raw WAL segment
    /// bytes, SHA-256 digest, CRC-32C checksums, and integrity trailer.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for SealedWalSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedWalSegment")
            .field("segment_seq", &self.segment_seq)
            .field("first_lsn", &self.first_lsn)
            .field("last_lsn", &self.last_lsn)
            .field("content_sha256", &hex_32(&self.content_sha256))
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

impl SealedWalSegment {
    /// Seals a raw durable WAL segment slice (`0..used_len`) into a verified
    /// [`SealedWalSegment`] envelope.
    pub fn seal(
        segment_seq: u64,
        first_lsn: u64,
        last_lsn: u64,
        raw_segment: &[u8],
    ) -> Result<Self, ArchiveReplayError> {
        if first_lsn == 0 || first_lsn > last_lsn {
            return Err(ArchiveReplayError::InvalidEnvelope {
                segment_seq,
                detail: format!("invalid LSN span {first_lsn}..={last_lsn} for sealed segment"),
            });
        }
        if raw_segment.len() < SEG_HEADER {
            return Err(ArchiveReplayError::CorruptSegment {
                segment_seq,
                detail: format!(
                    "raw WAL segment is {} bytes, shorter than {SEG_HEADER}-byte header",
                    raw_segment.len()
                ),
            });
        }
        let Some(seg_hdr) = SegHeader::decode(&raw_segment[..SEG_HEADER]) else {
            return Err(ArchiveReplayError::CorruptSegment {
                segment_seq,
                detail: "raw WAL segment header failed decoding or CRC-32C check".to_string(),
            });
        };
        if seg_hdr.seq != segment_seq {
            return Err(ArchiveReplayError::CorruptSegment {
                segment_seq,
                detail: format!(
                    "WAL segment header carries sequence {}, expected {segment_seq}",
                    seg_hdr.seq
                ),
            });
        }
        if seg_hdr.first.0 != first_lsn {
            return Err(ArchiveReplayError::LsnDiscontinuity {
                segment_seq,
                expected: first_lsn,
                actual: seg_hdr.first.0,
            });
        }
        if (raw_segment.len() as u64) > seg_hdr.size {
            return Err(ArchiveReplayError::CorruptSegment {
                segment_seq,
                detail: format!(
                    "raw WAL segment length {} exceeds declared segment size {}",
                    raw_segment.len(),
                    seg_hdr.size
                ),
            });
        }

        let content_sha256: [u8; 32] = Sha256::digest(raw_segment).into();
        let payload_crc = crc32c(raw_segment);
        let payload_len = raw_segment.len() as u64;

        let total_len =
            SEALED_ENVELOPE_HEADER_LEN + raw_segment.len() + SEALED_ENVELOPE_TRAILER_LEN;
        let mut bytes = Vec::with_capacity(total_len);
        bytes.extend_from_slice(&ENVELOPE_MAGIC);
        bytes.extend_from_slice(&segment_seq.to_be_bytes());
        bytes.extend_from_slice(&first_lsn.to_be_bytes());
        bytes.extend_from_slice(&last_lsn.to_be_bytes());
        bytes.extend_from_slice(&payload_len.to_be_bytes());
        bytes.extend_from_slice(&content_sha256);
        bytes.extend_from_slice(&payload_crc.to_be_bytes());
        let header_crc = crc32c(&bytes);
        bytes.extend_from_slice(&header_crc.to_be_bytes());
        debug_assert_eq!(bytes.len(), SEALED_ENVELOPE_HEADER_LEN);

        bytes.extend_from_slice(raw_segment);
        bytes.extend_from_slice(&TRAILER_MAGIC);
        let envelope_crc = crc32c(&bytes);
        bytes.extend_from_slice(&envelope_crc.to_be_bytes());
        debug_assert_eq!(bytes.len(), total_len);

        Ok(Self {
            segment_seq,
            first_lsn,
            last_lsn,
            content_sha256,
            bytes,
        })
    }

    /// Decodes and fully verifies a [`SealedWalSegment`] from raw envelope bytes
    /// read back from WORM storage or network transit.
    pub fn from_envelope_bytes(bytes: Vec<u8>) -> Result<Self, ArchiveReplayError> {
        let parsed = parse_and_verify_envelope(&bytes)?;
        let segment_seq = parsed.segment_seq;
        let first_lsn = parsed.first_lsn;
        let last_lsn = parsed.last_lsn;
        let content_sha256 = parsed.content_sha256;
        Ok(Self {
            segment_seq,
            first_lsn,
            last_lsn,
            content_sha256,
            bytes,
        })
    }

    /// Verifies that [`Self::bytes`] passes all envelope magic, CRC-32C, SHA-256,
    /// and embedded WAL header checks, and matches this struct's metadata fields.
    pub fn verify(&self) -> Result<(), ArchiveReplayError> {
        self.verify_and_parse().map(|_| ())
    }

    fn verify_and_parse(&self) -> Result<ParsedEnvelope<'_>, ArchiveReplayError> {
        let parsed = parse_and_verify_envelope(&self.bytes)?;
        if parsed.segment_seq != self.segment_seq {
            return Err(ArchiveReplayError::InvalidEnvelope {
                segment_seq: self.segment_seq,
                detail: format!(
                    "envelope segment_seq {} does not match metadata {}",
                    parsed.segment_seq, self.segment_seq
                ),
            });
        }
        if parsed.first_lsn != self.first_lsn {
            return Err(ArchiveReplayError::InvalidEnvelope {
                segment_seq: self.segment_seq,
                detail: format!(
                    "envelope first_lsn {} does not match metadata {}",
                    parsed.first_lsn, self.first_lsn
                ),
            });
        }
        if parsed.last_lsn != self.last_lsn {
            return Err(ArchiveReplayError::InvalidEnvelope {
                segment_seq: self.segment_seq,
                detail: format!(
                    "envelope last_lsn {} does not match metadata {}",
                    parsed.last_lsn, self.last_lsn
                ),
            });
        }
        if parsed.content_sha256 != self.content_sha256 {
            return Err(ArchiveReplayError::InvalidEnvelope {
                segment_seq: self.segment_seq,
                detail: "envelope content_sha256 does not match metadata digest".to_string(),
            });
        }
        Ok(parsed)
    }

    /// Verifies the envelope and returns the raw wrapped WAL segment slice.
    pub fn raw_segment_bytes(&self) -> Result<&[u8], ArchiveReplayError> {
        self.verify_and_parse().map(|parsed| parsed.payload)
    }

    /// Verifies the envelope and returns the CRC-32C recorded for the raw WAL
    /// segment payload.
    pub fn payload_crc32c(&self) -> Result<u32, ArchiveReplayError> {
        self.verify_and_parse().map(|parsed| parsed.payload_crc32c)
    }
}

/// Errors returned by a [`WalArchiveCallback`] or WORM archive sink.
#[derive(Debug)]
pub enum ArchiveHookError {
    /// Underlying storage I/O failure.
    Io(io::Error),
    /// Attempted to overwrite an already-archived `segment_seq` with different
    /// bytes, violating write-once immutability.
    WormOverwriteRejected {
        /// Segment sequence number that was already archived.
        segment_seq: u64,
        /// SHA-256 digest of the immutable segment already stored.
        existing_sha256: [u8; 32],
        /// SHA-256 digest of the conflicting candidate segment.
        candidate_sha256: [u8; 32],
    },
    /// Sealed segment failed integrity verification on write or readback.
    IntegrityViolation {
        /// Segment sequence number associated with the failure.
        segment_seq: u64,
        /// Human-readable description of the integrity failure.
        detail: String,
    },
    /// Requested segment sequence is not present in the archive.
    NotFound(u64),
    /// Downstream archive sink reported a custom failure.
    Sink(String),
}

impl fmt::Display for ArchiveHookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "WAL archive I/O error: {err}"),
            Self::WormOverwriteRejected {
                segment_seq,
                existing_sha256,
                candidate_sha256,
            } => write!(
                f,
                "WORM archive rejected overwrite of immutable segment {segment_seq}: existing {}, candidate {}",
                hex_32(existing_sha256),
                hex_32(candidate_sha256)
            ),
            Self::IntegrityViolation {
                segment_seq,
                detail,
            } => write!(
                f,
                "WAL archive integrity violation for segment {segment_seq}: {detail}"
            ),
            Self::NotFound(seq) => write!(f, "archived WAL segment {seq} not found"),
            Self::Sink(msg) => write!(f, "WAL archive sink error: {msg}"),
        }
    }
}

impl std::error::Error for ArchiveHookError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ArchiveHookError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Callback invoked whenever a WAL segment is sealed upon rotation (or explicit
/// archival of the active segment).
///
/// Implementations ship immutable [`SealedWalSegment`]s to WORM object-lock
/// storage or a cross-region DR target.
pub trait WalArchiveCallback: Send + Sync {
    /// Archives a newly sealed, self-verifying WAL segment.
    fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError>;
}

impl<T: WalArchiveCallback + ?Sized> WalArchiveCallback for Arc<T> {
    fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
        (**self).on_segment_sealed(segment)
    }
}

/// In-memory WORM archive enforcing write-once immutability and checksum
/// verification on both write and readback.
#[derive(Default)]
pub struct MemWormArchive {
    segments: Mutex<BTreeMap<u64, SealedWalSegment>>,
}

impl fmt::Debug for MemWormArchive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sequences: Vec<u64> = self
            .segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        f.debug_struct("MemWormArchive")
            .field("segment_count", &sequences.len())
            .field("sequences", &sequences)
            .finish()
    }
}

impl MemWormArchive {
    /// Creates an empty in-memory WORM archive.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads and verifies archived segment `segment_seq`.
    pub fn get(&self, segment_seq: u64) -> Result<SealedWalSegment, ArchiveHookError> {
        let seg = {
            let guard = self.segments.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(&segment_seq)
                .cloned()
                .ok_or(ArchiveHookError::NotFound(segment_seq))?
        };
        seg.verify()
            .map_err(|err| ArchiveHookError::IntegrityViolation {
                segment_seq,
                detail: err.to_string(),
            })?;
        Ok(seg)
    }

    /// Returns `true` if `segment_seq` is present in the archive.
    pub fn contains(&self, segment_seq: u64) -> bool {
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&segment_seq)
    }

    /// Lists all archived segment sequence numbers in ascending order.
    pub fn list_sequences(&self) -> Vec<u64> {
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Returns all archived segments in ascending `segment_seq` order after
    /// verifying every envelope.
    pub fn all_segments(&self) -> Result<Vec<SealedWalSegment>, ArchiveHookError> {
        let list: Vec<SealedWalSegment> = self
            .segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for seg in &list {
            seg.verify()
                .map_err(|err| ArchiveHookError::IntegrityViolation {
                    segment_seq: seg.segment_seq,
                    detail: err.to_string(),
                })?;
        }
        Ok(list)
    }

    /// Returns the number of immutable segments stored.
    pub fn len(&self) -> usize {
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns `true` when no segments have been archived yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Streams and verifies archived segments one at a time in ascending
    /// sequence order according to `spec`, invoking `visit(segment_seq, lsn,
    /// view, payload)` for each replayed record in bounded memory.
    pub fn stream_replay<F>(
        &self,
        spec: &ArchiveReplaySpec,
        visit: F,
    ) -> Result<Option<Lsn>, ArchiveStreamError>
    where
        F: FnMut(u64, Lsn, u64, &[u8]) -> Result<(), ArchiveStreamError>,
    {
        let seqs = self.list_sequences();
        stream_archived_segments(
            seqs.into_iter()
                .map(|seq| self.get(seq).map_err(ArchiveStreamError::from)),
            spec,
            visit,
        )
    }
}

impl WalArchiveCallback for MemWormArchive {
    fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
        segment
            .verify()
            .map_err(|err| ArchiveHookError::IntegrityViolation {
                segment_seq: segment.segment_seq,
                detail: err.to_string(),
            })?;
        let mut guard = self.segments.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&segment.segment_seq) {
            if existing == &segment {
                return Ok(());
            }
            return Err(ArchiveHookError::WormOverwriteRejected {
                segment_seq: segment.segment_seq,
                existing_sha256: existing.content_sha256,
                candidate_sha256: segment.content_sha256,
            });
        }
        guard.insert(segment.segment_seq, segment);
        Ok(())
    }
}

/// [`Dir`]-backed WORM archive storing each sealed segment atomically inside a
/// `(cluster_id, partition)` scope subdirectory as
/// `c{cluster_id:016x}-p{partition:010}/c{cluster_id:016x}-p{partition:010}-{segment_seq:010}.wseg`
/// and enforcing write-once immutability plus checksum and SHA-256 verification
/// on readback.
///
/// Runs identically on real disks ([`zr_io::StdDir`]) and deterministic
/// simulated disks ([`zr_io::SimDisk`]).
pub struct DirWormArchive {
    dir: Arc<dyn Dir>,
    cluster_id: u64,
    partition: PartitionId,
    explicit_cluster_id: Option<u64>,
    write_lock: Mutex<()>,
    next_tmp_id: AtomicU64,
    tmp_salt: u64,
}

impl DirWormArchive {
    /// Opens a directory-backed WORM archive rooted at `dir` under the default
    /// scope `(cluster_id = 0, partition = 0)` without enforcing a segment
    /// header cluster-id match.
    ///
    /// Read and overwrite checks also recognize legacy flat `NNNNNNNNNN.wseg`
    /// files directly inside `dir` when using this default scope.
    pub fn open(dir: Arc<dyn Dir>) -> Self {
        Self {
            dir,
            cluster_id: 0,
            partition: 0,
            explicit_cluster_id: None,
            write_lock: Mutex::new(()),
            next_tmp_id: AtomicU64::new(0),
            tmp_salt: instance_tmp_salt(),
        }
    }

    /// Opens a directory-backed WORM archive rooted at `dir` scoped strictly to
    /// `(cluster_id, partition)`.
    ///
    /// Segments written or read through this handle must match `cluster_id`
    /// (for chained segment formats, or whenever `cluster_id != 0`).
    pub fn open_for_partition(dir: Arc<dyn Dir>, cluster_id: u64, partition: PartitionId) -> Self {
        Self {
            dir,
            cluster_id,
            partition,
            explicit_cluster_id: Some(cluster_id),
            write_lock: Mutex::new(()),
            next_tmp_id: AtomicU64::new(0),
            tmp_salt: instance_tmp_salt(),
        }
    }

    /// Returns the cluster id component of this archive's scope.
    pub const fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    /// Returns the partition id component of this archive's scope.
    pub const fn partition(&self) -> PartitionId {
        self.partition
    }

    /// Returns the subdirectory name for `(cluster_id, partition)`.
    pub fn scope_dir_name_for(cluster_id: u64, partition: PartitionId) -> String {
        format!("c{cluster_id:016x}-p{partition:010}")
    }

    /// Returns this archive handle's scope subdirectory name.
    pub fn scope_dir_name(&self) -> String {
        Self::scope_dir_name_for(self.cluster_id, self.partition)
    }

    /// Returns the scoped file name for `(cluster_id, partition, segment_seq)`.
    pub fn scoped_segment_file_name(
        cluster_id: u64,
        partition: PartitionId,
        segment_seq: u64,
    ) -> String {
        format!("c{cluster_id:016x}-p{partition:010}-{segment_seq:010}.wseg")
    }

    /// Returns the deterministic file name of archived segment `segment_seq`
    /// under the default `(0, 0)` scope.
    pub fn segment_file_name(segment_seq: u64) -> String {
        Self::scoped_segment_file_name(0, 0, segment_seq)
    }

    /// Returns the deterministic file name of archived segment `segment_seq`
    /// for this archive handle's `(cluster_id, partition)` scope.
    pub fn file_name_for(&self, segment_seq: u64) -> String {
        Self::scoped_segment_file_name(self.cluster_id, self.partition, segment_seq)
    }

    fn is_default_scope(&self) -> bool {
        self.explicit_cluster_id.is_none() && self.cluster_id == 0 && self.partition == 0
    }

    fn check_cluster_scope(
        &self,
        segment_seq: u64,
        seg_hdr: &SegHeader,
    ) -> Result<(), ArchiveHookError> {
        if let Some(expected_cluster) = self.explicit_cluster_id
            && (seg_hdr.format.chained() || expected_cluster != 0)
            && seg_hdr.cluster_id != expected_cluster
        {
            return Err(ArchiveHookError::IntegrityViolation {
                segment_seq,
                detail: format!(
                    "segment cluster id {} does not match archive scope cluster id {expected_cluster}",
                    seg_hdr.cluster_id
                ),
            });
        }
        Ok(())
    }

    fn open_scope_subdir_readonly(&self) -> Result<Option<Arc<dyn Dir>>, ArchiveHookError> {
        let scope = self.scope_dir_name();
        match self.dir.open_subdir(&scope) {
            Ok(opt) => Ok(opt),
            Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(None),
            Err(err) => Err(ArchiveHookError::Io(err)),
        }
    }

    fn compare_existing(
        &self,
        dir: &dyn Dir,
        name: &str,
        segment: &SealedWalSegment,
    ) -> Result<(), ArchiveHookError> {
        let existing_file = dir.open(name)?;
        let existing_bytes = read_file_all(existing_file.as_ref())?;
        if existing_bytes == segment.bytes {
            return Ok(());
        }
        match SealedWalSegment::from_envelope_bytes(existing_bytes) {
            Ok(existing) => Err(ArchiveHookError::WormOverwriteRejected {
                segment_seq: segment.segment_seq,
                existing_sha256: existing.content_sha256,
                candidate_sha256: segment.content_sha256,
            }),
            Err(err) => Err(ArchiveHookError::IntegrityViolation {
                segment_seq: segment.segment_seq,
                detail: format!(
                    "existing immutable archive file `{name}` is corrupt and cannot be overwritten: {err}"
                ),
            }),
        }
    }

    /// Reads and verifies archived segment `segment_seq` from disk without
    /// creating any subdirectories.
    pub fn get(&self, segment_seq: u64) -> Result<SealedWalSegment, ArchiveHookError> {
        let scoped_name = self.file_name_for(segment_seq);
        let opened = if let Some(scope_dir) = self.open_scope_subdir_readonly()? {
            match scope_dir.open(&scoped_name) {
                Ok(file) => Some((scoped_name.clone(), file)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(ArchiveHookError::Io(err)),
            }
        } else {
            None
        };
        let (name, file) = match opened {
            Some(pair) => pair,
            None if self.is_default_scope() => {
                let legacy_name = legacy_segment_file_name(segment_seq);
                match self.dir.open(&legacy_name) {
                    Ok(file) => (legacy_name, file),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Err(ArchiveHookError::NotFound(segment_seq));
                    }
                    Err(err) => return Err(ArchiveHookError::Io(err)),
                }
            }
            None => return Err(ArchiveHookError::NotFound(segment_seq)),
        };
        let bytes = read_file_all(file.as_ref())?;
        let parsed = parse_and_verify_envelope(&bytes).map_err(|err| {
            ArchiveHookError::IntegrityViolation {
                segment_seq,
                detail: err.to_string(),
            }
        })?;
        if parsed.segment_seq != segment_seq {
            return Err(ArchiveHookError::IntegrityViolation {
                segment_seq,
                detail: format!(
                    "archive file `{name}` contains segment {} instead of {segment_seq}",
                    parsed.segment_seq
                ),
            });
        }
        self.check_cluster_scope(segment_seq, &parsed.seg_hdr)?;
        Ok(SealedWalSegment {
            segment_seq: parsed.segment_seq,
            first_lsn: parsed.first_lsn,
            last_lsn: parsed.last_lsn,
            content_sha256: parsed.content_sha256,
            bytes,
        })
    }

    /// Returns `true` if a file for `segment_seq` exists in the archive scope
    /// without creating any subdirectories.
    pub fn contains(&self, segment_seq: u64) -> Result<bool, ArchiveHookError> {
        let scoped_name = self.file_name_for(segment_seq);
        if let Some(scope_dir) = self.open_scope_subdir_readonly()?
            && scope_dir.exists(&scoped_name)?
        {
            return Ok(true);
        }
        if self.is_default_scope() {
            return Ok(self.dir.exists(&legacy_segment_file_name(segment_seq))?);
        }
        Ok(false)
    }

    /// Lists all archived segment sequence numbers in ascending order without
    /// creating any subdirectories.
    pub fn list_sequences(&self) -> Result<Vec<u64>, ArchiveHookError> {
        let scope_prefix = self.scope_dir_name();
        let mut seqs = Vec::new();
        if let Some(scope_dir) = self.open_scope_subdir_readonly()? {
            seqs.extend(
                scope_dir
                    .list()?
                    .into_iter()
                    .filter_map(|name| parse_scoped_worm_file_name(&name, &scope_prefix)),
            );
        }
        if self.is_default_scope() {
            seqs.extend(
                self.dir
                    .list()?
                    .into_iter()
                    .filter_map(|name| parse_worm_file_name(&name)),
            );
        }
        seqs.sort_unstable();
        seqs.dedup();
        Ok(seqs)
    }

    /// Reads and verifies every archived segment in ascending `segment_seq` order.
    pub fn all_segments(&self) -> Result<Vec<SealedWalSegment>, ArchiveHookError> {
        let seqs = self.list_sequences()?;
        let mut out = Vec::with_capacity(seqs.len());
        for seq in seqs {
            out.push(self.get(seq)?);
        }
        Ok(out)
    }

    /// Streams and verifies archived segments one file at a time from disk in
    /// ascending sequence order according to `spec`, keeping at most a single
    /// segment envelope in memory regardless of archive length.
    pub fn stream_replay<F>(
        &self,
        spec: &ArchiveReplaySpec,
        visit: F,
    ) -> Result<Option<Lsn>, ArchiveStreamError>
    where
        F: FnMut(u64, Lsn, u64, &[u8]) -> Result<(), ArchiveStreamError>,
    {
        let seqs = self.list_sequences()?;
        stream_archived_segments(
            seqs.into_iter()
                .map(|seq| self.get(seq).map_err(ArchiveStreamError::from)),
            spec,
            visit,
        )
    }

    fn create_temp_file(
        &self,
        segment_seq: u64,
    ) -> Result<(String, Box<dyn File>), ArchiveHookError> {
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let id = self.next_tmp_id.fetch_add(1, Ordering::Relaxed);
            let nonce = self
                .tmp_salt
                .wrapping_add(id.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let name = format!("tmp-{segment_seq:010}-{nonce:016x}.part");
            match self.dir.create(&name) {
                Ok(file) => return Ok((name, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(ArchiveHookError::Io(err)),
            }
        }
        Err(ArchiveHookError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted temporary file names in WORM archive directory",
        )))
    }
}

impl WalArchiveCallback for DirWormArchive {
    fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
        let parsed =
            segment
                .verify_and_parse()
                .map_err(|err| ArchiveHookError::IntegrityViolation {
                    segment_seq: segment.segment_seq,
                    detail: err.to_string(),
                })?;
        self.check_cluster_scope(segment.segment_seq, &parsed.seg_hdr)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let scope_name = self.scope_dir_name();
        let final_name = self.file_name_for(segment.segment_seq);

        if let Some(scope_dir) = self.open_scope_subdir_readonly()?
            && scope_dir.exists(&final_name)?
        {
            return self.compare_existing(scope_dir.as_ref(), &final_name, &segment);
        }
        if self.is_default_scope() {
            let legacy_name = legacy_segment_file_name(segment.segment_seq);
            if self.dir.exists(&legacy_name)? {
                return self.compare_existing(self.dir.as_ref(), &legacy_name, &segment);
            }
        }

        let scope_dir = match self.open_scope_subdir_readonly()? {
            Some(sub) => sub,
            None => {
                let sub = self.dir.subdir(&scope_name)?;
                self.dir.sync()?;
                sub
            }
        };

        let (tmp_name, mut file) = self.create_temp_file(segment.segment_seq)?;
        let write_outcome = file.write_at(0, &segment.bytes).and_then(|()| file.sync());
        drop(file);
        if let Err(err) = write_outcome {
            let _ = self.dir.remove(&tmp_name);
            return Err(ArchiveHookError::Io(err));
        }
        match self.dir.link_into(&tmp_name, &scope_name, &final_name) {
            Ok(()) => {
                scope_dir
                    .sync()
                    .and_then(|()| self.dir.remove(&tmp_name))
                    .and_then(|()| self.dir.sync())
                    .map_err(ArchiveHookError::Io)?;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let _ = self.dir.remove(&tmp_name);
                self.compare_existing(scope_dir.as_ref(), &final_name, &segment)
            }
            Err(err) => {
                let _ = self.dir.remove(&tmp_name);
                Err(ArchiveHookError::Io(err))
            }
        }
    }
}

/// Unified WORM archive sink supporting both in-memory and [`Dir`]-backed
/// storage with write-once immutability and verified readback.
pub enum WormArchiveSink {
    /// In-memory WORM archive backend.
    Memory(MemWormArchive),
    /// Directory-backed WORM archive backend (`StdDir` or `SimDisk`).
    Dir(DirWormArchive),
}

impl WormArchiveSink {
    /// Creates an in-memory WORM archive sink.
    pub fn in_memory() -> Self {
        Self::Memory(MemWormArchive::new())
    }

    /// Creates a [`Dir`]-backed WORM archive sink rooted at `dir`.
    pub fn open_dir(dir: Arc<dyn Dir>) -> Self {
        Self::Dir(DirWormArchive::open(dir))
    }

    /// Creates a [`Dir`]-backed WORM archive sink rooted at `dir` scoped to
    /// `(cluster_id, partition)`.
    pub fn open_dir_for_partition(
        dir: Arc<dyn Dir>,
        cluster_id: u64,
        partition: PartitionId,
    ) -> Self {
        Self::Dir(DirWormArchive::open_for_partition(
            dir, cluster_id, partition,
        ))
    }

    /// Reads and verifies archived segment `segment_seq`.
    pub fn get(&self, segment_seq: u64) -> Result<SealedWalSegment, ArchiveHookError> {
        match self {
            Self::Memory(mem) => mem.get(segment_seq),
            Self::Dir(dir) => dir.get(segment_seq),
        }
    }

    /// Returns `true` if `segment_seq` is present in this sink.
    pub fn contains(&self, segment_seq: u64) -> Result<bool, ArchiveHookError> {
        match self {
            Self::Memory(mem) => Ok(mem.contains(segment_seq)),
            Self::Dir(dir) => dir.contains(segment_seq),
        }
    }

    /// Lists all archived segment sequence numbers in ascending order.
    pub fn list_sequences(&self) -> Result<Vec<u64>, ArchiveHookError> {
        match self {
            Self::Memory(mem) => Ok(mem.list_sequences()),
            Self::Dir(dir) => dir.list_sequences(),
        }
    }

    /// Reads and verifies all archived segments in ascending `segment_seq` order.
    pub fn all_segments(&self) -> Result<Vec<SealedWalSegment>, ArchiveHookError> {
        match self {
            Self::Memory(mem) => mem.all_segments(),
            Self::Dir(dir) => dir.all_segments(),
        }
    }

    /// Streams and verifies archived segments one at a time in ascending
    /// sequence order according to `spec`, keeping memory bounded to a single
    /// segment regardless of archive length.
    pub fn stream_replay<F>(
        &self,
        spec: &ArchiveReplaySpec,
        visit: F,
    ) -> Result<Option<Lsn>, ArchiveStreamError>
    where
        F: FnMut(u64, Lsn, u64, &[u8]) -> Result<(), ArchiveStreamError>,
    {
        match self {
            Self::Memory(mem) => mem.stream_replay(spec, visit),
            Self::Dir(dir) => dir.stream_replay(spec, visit),
        }
    }
}

impl WalArchiveCallback for WormArchiveSink {
    fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
        match self {
            Self::Memory(mem) => mem.on_segment_sealed(segment),
            Self::Dir(dir) => dir.on_segment_sealed(segment),
        }
    }
}

/// A single verified WAL record extracted from a [`SealedWalSegment`] during
/// PITR or disaster-recovery replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedRecord {
    /// Segment sequence number that held this record.
    pub segment_seq: u64,
    /// Log sequence number assigned to this record.
    pub lsn: Lsn,
    /// View number recorded on the record's batch (`0` for standalone logs).
    pub view: u64,
    /// Original raw record payload bytes.
    pub payload: Vec<u8>,
}

/// Failure while validating or replaying archived [`SealedWalSegment`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveReplayError {
    /// Sealed segment envelope magic, length, CRC-32C, SHA-256, or metadata
    /// failed verification.
    InvalidEnvelope {
        /// Segment sequence number (or `0` when unreadable).
        segment_seq: u64,
        /// Human-readable description of the failure.
        detail: String,
    },
    /// Internal WAL segment header, batch seal, body CRC-32C, framing, or
    /// padding failed verification.
    CorruptSegment {
        /// Segment sequence number where corruption was detected.
        segment_seq: u64,
        /// Human-readable description of the corruption.
        detail: String,
    },
    /// Archived segments are out of order, duplicated, or missing a segment.
    SequenceGap {
        /// Expected next segment sequence number.
        expected: u64,
        /// Actual segment sequence number encountered.
        actual: u64,
    },
    /// LSN gap or overlap inside a segment or across a segment boundary.
    LsnDiscontinuity {
        /// Segment sequence number where the discontinuity occurred.
        segment_seq: u64,
        /// Expected LSN.
        expected: u64,
        /// Actual LSN found.
        actual: u64,
    },
    /// Hash-chain break between consecutive batches or across a segment boundary.
    ChainBreak {
        /// Segment sequence number where the chain broke.
        segment_seq: u64,
        /// Expected parent chain hash.
        expected: u64,
        /// Actual parent chain hash recorded.
        actual: u64,
    },
    /// Segments in the same archived log stream disagree on log format order,
    /// cluster identity, or log secret.
    MetadataMismatch {
        /// Segment sequence number where the mismatch was detected.
        segment_seq: u64,
        /// Human-readable description of the mismatch.
        detail: String,
    },
}

impl fmt::Display for ArchiveReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvelope {
                segment_seq,
                detail,
            } => write!(
                f,
                "invalid sealed WAL segment envelope for segment {segment_seq}: {detail}"
            ),
            Self::CorruptSegment {
                segment_seq,
                detail,
            } => write!(f, "corrupt archived WAL segment {segment_seq}: {detail}"),
            Self::SequenceGap { expected, actual } => write!(
                f,
                "archived WAL segment sequence gap: expected segment {expected}, found {actual}"
            ),
            Self::LsnDiscontinuity {
                segment_seq,
                expected,
                actual,
            } => write!(
                f,
                "LSN discontinuity in archived WAL segment {segment_seq}: expected LSN {expected}, found {actual}"
            ),
            Self::ChainBreak {
                segment_seq,
                expected,
                actual,
            } => write!(
                f,
                "chain hash break in archived WAL segment {segment_seq}: expected {expected:#018x}, found {actual:#018x}"
            ),
            Self::MetadataMismatch {
                segment_seq,
                detail,
            } => write!(
                f,
                "metadata mismatch in archived WAL segment {segment_seq}: {detail}"
            ),
        }
    }
}

impl std::error::Error for ArchiveReplayError {}

/// Expected identity and range bounds checked while replaying archived WAL
/// segments.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveReplaySpec {
    /// Expected cluster id recorded in chained segment headers (`Some(0)` for
    /// standalone logs, `None` when accepting any single consistent cluster id).
    pub expected_cluster_id: Option<u64>,
    /// Expected log secret recorded in keyed segment headers, if known.
    pub expected_secret: Option<LogSecret>,
    /// Expected starting LSN of the first replayed segment (defaults to `Lsn(1)`).
    pub start_lsn: Lsn,
    /// Optional expected sequence number of the first replayed segment.
    pub expected_first_segment_seq: Option<u64>,
    /// Optional expected `prev_chain_hash` on the first replayed chained segment.
    pub expected_prev_chain_hash: Option<u64>,
    /// Optional inclusive point-in-time recovery target LSN; replay returns an
    /// error when `target_lsn > Lsn::ZERO` and the archive ends below it.
    pub target_lsn: Option<Lsn>,
    /// Optional expected sequence number of the last segment in the archive.
    pub expected_last_segment_seq: Option<u64>,
}

impl Default for ArchiveReplaySpec {
    fn default() -> Self {
        Self {
            expected_cluster_id: None,
            expected_secret: None,
            start_lsn: Lsn(1),
            expected_first_segment_seq: None,
            expected_prev_chain_hash: None,
            target_lsn: None,
            expected_last_segment_seq: None,
        }
    }
}

impl ArchiveReplaySpec {
    /// Creates a replay specification expecting `expected_cluster_id` starting
    /// from `Lsn(1)`.
    pub fn new(expected_cluster_id: u64) -> Self {
        Self {
            expected_cluster_id: Some(expected_cluster_id),
            ..Self::default()
        }
    }

    /// Creates a replay specification for a standalone log (`cluster_id == 0`)
    /// starting from `Lsn(1)`.
    pub fn standalone() -> Self {
        Self::new(0)
    }

    /// Requires keyed segments in the archive to carry `secret`.
    pub fn with_expected_secret(mut self, secret: LogSecret) -> Self {
        self.expected_secret = Some(secret);
        self
    }

    /// Sets the expected first LSN of the first segment in the archive.
    pub fn with_start_lsn(mut self, start_lsn: Lsn) -> Self {
        self.start_lsn = start_lsn;
        self
    }

    /// Requires the first segment in the archive to carry `segment_seq`.
    pub fn with_expected_first_segment_seq(mut self, segment_seq: u64) -> Self {
        self.expected_first_segment_seq = Some(segment_seq);
        self
    }

    /// Requires the first chained segment in the archive to anchor at
    /// `prev_chain_hash`.
    pub fn with_expected_prev_chain_hash(mut self, prev_chain_hash: u64) -> Self {
        self.expected_prev_chain_hash = Some(prev_chain_hash);
        self
    }

    /// Sets an inclusive point-in-time recovery target LSN, failing if the
    /// archive ends before `target_lsn`.
    pub fn with_target_lsn(mut self, target_lsn: Lsn) -> Self {
        self.target_lsn = Some(target_lsn);
        self
    }

    /// Requires the archive stream to reach segment `segment_seq`.
    pub fn with_expected_last_segment_seq(mut self, segment_seq: u64) -> Self {
        self.expected_last_segment_seq = Some(segment_seq);
        self
    }
}

/// Error returned when streaming archived WAL segments from a WORM sink.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveStreamError {
    /// Underlying WORM archive read or envelope-lookup error.
    Hook(ArchiveHookError),
    /// WAL segment replay or continuity validation error.
    Replay(ArchiveReplayError),
}

impl fmt::Display for ArchiveStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hook(err) => fmt::Display::fmt(err, f),
            Self::Replay(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for ArchiveStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hook(err) => Some(err),
            Self::Replay(err) => Some(err),
        }
    }
}

impl From<ArchiveHookError> for ArchiveStreamError {
    fn from(err: ArchiveHookError) -> Self {
        Self::Hook(err)
    }
}

impl From<ArchiveReplayError> for ArchiveStreamError {
    fn from(err: ArchiveReplayError) -> Self {
        Self::Replay(err)
    }
}

impl From<io::Error> for ArchiveStreamError {
    fn from(err: io::Error) -> Self {
        Self::Hook(ArchiveHookError::Io(err))
    }
}

/// Validates every sealed segment's envelope checksums, SHA-256 digest, WAL
/// batch seals, body CRC-32C checksums, LSN continuity from `Lsn(1)`, and
/// cross-segment hash chain, returning every verified [`ArchivedRecord`] in
/// ascending LSN order.
pub fn replay_archived_segments(
    segments: &[SealedWalSegment],
) -> Result<Vec<ArchivedRecord>, ArchiveReplayError> {
    replay_archived_segments_with_spec(segments, &ArchiveReplaySpec::default())
}

/// Validates and replays archived segments from `Lsn(1)` up through
/// `target_lsn` (inclusive) for deterministic point-in-time recovery (PITR).
///
/// Every segment visited (including the full segment containing `target_lsn`)
/// is completely verified before records are returned, any records after
/// `target_lsn` are excluded, and an error is returned when `target_lsn` is not
/// reached.
pub fn replay_archived_segments_up_to(
    segments: &[SealedWalSegment],
    target_lsn: Lsn,
) -> Result<Vec<ArchivedRecord>, ArchiveReplayError> {
    if target_lsn == Lsn::ZERO {
        return Ok(Vec::new());
    }
    let spec = ArchiveReplaySpec::default().with_target_lsn(target_lsn);
    replay_archived_segments_with_spec(segments, &spec)
}

/// Validates and replays `segments` against `spec`, returning all verified
/// [`ArchivedRecord`]s in ascending LSN order.
pub fn replay_archived_segments_with_spec(
    segments: &[SealedWalSegment],
    spec: &ArchiveReplaySpec,
) -> Result<Vec<ArchivedRecord>, ArchiveReplayError> {
    let mut out = Vec::new();
    stream_archived_segments(
        segments.iter().cloned().map(Ok::<_, ArchiveReplayError>),
        spec,
        |segment_seq, lsn, view, payload| {
            out.push(ArchivedRecord {
                segment_seq,
                lsn,
                view,
                payload: payload.to_vec(),
            });
            Ok(())
        },
    )?;
    Ok(out)
}

/// Streams and validates archived segments one item at a time against `spec`,
/// invoking `visit(segment_seq, lsn, view, payload)` for each verified record
/// and returning the highest replayed [`Lsn`] (or `None` when no records were
/// replayed).
///
/// Each segment is verified end-to-end before any of its records are passed to
/// `visit`, and dropped before advancing the iterator so memory remains bounded
/// to a single segment.
pub fn stream_archived_segments<I, E, F>(
    segments: I,
    spec: &ArchiveReplaySpec,
    mut visit: F,
) -> Result<Option<Lsn>, E>
where
    I: IntoIterator<Item = Result<SealedWalSegment, E>>,
    E: From<ArchiveReplayError>,
    F: FnMut(u64, Lsn, u64, &[u8]) -> Result<(), E>,
{
    if spec.target_lsn == Some(Lsn::ZERO) {
        return Ok(None);
    }
    if spec.start_lsn == Lsn::ZERO {
        return Err(ArchiveReplayError::LsnDiscontinuity {
            segment_seq: 0,
            expected: 1,
            actual: 0,
        }
        .into());
    }

    let mut prev_seq: Option<u64> = None;
    let mut prev_last_lsn: Option<u64> = None;
    let mut prev_chain: Option<(Format, u64)> = None;
    let mut prev_cluster_id: Option<u64> = None;
    let mut prev_secret: Option<LogSecret> = None;
    let mut first_lsn_mismatch: Option<(u64, u64)> = None;
    let mut last_emitted: Option<Lsn> = None;

    for item in segments {
        let segment = item?;
        let parsed = segment.verify_and_parse().map_err(E::from)?;
        let seg_hdr = parsed.seg_hdr;
        let raw = parsed.payload;

        if let Some(prev) = prev_seq {
            let expected = prev.checked_add(1).ok_or_else(|| {
                E::from(ArchiveReplayError::SequenceGap {
                    expected: u64::MAX,
                    actual: segment.segment_seq,
                })
            })?;
            if segment.segment_seq != expected {
                return Err(ArchiveReplayError::SequenceGap {
                    expected,
                    actual: segment.segment_seq,
                }
                .into());
            }
        } else {
            if let Some(expected_seq) = spec.expected_first_segment_seq
                && segment.segment_seq != expected_seq
            {
                return Err(ArchiveReplayError::SequenceGap {
                    expected: expected_seq,
                    actual: segment.segment_seq,
                }
                .into());
            }
            if segment.first_lsn != spec.start_lsn.0 {
                first_lsn_mismatch = Some((segment.segment_seq, segment.first_lsn));
            }
            if seg_hdr.format.chained()
                && let Some(expected_prev_hash) = spec.expected_prev_chain_hash
                && seg_hdr.prev_chain_hash != expected_prev_hash
            {
                return Err(ArchiveReplayError::ChainBreak {
                    segment_seq: segment.segment_seq,
                    expected: expected_prev_hash,
                    actual: seg_hdr.prev_chain_hash,
                }
                .into());
            }
        }

        if let Some(prev_last) = prev_last_lsn {
            let expected = prev_last.checked_add(1).ok_or_else(|| {
                E::from(ArchiveReplayError::LsnDiscontinuity {
                    segment_seq: segment.segment_seq,
                    expected: u64::MAX,
                    actual: segment.first_lsn,
                })
            })?;
            if segment.first_lsn != expected {
                return Err(ArchiveReplayError::LsnDiscontinuity {
                    segment_seq: segment.segment_seq,
                    expected,
                    actual: segment.first_lsn,
                }
                .into());
            }
        }
        if let Some((prev_fmt, prev_end_chain)) = prev_chain {
            if seg_hdr.format < prev_fmt {
                return Err(ArchiveReplayError::MetadataMismatch {
                    segment_seq: segment.segment_seq,
                    detail: format!(
                        "segment format {} regressed after format {}",
                        seg_hdr.format.number(),
                        prev_fmt.number()
                    ),
                }
                .into());
            }
            if prev_fmt.chained() && seg_hdr.format.chained() {
                if seg_hdr.prev_chain_hash != prev_end_chain {
                    return Err(ArchiveReplayError::ChainBreak {
                        segment_seq: segment.segment_seq,
                        expected: prev_end_chain,
                        actual: seg_hdr.prev_chain_hash,
                    }
                    .into());
                }
            } else if !prev_fmt.chained() && seg_hdr.prev_chain_hash != 0 {
                return Err(ArchiveReplayError::ChainBreak {
                    segment_seq: segment.segment_seq,
                    expected: 0,
                    actual: seg_hdr.prev_chain_hash,
                }
                .into());
            }
        }
        if let Some(expected_cluster) = spec.expected_cluster_id
            && (seg_hdr.format.chained() || expected_cluster != 0)
            && seg_hdr.cluster_id != expected_cluster
        {
            return Err(ArchiveReplayError::MetadataMismatch {
                segment_seq: segment.segment_seq,
                detail: format!(
                    "cluster id {} differs from expected cluster id {expected_cluster}",
                    seg_hdr.cluster_id
                ),
            }
            .into());
        }
        if seg_hdr.format.chained() {
            if seg_hdr.first == Lsn(1) && seg_hdr.prev_chain_hash != 0 {
                return Err(ArchiveReplayError::ChainBreak {
                    segment_seq: segment.segment_seq,
                    expected: 0,
                    actual: seg_hdr.prev_chain_hash,
                }
                .into());
            }
            match prev_cluster_id {
                None => prev_cluster_id = Some(seg_hdr.cluster_id),
                Some(expected) if expected != seg_hdr.cluster_id => {
                    return Err(ArchiveReplayError::MetadataMismatch {
                        segment_seq: segment.segment_seq,
                        detail: format!(
                            "cluster id {} differs from earlier segment cluster id {expected}",
                            seg_hdr.cluster_id
                        ),
                    }
                    .into());
                }
                Some(_) => {}
            }
        }
        if let Some(expected_secret) = spec.expected_secret
            && ((seg_hdr.format.keyed() && seg_hdr.secret != expected_secret)
                || (!seg_hdr.format.keyed() && expected_secret != LogSecret::PUBLIC))
        {
            return Err(ArchiveReplayError::MetadataMismatch {
                segment_seq: segment.segment_seq,
                detail: "log secret differs from expected log secret".to_string(),
            }
            .into());
        }
        if seg_hdr.format.keyed() {
            match prev_secret {
                None => prev_secret = Some(seg_hdr.secret),
                Some(expected) if expected != seg_hdr.secret => {
                    return Err(ArchiveReplayError::MetadataMismatch {
                        segment_seq: segment.segment_seq,
                        detail: "log secret differs from earlier archived segment".to_string(),
                    }
                    .into());
                }
                Some(_) => {}
            }
        }

        let seal = Seal::of_segment(seg_hdr.format, seg_hdr.kind, seg_hdr.secret, seg_hdr.seq);
        let hdr_len = seg_hdr.format.frame_header();
        let mut offset = SEG_HEADER;
        let mut next_lsn = seg_hdr.first;
        let mut expected_chain = seg_hdr.prev_chain_hash;
        let mut batches_seen = 0u64;

        // Pass 1: fully verify every batch in the segment before emitting any
        // record to `visit`.
        while offset < raw.len() {
            let hdr_end = offset
                .checked_add(hdr_len)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| {
                    E::from(ArchiveReplayError::CorruptSegment {
                        segment_seq: segment.segment_seq,
                        detail: format!("truncated batch header at offset {offset}"),
                    })
                })?;
            match peek_frame(&raw[offset..hdr_end], seal) {
                Peek::Header(hdr) => {
                    if hdr.first != next_lsn {
                        return Err(ArchiveReplayError::LsnDiscontinuity {
                            segment_seq: segment.segment_seq,
                            expected: next_lsn.0,
                            actual: hdr.first.0,
                        }
                        .into());
                    }
                    if seg_hdr.format.chained() && hdr.parent != expected_chain {
                        return Err(ArchiveReplayError::ChainBreak {
                            segment_seq: segment.segment_seq,
                            expected: expected_chain,
                            actual: hdr.parent,
                        }
                        .into());
                    }
                    let body_end = hdr_end
                        .checked_add(hdr.body_len as usize)
                        .filter(|&e| e <= raw.len())
                        .ok_or_else(|| {
                            E::from(ArchiveReplayError::CorruptSegment {
                                segment_seq: segment.segment_seq,
                                detail: format!(
                                    "batch body runs past sealed end at offset {offset}"
                                ),
                            })
                        })?;
                    let frame_end = body_end
                        .checked_add(hdr.pad as usize)
                        .filter(|&e| e <= raw.len())
                        .ok_or_else(|| {
                            E::from(ArchiveReplayError::CorruptSegment {
                                segment_seq: segment.segment_seq,
                                detail: format!(
                                    "batch padding runs past sealed end at offset {offset}"
                                ),
                            })
                        })?;
                    let body = &raw[hdr_end..body_end];
                    if crc32c(body) != hdr.body_crc {
                        return Err(ArchiveReplayError::CorruptSegment {
                            segment_seq: segment.segment_seq,
                            detail: format!("batch body CRC-32C mismatch at LSN {}", hdr.first),
                        }
                        .into());
                    }
                    if !check_body(body, hdr.count) {
                        return Err(ArchiveReplayError::CorruptSegment {
                            segment_seq: segment.segment_seq,
                            detail: format!(
                                "batch body is not {} framed records at LSN {}",
                                hdr.count, hdr.first
                            ),
                        }
                        .into());
                    }
                    if raw[body_end..frame_end].iter().any(|&b| b != 0) {
                        return Err(ArchiveReplayError::CorruptSegment {
                            segment_seq: segment.segment_seq,
                            detail: format!("non-zero batch padding at LSN {}", hdr.first),
                        }
                        .into());
                    }
                    let next_after =
                        hdr.first
                            .0
                            .checked_add(u64::from(hdr.count))
                            .ok_or_else(|| {
                                E::from(ArchiveReplayError::CorruptSegment {
                                    segment_seq: segment.segment_seq,
                                    detail: format!("batch LSN overflow at {}", hdr.first),
                                })
                            })?;
                    let batch_hash = if seg_hdr.format.chained() {
                        batch_chain_hash(hdr.parent, hdr.view, hdr.first.0, hdr.count, hdr.body_crc)
                    } else {
                        0
                    };
                    next_lsn = Lsn(next_after);
                    expected_chain = batch_hash;
                    offset = frame_end;
                    batches_seen += 1;
                }
                Peek::End => {
                    return Err(ArchiveReplayError::CorruptSegment {
                        segment_seq: segment.segment_seq,
                        detail: format!(
                            "unexpected zero batch slot before sealed end at offset {offset}"
                        ),
                    }
                    .into());
                }
                Peek::Bad(why) | Peek::Wrong(why) => {
                    return Err(ArchiveReplayError::CorruptSegment {
                        segment_seq: segment.segment_seq,
                        detail: format!("{why} at offset {offset}"),
                    }
                    .into());
                }
            }
        }

        if batches_seen == 0 {
            return Err(ArchiveReplayError::CorruptSegment {
                segment_seq: segment.segment_seq,
                detail: "sealed segment contains no durable batches".to_string(),
            }
            .into());
        }
        let actual_last = next_lsn.0.saturating_sub(1);
        if actual_last != segment.last_lsn {
            return Err(ArchiveReplayError::LsnDiscontinuity {
                segment_seq: segment.segment_seq,
                expected: segment.last_lsn,
                actual: actual_last,
            }
            .into());
        }

        // Pass 2: emit verified records when no leading-segment mismatch is pending.
        if first_lsn_mismatch.is_none() {
            let mut emit_offset = SEG_HEADER;
            while emit_offset < raw.len() {
                let hdr_end = emit_offset + hdr_len;
                let Peek::Header(hdr) = peek_frame(&raw[emit_offset..hdr_end], seal) else {
                    unreachable!("batch headers were verified in pass 1");
                };
                let body_end = hdr_end + hdr.body_len as usize;
                let frame_end = body_end + hdr.pad as usize;
                let body = &raw[hdr_end..body_end];
                records_of::<E>(body, hdr.first, |lsn, payload| {
                    if spec.target_lsn.is_none_or(|limit| lsn <= limit) {
                        visit(segment.segment_seq, lsn, hdr.view, payload)?;
                        last_emitted = Some(lsn);
                    }
                    Ok(true)
                })?;
                emit_offset = frame_end;
            }
        }

        prev_seq = Some(segment.segment_seq);
        prev_last_lsn = Some(segment.last_lsn);
        prev_chain = Some((seg_hdr.format, expected_chain));

        if first_lsn_mismatch.is_none()
            && spec.expected_last_segment_seq.is_none()
            && spec
                .target_lsn
                .is_some_and(|limit| segment.last_lsn >= limit.0)
        {
            break;
        }
    }

    if let Some((segment_seq, actual)) = first_lsn_mismatch {
        return Err(ArchiveReplayError::LsnDiscontinuity {
            segment_seq,
            expected: spec.start_lsn.0,
            actual,
        }
        .into());
    }
    if let Some(expected_last_seq) = spec.expected_last_segment_seq
        && prev_seq != Some(expected_last_seq)
    {
        return Err(ArchiveReplayError::SequenceGap {
            expected: expected_last_seq,
            actual: prev_seq.unwrap_or(0),
        }
        .into());
    }
    if let Some(limit) = spec.target_lsn
        && (limit < spec.start_lsn || prev_last_lsn.is_none_or(|last| last < limit.0))
    {
        return Err(ArchiveReplayError::LsnDiscontinuity {
            segment_seq: prev_seq.unwrap_or(0),
            expected: limit.0,
            actual: prev_last_lsn.unwrap_or(0),
        }
        .into());
    }

    Ok(last_emitted)
}

/// Restores a standalone WAL directory from verified archived segments in
/// `sink` according to `spec`, writing intact segment files (and truncating the
/// final segment cleanly at `spec.target_lsn` when specified) so
/// [`crate::Wal::open`] recovers the exact point-in-time log state.
///
/// When `sink` holds no segments and `spec.start_lsn > Lsn(1)` (for example,
/// restoring from a base snapshot at `spec.start_lsn.0 - 1` with zero
/// post-snapshot WAL segments), writes a clean initial header-only segment
/// anchored at `spec.start_lsn` of size `empty_segment_size`.
pub fn restore_wal_dir_from_archive(
    log_dir: Arc<dyn Dir>,
    sink: &WormArchiveSink,
    spec: &ArchiveReplaySpec,
    empty_segment_size: u64,
) -> Result<Option<Lsn>, ArchiveStreamError> {
    if !log_dir.list()?.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "target WAL directory is not empty",
        )
        .into());
    }
    if empty_segment_size < (SEG_HEADER + FRAME_HEADER) as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty_segment_size is smaller than a WAL segment header plus one frame header",
        )
        .into());
    }

    let seqs = sink.list_sequences()?;
    if seqs.is_empty() {
        if let Some(target) = spec.target_lsn {
            if target == Lsn::ZERO {
                return Ok(None);
            }
            if spec.start_lsn != target.next() {
                return Err(ArchiveReplayError::LsnDiscontinuity {
                    segment_seq: 0,
                    expected: target.0,
                    actual: spec.start_lsn.0.saturating_sub(1),
                }
                .into());
            }
        }
        if spec.start_lsn > Lsn(1) {
            let seg_name = segment_name(1);
            wait_pending(log_dir.begin_prepare(&seg_name, empty_segment_size))?;
            let mut file = log_dir.open(&seg_name)?;
            let mut head = Vec::with_capacity(SEG_HEADER);
            SegHeader {
                format: Format::WRITTEN,
                seq: 1,
                first: spec.start_lsn,
                size: empty_segment_size,
                cluster_id: spec.expected_cluster_id.unwrap_or(0),
                prev_chain_hash: spec.expected_prev_chain_hash.unwrap_or(0),
                secret: spec.expected_secret.unwrap_or_else(|| LogSecret::new(1)),
                kind: SegKind::Fresh,
            }
            .encode(&mut head);
            file.write_at(0, &head)?;
            file.sync()?;
            drop(file);
            log_dir.sync()?;
            return Ok(Some(Lsn(spec.start_lsn.0 - 1)));
        }
        return Ok(None);
    }

    let Some(last_lsn) = sink.stream_replay(spec, |_, _, _, _| Ok(()))? else {
        return Ok(None);
    };

    let mut last_archived: Option<ArchivedMark> = None;
    for seq in seqs {
        let segment = sink.get(seq)?;
        if let Some(target) = spec.target_lsn
            && segment.first_lsn > target.0
        {
            break;
        }
        let parsed = segment.verify_and_parse()?;
        let seg_hdr = parsed.seg_hdr;
        let raw = parsed.payload;
        let seg_name = segment_name(segment.segment_seq);
        wait_pending(log_dir.begin_prepare(&seg_name, seg_hdr.size))?;
        let mut file = log_dir.open(&seg_name)?;

        if let Some(target) = spec.target_lsn
            && target.0 < segment.last_lsn
        {
            let align = unit_of(&*file)?;
            let secret = if seg_hdr.format.keyed() {
                seg_hdr.secret
            } else {
                LogSecret::new(1)
            };
            let mut buf = Vec::with_capacity(raw.len());
            SegHeader {
                format: Format::WRITTEN,
                seq: seg_hdr.seq,
                first: seg_hdr.first,
                size: seg_hdr.size,
                cluster_id: seg_hdr.cluster_id,
                prev_chain_hash: seg_hdr.prev_chain_hash,
                secret,
                kind: SegKind::Fresh,
            }
            .encode(&mut buf);
            let dst_seal = Seal::of_segment(Format::WRITTEN, SegKind::Fresh, secret, seg_hdr.seq);
            let src_seal =
                Seal::of_segment(seg_hdr.format, seg_hdr.kind, seg_hdr.secret, seg_hdr.seq);
            let src_hdr_len = seg_hdr.format.frame_header();
            let mut chain = seg_hdr.prev_chain_hash;
            let mut off = SEG_HEADER;
            while off < raw.len() {
                let hdr_end = off + src_hdr_len;
                let Peek::Header(hdr) = peek_frame(&raw[off..hdr_end], src_seal) else {
                    unreachable!("archived segment batches were verified before restore");
                };
                let body_end = hdr_end + hdr.body_len as usize;
                let frame_end = body_end + hdr.pad as usize;
                if hdr.first > target {
                    break;
                }
                let mut records = zr_core::Records::new();
                let mut batch_first = None;
                records_of::<ArchiveStreamError>(
                    &raw[hdr_end..body_end],
                    hdr.first,
                    |lsn, payload| {
                        if lsn <= target {
                            batch_first.get_or_insert(lsn);
                            records.push(payload);
                        }
                        Ok(true)
                    },
                )?;
                if let Some(first) = batch_first {
                    let body_len: usize = records.iter().map(|r| 4 + r.len()).sum();
                    let unpadded_end = buf.len() as u64 + FRAME_HEADER as u64 + body_len as u64;
                    let pad = padding(unpadded_end, align, seg_hdr.size) as usize;
                    chain = encode_frame(&mut buf, dst_seal, first, hdr.view, chain, &records, pad);
                }
                off = frame_end;
            }
            file.write_at(0, &buf)?;
            file.sync()?;
            last_archived = Some(ArchivedMark {
                seq: seg_hdr.seq,
                last: target,
            });
            break;
        } else {
            file.write_at(0, raw)?;
            file.sync()?;
            last_archived = Some(ArchivedMark {
                seq: segment.segment_seq,
                last: Lsn(segment.last_lsn),
            });
        }
    }

    if let Some(mark) = last_archived {
        write_archived_mark(&*log_dir, mark)?;
    }
    log_dir.sync()?;
    Ok(Some(last_lsn))
}

struct ParsedEnvelope<'a> {
    segment_seq: u64,
    first_lsn: u64,
    last_lsn: u64,
    content_sha256: [u8; 32],
    payload_crc32c: u32,
    seg_hdr: SegHeader,
    payload: &'a [u8],
}

fn parse_and_verify_envelope(bytes: &[u8]) -> Result<ParsedEnvelope<'_>, ArchiveReplayError> {
    let min_len = SEALED_ENVELOPE_HEADER_LEN + SEALED_ENVELOPE_TRAILER_LEN;
    if bytes.len() < min_len {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq: 0,
            detail: format!(
                "envelope is {} bytes, shorter than minimum {min_len} bytes",
                bytes.len()
            ),
        });
    }
    if bytes[0..8] != ENVELOPE_MAGIC {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq: 0,
            detail: "invalid sealed WAL segment envelope magic or version".to_string(),
        });
    }
    let segment_seq = u64_be(bytes, 8);
    let expected_hdr_crc = u32_be(bytes, 76);
    let actual_hdr_crc = crc32c(&bytes[0..76]);
    if actual_hdr_crc != expected_hdr_crc {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!(
                "envelope header CRC-32C mismatch: expected {expected_hdr_crc:#010x}, computed {actual_hdr_crc:#010x}"
            ),
        });
    }
    let first_lsn = u64_be(bytes, 16);
    let last_lsn = u64_be(bytes, 24);
    let payload_len = u64_be(bytes, 32);
    let mut content_sha256 = [0u8; 32];
    content_sha256.copy_from_slice(&bytes[40..72]);
    let payload_crc32c = u32_be(bytes, 72);

    if first_lsn == 0 || first_lsn > last_lsn {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!("invalid LSN span {first_lsn}..={last_lsn}"),
        });
    }
    let expected_payload_len = (bytes.len() - min_len) as u64;
    if payload_len != expected_payload_len {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!(
                "envelope payload_len {payload_len} does not match actual payload length {expected_payload_len}"
            ),
        });
    }
    let trailer_start = SEALED_ENVELOPE_HEADER_LEN + payload_len as usize;
    if bytes[trailer_start..trailer_start + 4] != TRAILER_MAGIC {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: "invalid sealed WAL segment trailer magic".to_string(),
        });
    }
    let expected_env_crc = u32_be(bytes, trailer_start + 4);
    let actual_env_crc = crc32c(&bytes[0..trailer_start + 4]);
    if actual_env_crc != expected_env_crc {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!(
                "envelope trailer CRC-32C mismatch: expected {expected_env_crc:#010x}, computed {actual_env_crc:#010x}"
            ),
        });
    }

    let payload = &bytes[SEALED_ENVELOPE_HEADER_LEN..trailer_start];
    let actual_payload_crc = crc32c(payload);
    if actual_payload_crc != payload_crc32c {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!(
                "payload CRC-32C mismatch: expected {payload_crc32c:#010x}, computed {actual_payload_crc:#010x}"
            ),
        });
    }
    let actual_sha256: [u8; 32] = Sha256::digest(payload).into();
    if actual_sha256 != content_sha256 {
        return Err(ArchiveReplayError::InvalidEnvelope {
            segment_seq,
            detail: format!(
                "payload SHA-256 mismatch: expected {}, computed {}",
                hex_32(&content_sha256),
                hex_32(&actual_sha256)
            ),
        });
    }
    if payload.len() < SEG_HEADER {
        return Err(ArchiveReplayError::CorruptSegment {
            segment_seq,
            detail: format!(
                "wrapped WAL segment is {} bytes, shorter than {SEG_HEADER}-byte header",
                payload.len()
            ),
        });
    }
    let Some(seg_hdr) = SegHeader::decode(&payload[..SEG_HEADER]) else {
        return Err(ArchiveReplayError::CorruptSegment {
            segment_seq,
            detail: "wrapped WAL segment header failed decoding or CRC-32C check".to_string(),
        });
    };
    if seg_hdr.seq != segment_seq {
        return Err(ArchiveReplayError::CorruptSegment {
            segment_seq,
            detail: format!(
                "wrapped WAL segment header sequence {} does not match envelope {segment_seq}",
                seg_hdr.seq
            ),
        });
    }
    if seg_hdr.first.0 != first_lsn {
        return Err(ArchiveReplayError::LsnDiscontinuity {
            segment_seq,
            expected: first_lsn,
            actual: seg_hdr.first.0,
        });
    }
    if (payload.len() as u64) > seg_hdr.size {
        return Err(ArchiveReplayError::CorruptSegment {
            segment_seq,
            detail: format!(
                "wrapped WAL segment length {} exceeds declared header size {}",
                payload.len(),
                seg_hdr.size
            ),
        });
    }

    Ok(ParsedEnvelope {
        segment_seq,
        first_lsn,
        last_lsn,
        content_sha256,
        payload_crc32c,
        seg_hdr,
        payload,
    })
}

fn instance_tmp_salt() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.finish()
}

fn legacy_segment_file_name(segment_seq: u64) -> String {
    format!("{segment_seq:010}.wseg")
}

fn parse_worm_file_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".wseg")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn parse_scoped_worm_file_name(name: &str, scope_prefix: &str) -> Option<u64> {
    let rest = name.strip_prefix(scope_prefix)?.strip_prefix('-')?;
    parse_worm_file_name(rest)
}

fn read_file_all(file: &dyn File) -> io::Result<Vec<u8>> {
    let len = usize::try_from(file.len()?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "archived segment file exceeds addressable memory",
        )
    })?;
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = file.read_at(done as u64, &mut out[done..])?;
        if n == 0 {
            out.truncate(done);
            break;
        }
        done += n;
    }
    Ok(out)
}

fn u32_be(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn u64_be(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Wal, WalConfig};
    use zr_core::{Log, Records};
    use zr_io::{SimClock, SimDisk};

    fn append_sync(wal: &mut Wal, clock: &SimClock, payloads: &[&[u8]]) -> Lsn {
        let mut records = Records::new();
        for payload in payloads {
            records.push(payload);
        }
        wal.begin_append(&records).unwrap();
        loop {
            if let Some(res) = wal.poll_append() {
                return res.unwrap();
            }
            clock.advance(25_000);
        }
    }

    #[test]
    fn rotation_invokes_worm_archive_and_replays_exact_records() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(41, clock.clone());
        let sink = Arc::new(WormArchiveSink::open_dir(disk.dir("worm")));
        let mut wal = Wal::open_with_secret(
            disk.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            LogSecret::new(0x0102_0304_0506_0708),
        )
        .unwrap()
        .with_archive_callback(sink.clone());

        let mut expected = Vec::new();
        for i in 0u32..24 {
            let payload = vec![(i % 251) as u8; 500];
            let lsn = append_sync(&mut wal, &clock, &[payload.as_slice()]);
            expected.push((lsn, payload));
        }
        assert!(wal.segments() >= 3);
        let tail = wal.archive_active_segment().unwrap();
        assert!(tail.is_some());

        let archived = sink.all_segments().unwrap();
        assert_eq!(archived.len(), wal.segments());

        let replayed = replay_archived_segments(&archived).unwrap();
        assert_eq!(replayed.len(), expected.len());
        for (rec, (lsn, payload)) in replayed.iter().zip(expected.iter()) {
            assert_eq!(rec.lsn, *lsn);
            assert_eq!(rec.payload, *payload);
        }

        // Point-in-time recovery up to LSN 10.
        let pitr = replay_archived_segments_up_to(&archived, Lsn(10)).unwrap();
        assert_eq!(pitr.len(), 10);
        assert_eq!(pitr.last().unwrap().lsn, Lsn(10));
    }

    #[test]
    fn worm_sink_allows_identical_retry_and_rejects_overwrite_or_tamper() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(42, clock.clone());
        let sink_a = Arc::new(WormArchiveSink::in_memory());
        let mut wal_a = Wal::open(
            disk.dir("wal_a"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
        )
        .unwrap()
        .with_archive_callback(sink_a.clone());
        append_sync(&mut wal_a, &clock, &[&[0xaa; 600]]);
        let seg_a = wal_a.seal_active_segment().unwrap().unwrap();

        // First write succeeds; byte-identical retry succeeds idempotently.
        sink_a.on_segment_sealed(seg_a.clone()).unwrap();
        sink_a.on_segment_sealed(seg_a.clone()).unwrap();

        // Different segment with same sequence number must be rejected.
        let mut wal_b = Wal::open(
            disk.dir("wal_b"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
        )
        .unwrap();
        append_sync(&mut wal_b, &clock, &[&[0xbb; 600]]);
        let seg_b = wal_b.seal_active_segment().unwrap().unwrap();
        assert_eq!(seg_a.segment_seq, seg_b.segment_seq);
        assert!(matches!(
            sink_a.on_segment_sealed(seg_b),
            Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. })
        ));

        // Tampered envelope bytes must be rejected by verify and replay.
        let mut tampered = seg_a;
        let last_idx = tampered.bytes.len() - 10;
        tampered.bytes[last_idx] ^= 0x01;
        assert!(matches!(
            tampered.verify(),
            Err(ArchiveReplayError::InvalidEnvelope { segment_seq: 1, .. })
        ));
        assert!(matches!(
            replay_archived_segments(&[tampered]),
            Err(ArchiveReplayError::InvalidEnvelope { segment_seq: 1, .. })
        ));
    }

    #[test]
    fn power_cut_during_roll_before_next_segment_durability_or_after_callback_replays_cleanly() {
        use std::sync::atomic::AtomicBool;
        use zr_io::Faults;

        // (a1) Power cut while segment S+1's first write is in flight (not yet durable):
        // the archive callback must not have fired yet, so after restart a smaller batch
        // fitting into S appends to S and rolls cleanly to DirWormArchive.
        let clock = SimClock::new(0);
        let wal_disk = SimDisk::new(43, clock.clone());
        wal_disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        wal_disk.set_write_unit(1);
        let worm_disk = SimDisk::new(44, clock.clone());
        let dir_worm = Arc::new(DirWormArchive::open(worm_disk.dir("worm")));
        let secret = LogSecret::new(0x1111_2222_3333_4444);
        let cfg = WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        };

        let mut wal = Wal::open_with_secret(wal_disk.dir("wal"), cfg.clone(), secret)
            .unwrap()
            .with_archive_callback(dir_worm.clone());

        let mut acknowledged: Vec<(Lsn, Vec<u8>)> = Vec::new();
        for i in 0u8..3 {
            let payload = vec![0x20 + i; 1100];
            let lsn = append_sync(&mut wal, &clock, &[&payload]);
            acknowledged.push((lsn, payload));
        }
        assert_eq!(wal.segments(), 1);
        assert!(dir_worm.list_sequences().unwrap().is_empty());

        // Make spare segment 2 ready, then begin a 1100-byte append that rolls to
        // segment 2 without advancing the clock so segment 2's write_sync is still
        // in flight when power is cut.
        clock.advance(5_000_000);
        let mut rolling_rec = Records::new();
        rolling_rec.push(&[0x99; 1100]);
        wal.begin_append(&rolling_rec).unwrap();
        assert!(
            dir_worm.list_sequences().unwrap().is_empty(),
            "segment 1 must not be archived before segment 2's first write is durable"
        );

        drop(wal);
        wal_disk.crash();

        // Reopen with the same DirWormArchive, append a small batch that fits in
        // segment 1, then fill segment 1 and roll past segment 2.
        let mut wal = Wal::open_with_secret(wal_disk.dir("wal"), cfg.clone(), secret)
            .unwrap()
            .with_archive_callback(dir_worm.clone());
        assert_eq!(wal.segments(), 1);

        let small = vec![0x77; 120];
        let small_lsn = append_sync(&mut wal, &clock, &[&small]);
        acknowledged.push((small_lsn, small));
        assert_eq!(wal.segments(), 1);

        for i in 0u8..6 {
            let payload = vec![0x40 + i; 900];
            let lsn = append_sync(&mut wal, &clock, &[&payload]);
            acknowledged.push((lsn, payload));
        }
        assert!(wal.segments() >= 2);
        wal.archive_active_segment().unwrap();

        let replayed = replay_archived_segments(&dir_worm.all_segments().unwrap()).unwrap();
        assert_eq!(replayed.len(), acknowledged.len());
        for (rec, (lsn, payload)) in replayed.iter().zip(acknowledged.iter()) {
            assert_eq!(rec.lsn, *lsn);
            assert_eq!(rec.payload, *payload);
        }

        // (a2) Power cut immediately after the archive callback stores segment 1:
        // because segment 2's first write is already durable before the callback
        // runs, reopening recovers segment 2 and never appends to segment 1 again.
        struct CrashAfterFirstSeal {
            inner: Arc<DirWormArchive>,
            wal_disk: Arc<SimDisk>,
            crashed: AtomicBool,
        }

        impl WalArchiveCallback for CrashAfterFirstSeal {
            fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
                self.inner.on_segment_sealed(segment)?;
                if !self.crashed.swap(true, Ordering::SeqCst) {
                    self.wal_disk.crash();
                }
                Ok(())
            }
        }

        let clock2 = SimClock::new(0);
        let wal_disk2 = Arc::new(SimDisk::new(45, clock2.clone()));
        wal_disk2.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        wal_disk2.set_write_unit(1);
        let worm_disk2 = SimDisk::new(46, clock2.clone());
        let dir_worm2 = Arc::new(DirWormArchive::open(worm_disk2.dir("worm")));
        let wrapper = Arc::new(CrashAfterFirstSeal {
            inner: dir_worm2.clone(),
            wal_disk: wal_disk2.clone(),
            crashed: AtomicBool::new(false),
        });

        let mut wal2 = Wal::open_with_secret(wal_disk2.dir("wal"), cfg.clone(), secret)
            .unwrap()
            .with_archive_callback(wrapper.clone());
        let mut durable2: Vec<(Lsn, Vec<u8>)> = Vec::new();
        for i in 0u8..4 {
            let payload = vec![0x50 + i; 1100];
            let lsn = append_sync(&mut wal2, &clock2, &[&payload]);
            durable2.push((lsn, payload));
        }
        wal2.flush_archive().unwrap();
        assert!(wrapper.crashed.load(Ordering::SeqCst));
        assert_eq!(dir_worm2.list_sequences().unwrap(), vec![1]);
        drop(wal2);

        let mut wal2 = Wal::open_with_secret(wal_disk2.dir("wal"), cfg, secret)
            .unwrap()
            .with_archive_callback(dir_worm2.clone());
        let small2 = vec![0x66; 100];
        let lsn = append_sync(&mut wal2, &clock2, &[&small2]);
        durable2.push((lsn, small2));
        for i in 0u8..6 {
            let payload = vec![0x80 + i; 900];
            let lsn = append_sync(&mut wal2, &clock2, &[&payload]);
            durable2.push((lsn, payload));
        }
        wal2.archive_active_segment().unwrap();

        let replayed2 = replay_archived_segments(&dir_worm2.all_segments().unwrap()).unwrap();
        assert_eq!(replayed2.len(), durable2.len());
        for (rec, (lsn, payload)) in replayed2.iter().zip(durable2.iter()) {
            assert_eq!(rec.lsn, *lsn);
            assert_eq!(rec.payload, *payload);
        }
    }

    #[test]
    fn archive_active_segment_close_reopen_append_and_roll_replays_cleanly() {
        let clock = SimClock::new(0);
        let wal_disk = SimDisk::new(47, clock.clone());
        let worm_disk = SimDisk::new(48, clock.clone());
        let dir_worm = Arc::new(DirWormArchive::open(worm_disk.dir("worm")));
        let secret = LogSecret::new(0x9999_8888_7777_6666);
        let cfg = WalConfig {
            segment_size: 8192,
            ..WalConfig::default()
        };

        let mut expected: Vec<(Lsn, Vec<u8>)> = Vec::new();
        let mut wal = Wal::open_with_secret(wal_disk.dir("wal"), cfg.clone(), secret)
            .unwrap()
            .with_archive_callback(dir_worm.clone());

        for i in 0u8..2 {
            let payload = vec![0x10 + i; 200];
            let lsn = append_sync(&mut wal, &clock, &[&payload]);
            expected.push((lsn, payload));
        }
        assert_eq!(wal.segments(), 1);

        let first_cut = wal.archive_active_segment().unwrap().unwrap();
        assert_eq!(first_cut.segment_seq, 1);
        assert_eq!(first_cut.last_lsn, 2);
        wal.close().unwrap();
        drop(wal);

        assert!(crate::verify_wal(&*wal_disk.dir("wal")).unwrap().is_clean());

        // Reopen with the same DirWormArchive, append a small batch (which must
        // roll onto segment 2 instead of mutating sealed segment 1), then append
        // past another roll into segment 3.
        let mut wal = Wal::open_with_secret(wal_disk.dir("wal"), cfg, secret)
            .unwrap()
            .with_archive_callback(dir_worm.clone());

        let small = vec![0x33; 128];
        let lsn = append_sync(&mut wal, &clock, &[&small]);
        expected.push((lsn, small));
        assert_eq!(wal.segments(), 2);

        // Also exercise an in-process failover archival cut without closing.
        let second_cut = wal.archive_active_segment().unwrap().unwrap();
        assert_eq!(second_cut.segment_seq, 2);

        for i in 0u8..8 {
            let payload = vec![0xa0 + i; 900];
            let lsn = append_sync(&mut wal, &clock, &[&payload]);
            expected.push((lsn, payload));
        }
        assert!(wal.segments() >= 4);
        wal.archive_active_segment().unwrap();
        wal.close().unwrap();
        drop(wal);

        assert!(crate::verify_wal(&*wal_disk.dir("wal")).unwrap().is_clean());

        let replayed = replay_archived_segments(&dir_worm.all_segments().unwrap()).unwrap();
        assert_eq!(replayed.len(), expected.len());
        for (rec, (lsn, payload)) in replayed.iter().zip(expected.iter()) {
            assert_eq!(rec.lsn, *lsn);
            assert_eq!(rec.payload, *payload);
        }
    }

    #[test]
    fn replay_rejects_missing_first_segment_missing_last_segment_and_wrong_cluster_id() {
        use crate::format::{SegKind, segment_name};

        let clock = SimClock::new(0);
        let wal_disk = SimDisk::new(49, clock.clone());
        let worm_disk = SimDisk::new(50, clock.clone());
        let dir_worm = Arc::new(DirWormArchive::open(worm_disk.dir("worm")));
        let secret = LogSecret::new(0x1234_5678_9abc_def0);

        // Seed segment 1 with cluster_id = 77 so all rotated segments belong to cluster 77.
        {
            let dir = wal_disk.dir("wal");
            let mut f = dir.create(&segment_name(1)).unwrap();
            f.set_len(4096).unwrap();
            let mut hdr = Vec::with_capacity(SEG_HEADER);
            SegHeader {
                format: Format::V5,
                seq: 1,
                first: Lsn(1),
                size: 4096,
                cluster_id: 77,
                prev_chain_hash: 0,
                secret,
                kind: SegKind::Fresh,
            }
            .encode(&mut hdr);
            f.write_at(0, &hdr).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
        }

        let mut wal = Wal::open_with_secret(
            wal_disk.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            secret,
        )
        .unwrap()
        .with_archive_callback(dir_worm.clone());

        for i in 0u8..18 {
            append_sync(&mut wal, &clock, &[&[i; 600]]);
        }
        let last_lsn = wal.last();
        wal.archive_active_segment().unwrap();

        let all = dir_worm.all_segments().unwrap();
        assert!(all.len() >= 4);

        // 1. Missing first segment: rejected by both default replay and spec replay.
        assert!(matches!(
            replay_archived_segments(&all[1..]),
            Err(ArchiveReplayError::LsnDiscontinuity {
                segment_seq: 2,
                expected: 1,
                ..
            })
        ));
        assert!(matches!(
            replay_archived_segments_with_spec(&all[1..], &ArchiveReplaySpec::new(77)),
            Err(ArchiveReplayError::LsnDiscontinuity {
                segment_seq: 2,
                expected: 1,
                ..
            })
        ));

        // 2. Missing last segment (target_lsn beyond last present segment, or expected_last_segment_seq unreached).
        let truncated_tail = &all[..all.len() - 1];
        let truncated_last = truncated_tail.last().unwrap().last_lsn;
        assert!(last_lsn.0 > truncated_last);
        assert!(matches!(
            replay_archived_segments_up_to(truncated_tail, last_lsn),
            Err(ArchiveReplayError::LsnDiscontinuity {
                expected,
                actual,
                ..
            }) if expected == last_lsn.0 && actual == truncated_last
        ));
        let spec_last_seq = ArchiveReplaySpec::new(77)
            .with_expected_last_segment_seq(all.last().unwrap().segment_seq);
        assert!(matches!(
            replay_archived_segments_with_spec(truncated_tail, &spec_last_seq),
            Err(ArchiveReplayError::SequenceGap { .. })
        ));

        // 3. Wrong cluster_id (and wrong log secret): rejected with MetadataMismatch.
        assert!(matches!(
            replay_archived_segments_with_spec(&all, &ArchiveReplaySpec::new(99)),
            Err(ArchiveReplayError::MetadataMismatch { segment_seq: 1, .. })
        ));
        assert!(matches!(
            replay_archived_segments_with_spec(&all, &ArchiveReplaySpec::standalone()),
            Err(ArchiveReplayError::MetadataMismatch { segment_seq: 1, .. })
        ));
        assert!(matches!(
            replay_archived_segments_with_spec(
                &all,
                &ArchiveReplaySpec::new(77).with_expected_secret(LogSecret::new(1)),
            ),
            Err(ArchiveReplayError::MetadataMismatch { segment_seq: 1, .. })
        ));

        // Matching cluster_id + secret + target_lsn succeeds cleanly.
        let ok = replay_archived_segments_with_spec(
            &all,
            &ArchiveReplaySpec::new(77)
                .with_expected_secret(secret)
                .with_target_lsn(last_lsn),
        )
        .unwrap();
        assert_eq!(ok.len(), 18);
        assert_eq!(ok.last().unwrap().lsn, last_lsn);
    }

    #[test]
    fn stream_replay_reads_one_segment_at_a_time_in_bounded_memory() {
        let clock = SimClock::new(0);
        let wal_disk = SimDisk::new(51, clock.clone());
        let worm_disk = SimDisk::new(52, clock.clone());
        let dir_worm = Arc::new(DirWormArchive::open(worm_disk.dir("worm")));
        let secret = LogSecret::new(0xfeed_face_cafe_beef);

        let mut wal = Wal::open_with_secret(
            wal_disk.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            secret,
        )
        .unwrap()
        .with_archive_callback(dir_worm.clone());

        let total_records = 72u64;
        for i in 0..total_records {
            let payload = vec![(i % 251) as u8; 700];
            append_sync(&mut wal, &clock, &[&payload]);
        }
        wal.archive_active_segment().unwrap();
        let total_segments = dir_worm.list_sequences().unwrap().len();
        assert!(
            total_segments >= 14,
            "expected >= 14 archived segments, got {total_segments}"
        );

        // 1. Verify exact one-segment-at-a-time streaming via stream_archived_segments:
        // when visiting any record in segment `k`, exactly `k` segment files have
        // been loaded so far and all `k - 1` earlier envelopes have already been dropped.
        let opened_so_far = AtomicU64::new(0);
        let seqs = dir_worm.list_sequences().unwrap();
        let spec = ArchiveReplaySpec::standalone()
            .with_expected_secret(secret)
            .with_target_lsn(Lsn(total_records));
        let mut seen_count = 0u64;
        let last = stream_archived_segments(
            seqs.into_iter().map(|seq| {
                opened_so_far.fetch_add(1, Ordering::SeqCst);
                dir_worm.get(seq).map_err(ArchiveStreamError::from)
            }),
            &spec,
            |seg_seq, lsn, _view, payload| {
                assert_eq!(
                    opened_so_far.load(Ordering::SeqCst),
                    seg_seq,
                    "streaming replay must hold only the current segment in memory"
                );
                seen_count += 1;
                assert_eq!(lsn, Lsn(seen_count));
                assert_eq!(payload.len(), 700);
                assert_eq!(payload[0], ((seen_count - 1) % 251) as u8);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(last, Some(Lsn(total_records)));
        assert_eq!(seen_count, total_records);

        // 2. Verify DirWormArchive::stream_replay reads lazily on demand:
        // full stream succeeds, and when segment `total_segments` is corrupted on disk,
        // `all_segments()` fails up front whereas PITR `stream_replay` up to LSN 8
        // succeeds without reading trailing segments.
        let mut full_seen = 0u64;
        let full_last = dir_worm
            .stream_replay(&spec, |_seg_seq, _lsn, _view, _payload| {
                full_seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(full_last, Some(Lsn(total_records)));
        assert_eq!(full_seen, total_records);

        let last_seg_dir = format!("worm/{}", dir_worm.scope_dir_name());
        let last_seg_file = DirWormArchive::segment_file_name(total_segments as u64);
        assert!(worm_disk.corrupt(
            &last_seg_dir,
            &last_seg_file,
            SEALED_ENVELOPE_HEADER_LEN as u64 + 70,
            0x01,
        ));
        assert!(dir_worm.all_segments().is_err());

        let mut pitr_count = 0u64;
        let pitr_last = dir_worm
            .stream_replay(
                &ArchiveReplaySpec::standalone().with_target_lsn(Lsn(8)),
                |_seg_seq, _lsn, _view, _payload| {
                    pitr_count += 1;
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(pitr_last, Some(Lsn(8)));
        assert_eq!(pitr_count, 8);
    }

    #[test]
    fn debug_formatting_redacts_wal_log_secret_in_segment_and_mem_archive() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(71, clock.clone());
        let secret_bits: u64 = 0x7a3c_91e5_42b8_0fd6;
        let secret = LogSecret::new(secret_bits);
        let mut wal = Wal::open_with_secret(
            disk.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            secret,
        )
        .unwrap();
        append_sync(&mut wal, &clock, &[&[0x42; 128]]);
        let seg = wal.seal_active_segment().unwrap().unwrap();
        assert_eq!(
            &seg.raw_segment_bytes().unwrap()[48..56],
            &secret_bits.to_le_bytes()
        );
        assert_eq!(
            &seg.bytes[SEALED_ENVELOPE_HEADER_LEN + 48..SEALED_ENVELOPE_HEADER_LEN + 56],
            &secret_bits.to_le_bytes()
        );

        let archive = MemWormArchive::new();
        archive.on_segment_sealed(seg.clone()).unwrap();

        let dec = format!("{secret_bits}");
        let hex_lo = format!("{secret_bits:x}");
        let hex_hi = format!("{secret_bits:X}");

        for rendered in [
            format!("{seg:?}"),
            format!("{seg:#?}"),
            format!("{archive:?}"),
            format!("{archive:#?}"),
        ] {
            assert!(
                !rendered.contains(&dec),
                "leaked decimal secret: {rendered}"
            );
            assert!(
                !rendered.contains(&hex_lo),
                "leaked lower hex secret: {rendered}"
            );
            assert!(
                !rendered.contains(&hex_hi),
                "leaked upper hex secret: {rendered}"
            );
        }
        assert!(format!("{seg:?}").contains(&hex_32(&seg.content_sha256)));
        assert!(format!("{seg:?}").contains("bytes_len"));
        assert!(format!("{archive:?}").contains("segment_count"));
        assert!(format!("{archive:?}").contains("sequences"));
    }

    #[test]
    fn dir_worm_archive_refuses_two_instance_collisions_and_isolates_scopes() {
        use std::sync::Barrier;

        let clock = SimClock::new(0);
        let disk_a = SimDisk::new(72, clock.clone());
        let disk_b = SimDisk::new(73, clock.clone());
        let worm_disk = SimDisk::new(74, clock.clone());
        let root = worm_disk.dir("worm");

        let mut wal_a = Wal::open_with_secret(
            disk_a.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            LogSecret::new(0x1111_2222_3333_4444),
        )
        .unwrap();
        append_sync(&mut wal_a, &clock, &[&[0xaa; 512]]);
        let seg_a = wal_a.seal_active_segment().unwrap().unwrap();

        let mut wal_b = Wal::open_with_secret(
            disk_b.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
            LogSecret::new(0x5555_6666_7777_8888),
        )
        .unwrap();
        append_sync(&mut wal_b, &clock, &[&[0xbb; 512]]);
        let seg_b = wal_b.seal_active_segment().unwrap().unwrap();

        // Read-only probes on a fresh directory create no scope subdirectories.
        let probe = DirWormArchive::open_for_partition(root.clone(), 1, 0);
        assert!(matches!(probe.get(1), Err(ArchiveHookError::NotFound(1))));
        assert!(!probe.contains(1).unwrap());
        assert!(probe.list_sequences().unwrap().is_empty());
        assert!(root.list_subdirs().unwrap().is_empty());

        // Sequential collision across two separate instances.
        let inst1 = DirWormArchive::open(root.clone());
        let inst2 = DirWormArchive::open(root.clone());
        inst1.on_segment_sealed(seg_a.clone()).unwrap();
        inst2.on_segment_sealed(seg_a.clone()).unwrap();
        assert!(matches!(
            inst2.on_segment_sealed(seg_b.clone()),
            Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. })
        ));
        assert_eq!(inst1.get(1).unwrap(), seg_a);

        // Concurrent collision across two separate instances targeting a fresh root.
        let conc_root = worm_disk.dir("worm_conc");
        let c1 = Arc::new(DirWormArchive::open(conc_root.clone()));
        let c2 = Arc::new(DirWormArchive::open(conc_root.clone()));
        let barrier = Arc::new(Barrier::new(2));
        let t1 = {
            let c1 = c1.clone();
            let barrier = barrier.clone();
            let seg = seg_a.clone();
            std::thread::spawn(move || {
                barrier.wait();
                c1.on_segment_sealed(seg)
            })
        };
        let t2 = {
            let c2 = c2.clone();
            let barrier = barrier.clone();
            let seg = seg_b.clone();
            std::thread::spawn(move || {
                barrier.wait();
                c2.on_segment_sealed(seg)
            })
        };
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        match (r1, r2) {
            (Ok(()), Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. })) => {
                assert_eq!(c1.get(1).unwrap(), seg_a);
            }
            (Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. }), Ok(())) => {
                assert_eq!(c2.get(1).unwrap(), seg_b);
            }
            other => {
                panic!("expected exactly one winner and one overwrite rejection, got {other:?}")
            }
        }

        // Shared root isolates multiple (cluster_id, partition) scopes and rejects wrong cluster ids.
        let shared_root = worm_disk.dir("worm_shared");
        let make_cluster_seg = |seed: u64, cluster_id: u64, byte: u8| {
            let d = SimDisk::new(seed, clock.clone());
            let dir = d.dir("wal");
            let secret = LogSecret::new(seed ^ 0xa5a5_5a5a);
            let mut f = dir.create(&segment_name(1)).unwrap();
            f.set_len(4096).unwrap();
            let mut hdr = Vec::with_capacity(SEG_HEADER);
            SegHeader {
                format: Format::V5,
                seq: 1,
                first: Lsn(1),
                size: 4096,
                cluster_id,
                prev_chain_hash: 0,
                secret,
                kind: SegKind::Fresh,
            }
            .encode(&mut hdr);
            f.write_at(0, &hdr).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            let mut wal = Wal::open_with_secret(
                dir,
                WalConfig {
                    segment_size: 4096,
                    ..WalConfig::default()
                },
                secret,
            )
            .unwrap();
            append_sync(&mut wal, &clock, &[&[byte; 256]]);
            wal.seal_active_segment().unwrap().unwrap()
        };

        let s_c1_p0 = make_cluster_seg(81, 1, 0x10);
        let s_c1_p1 = make_cluster_seg(82, 1, 0x20);
        let s_c2_p0 = make_cluster_seg(83, 2, 0x30);

        let a_c1_p0 = WormArchiveSink::open_dir_for_partition(shared_root.clone(), 1, 0);
        let a_c1_p1 = WormArchiveSink::open_dir_for_partition(shared_root.clone(), 1, 1);
        let a_c2_p0 = WormArchiveSink::open_dir_for_partition(shared_root.clone(), 2, 0);

        a_c1_p0.on_segment_sealed(s_c1_p0.clone()).unwrap();
        a_c1_p1.on_segment_sealed(s_c1_p1.clone()).unwrap();
        a_c2_p0.on_segment_sealed(s_c2_p0.clone()).unwrap();

        assert_eq!(a_c1_p0.get(1).unwrap(), s_c1_p0);
        assert_eq!(a_c1_p1.get(1).unwrap(), s_c1_p1);
        assert_eq!(a_c2_p0.get(1).unwrap(), s_c2_p0);
        assert_eq!(a_c1_p0.list_sequences().unwrap(), vec![1]);
        assert_eq!(a_c1_p1.list_sequences().unwrap(), vec![1]);
        assert_eq!(a_c2_p0.list_sequences().unwrap(), vec![1]);

        let wrong_cluster = DirWormArchive::open_for_partition(shared_root, 99, 0);
        assert!(matches!(
            wrong_cluster.on_segment_sealed(s_c1_p0),
            Err(ArchiveHookError::IntegrityViolation { segment_seq: 1, .. })
        ));
    }
}
