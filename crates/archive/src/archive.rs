//! Per-partition immutable hash-chained archive manager and operator tools
//! (`verify_archive`, `head`, `compare_heads`, `restore_each`, `restore_records`).

use std::cmp::Ordering;
use std::io;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use zr_core::{Lsn, PartitionId, Timestamp};
use zr_io::{Dir, File};

use crate::error::ArchiveError;
use crate::format::{
    ArchivedRecord, CutPolicy, Digest, GENESIS_DIGEST, GapSpan, MANIFEST_FILE, MANIFEST_TMP,
    MAX_MANIFEST_BYTES, MAX_MANIFEST_GAPS, MAX_MANIFEST_SEGMENTS, MAX_RECORD_BYTES, Manifest,
    PART_EXT, RECORD_HEADER_LEN, SEGMENT_EXT, SEGMENT_HEADER_LEN, SEGMENT_OVERHEAD_LEN,
    SEGMENT_PREFIX, SEGMENT_TRAILER_LEN, STREAM_READ_BUF_LEN, SegmentHeader, SegmentMeta,
    VerifiedSegment, decode_manifest, encode_manifest, encode_record_header, encode_segment_header,
    encode_trailer_prefix, part_file_name, read_exact_len_file, read_whole_bounded,
    segment_file_name, stream_verified_file_records, stream_verified_slice_records,
    verify_segment_bytes, verify_segment_file_with_buf,
};
use crate::quota::{ArchiveHealth, ArchiveQuota};
use crate::remote::{SecondCopy, SecondCopyKey};

/// Configuration for opening a partition's [`Archive`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchiveConfig {
    /// Partition identifier owned by this archive directory.
    pub partition: PartitionId,
    /// Group life (incarnation) identifier (`0` when unused).
    pub incarnation: u64,
    /// Fixed deterministic segment cut policy stored in `manifest.zrm`.
    pub cut_policy: CutPolicy,
    /// Maximum local closed-segment bytes (`archive_local_max`). Must be non-zero.
    pub local_max_bytes: u64,
}

impl ArchiveConfig {
    /// Builds a new [`ArchiveConfig`].
    pub const fn new(
        partition: PartitionId,
        incarnation: u64,
        cut_policy: CutPolicy,
        local_max_bytes: u64,
    ) -> Self {
        ArchiveConfig {
            partition,
            incarnation,
            cut_policy,
            local_max_bytes,
        }
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), ArchiveError> {
        self.cut_policy.validate()?;
        if self.local_max_bytes == 0 {
            return Err(ArchiveError::Config(
                "local_max_bytes must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// Summary of the newest closed segment in an archive's SHA-256 chain.
///
/// Suitable for external anchoring or cross-replica comparison via
/// [`compare_heads`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchiveHead {
    /// Partition identifier.
    pub partition: PartitionId,
    /// Group life (incarnation) identifier.
    pub incarnation: u64,
    /// Last [`Lsn`] of the newest closed segment (`Lsn::ZERO` when none is closed).
    pub last_lsn: Lsn,
    /// SHA-256 digest of the newest closed segment (`GENESIS_DIGEST` when none is closed).
    pub digest: Digest,
    /// Whether the archive has zero gaps and every segment is local or verified remote.
    pub is_whole: bool,
    /// Total number of closed segments tracked in the manifest.
    pub segment_count: usize,
    /// Total number of unfilled gap spans tracked in the manifest.
    pub gap_count: usize,
}

/// Outcome of comparing two [`ArchiveHead`] snapshots with [`compare_heads`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HeadComparison {
    /// Same partition, incarnation, `last_lsn`, and SHA-256 digest.
    Equal,
    /// Same partition and incarnation; `left` has closed more records than `right`.
    ///
    /// Note that comparing heads at different LSNs checks position order only;
    /// compare heads taken at a common `last_lsn` to rule out earlier divergence.
    Ahead {
        /// Number of LSNs `left` leads `right` by.
        delta_lsns: u64,
    },
    /// Same partition and incarnation; `left` is behind `right`.
    ///
    /// Note that comparing heads at different LSNs checks position order only;
    /// compare heads taken at a common `last_lsn` to rule out earlier divergence.
    Behind {
        /// Number of LSNs `left` trails `right` by.
        delta_lsns: u64,
    },
    /// Partition or incarnation differs, or both are at the same `last_lsn` with
    /// different SHA-256 digests.
    Diverged,
}

/// Compares two partition archive heads.
pub fn compare_heads(left: &ArchiveHead, right: &ArchiveHead) -> HeadComparison {
    if left.partition != right.partition || left.incarnation != right.incarnation {
        return HeadComparison::Diverged;
    }
    match left.last_lsn.cmp(&right.last_lsn) {
        Ordering::Equal => {
            if left.digest == right.digest {
                HeadComparison::Equal
            } else {
                HeadComparison::Diverged
            }
        }
        Ordering::Greater => HeadComparison::Ahead {
            delta_lsns: left.last_lsn.0 - right.last_lsn.0,
        },
        Ordering::Less => HeadComparison::Behind {
            delta_lsns: right.last_lsn.0 - left.last_lsn.0,
        },
    }
}

/// Classification of a missing, damaged, or unchained span returned by
/// [`Archive::verify_archive`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DamageKind {
    /// An unfilled [`GapSpan`] recorded in the manifest.
    Gap,
    /// A segment marked `local == true` has no `.zra` file on disk.
    MissingLocal,
    /// A segment's computed SHA-256 digest does not match the manifest or trailer.
    DigestMismatch,
    /// A segment file failed structural, length, or metadata validation.
    Corrupt,
    /// A segment's `prev_digest` does not equal its predecessor's digest.
    BrokenChain,
    /// A remote-only segment could not be fetched from the supplied [`SecondCopy`].
    MissingRemote,
    /// A remote-only segment failed validation or digest verification.
    RemoteMismatch,
    /// A manifest entry is marked neither local nor verified in a second copy.
    Lost,
    /// Reading a local segment file failed with an I/O error.
    IoError,
}

/// One damaged, missing, or unfilled `[first_lsn, last_lsn]` span found during
/// [`Archive::verify_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamageSpan {
    /// Inclusive first [`Lsn`] of the affected span.
    pub first_lsn: Lsn,
    /// Inclusive last [`Lsn`] of the affected span.
    pub last_lsn: Lsn,
    /// Failure category.
    pub kind: DamageKind,
    /// Human-readable description of the failure.
    pub detail: String,
}

/// Result returned by [`Archive::verify_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyReport {
    /// Chain head recorded in the archive's manifest.
    pub head: ArchiveHead,
    /// Number of segments whose bytes were read and verified end to end.
    pub segments_checked: usize,
    /// Total segment bytes verified end to end.
    pub bytes_checked: u64,
    /// Number of remote-only segments (`!local && verified_remote`) skipped
    /// because no [`SecondCopy`] backend was passed to [`Archive::verify_archive`].
    pub remote_only_unchecked: usize,
    /// All missing, corrupt, gap, or broken-chain spans sorted by position.
    pub damage: Vec<DamageSpan>,
}

impl VerifyReport {
    /// Returns `true` when zero gaps or damaged segments were observed.
    pub fn is_ok(&self) -> bool {
        self.damage.is_empty()
    }
}

struct OpenSegment {
    file: Box<dyn File>,
    first_lsn: Lsn,
    last_lsn: Lsn,
    record_count: u64,
    first_timestamp: Timestamp,
    last_timestamp: Timestamp,
    prev_digest: Digest,
    write_offset: u64,
    hasher: Sha256,
}

impl OpenSegment {
    fn encoded_len(&self) -> u64 {
        self.write_offset + SEGMENT_TRAILER_LEN as u64
    }
}

struct PreparedClose {
    trailer: [u8; SEGMENT_TRAILER_LEN],
    meta: SegmentMeta,
    next_manifest: Manifest,
    encoded_manifest: Vec<u8>,
}

/// Fail-stop, hash-chained immutable archive for one partition stored in a
/// [`zr_io::Dir`].
///
/// Segments are staged in `seg-<first_lsn:020>.part`, synced, atomically
/// renamed to `seg-<first_lsn:020>.zra`, directory-synced, and then recorded
/// via an atomic `manifest.tmp` -> `manifest.zrm` commit. Any write, sync,
/// rename, remove, or directory-sync error latches the archive stopped without
/// retrying.
pub struct Archive {
    dir: Arc<dyn Dir>,
    local_max_bytes: u64,
    manifest: Manifest,
    local_bytes: u64,
    open: Option<OpenSegment>,
    stopped: Option<String>,
}

impl Archive {
    /// Opens an existing archive directory or initializes a new empty manifest.
    ///
    /// Validation runs strictly before any file deletion: if `manifest.zrm` is
    /// corrupt or mismatches `config`, or if `manifest.zrm` is absent while any
    /// `seg-*.zra` file exists, opening returns an error without removing
    /// `manifest.tmp` or `*.part`. Once validated, leftover `*.part`,
    /// `manifest.tmp`, and (when `manifest.zrm` exists) any unreferenced
    /// `seg-*.zra` left by an interrupted close or local eviction are removed
    /// and the directory is synced.
    pub fn open(dir: Arc<dyn Dir>, config: ArchiveConfig) -> Result<Self, ArchiveError> {
        config.validate()?;
        let mut entries = dir.list().map_err(ArchiveError::from_io)?;
        entries.sort();

        let manifest = if dir.exists(MANIFEST_FILE).map_err(ArchiveError::from_io)? {
            let file = dir.open(MANIFEST_FILE).map_err(ArchiveError::from_io)?;
            let bytes = read_whole_bounded(file.as_ref(), MAX_MANIFEST_BYTES, MANIFEST_FILE)?;
            drop(file);
            let manifest = decode_manifest(&bytes)?;
            if manifest.partition != config.partition {
                return Err(ArchiveError::Config(format!(
                    "manifest partition {} != configured {}",
                    manifest.partition, config.partition
                )));
            }
            if manifest.incarnation != config.incarnation {
                return Err(ArchiveError::Config(format!(
                    "manifest incarnation {} != configured {}",
                    manifest.incarnation, config.incarnation
                )));
            }
            if manifest.cut_policy != config.cut_policy {
                return Err(ArchiveError::Config(format!(
                    "manifest cut policy {:?} != configured {:?}",
                    manifest.cut_policy, config.cut_policy
                )));
            }

            let mut removed_any =
                remove_temp_entries(dir.as_ref(), &entries).map_err(ArchiveError::from_io)?;
            for name in &entries {
                if let Some(first_lsn) = parse_segment_file_name(name) {
                    let keep = manifest
                        .segments
                        .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                        .ok()
                        .is_some_and(|idx| manifest.segments[idx].local);
                    if !keep {
                        dir.remove(name).map_err(ArchiveError::from_io)?;
                        removed_any = true;
                    }
                }
            }
            if removed_any {
                dir.sync().map_err(ArchiveError::from_io)?;
            }
            manifest
        } else {
            if entries
                .iter()
                .any(|name| parse_segment_file_name(name).is_some())
            {
                return Err(ArchiveError::Corrupt(
                    "manifest.zrm is missing while closed segment files exist".into(),
                ));
            }
            let manifest = Manifest::empty(config.partition, config.incarnation, config.cut_policy);
            let encoded = encode_manifest(&manifest)?;
            remove_temp_entries(dir.as_ref(), &entries).map_err(ArchiveError::from_io)?;
            persist_manifest_raw(dir.as_ref(), &encoded).map_err(ArchiveError::from_io)?;
            manifest
        };

        let local_bytes = manifest.local_bytes();
        Ok(Archive {
            dir,
            local_max_bytes: config.local_max_bytes,
            manifest,
            local_bytes,
            open: None,
            stopped: None,
        })
    }

    /// Appends one committed record payload (`RecordView` bytes) at `lsn`.
    ///
    /// Records must arrive in strict contiguous order matching
    /// [`expected_next_lsn`](Self::expected_next_lsn). Depending on the
    /// deterministic [`CutPolicy`], one call closes `0`, `1`, or `2` segments
    /// (for instance, closing an open segment before writing a single record
    /// whose own segment exceeds `max_segment_bytes`, then closing that
    /// single-record segment immediately). Returns the number of segments
    /// closed during this call.
    pub fn append(
        &mut self,
        lsn: Lsn,
        timestamp: Timestamp,
        record_bytes: &[u8],
    ) -> Result<usize, ArchiveError> {
        self.check_stopped()?;
        if record_bytes.len() > MAX_RECORD_BYTES {
            return Err(ArchiveError::Config(format!(
                "record payload length {} exceeds limit {MAX_RECORD_BYTES}",
                record_bytes.len()
            )));
        }
        let payload_len_u32 = u32::try_from(record_bytes.len())
            .map_err(|_| ArchiveError::Config("record payload length exceeds u32".into()))?;
        let expected = self
            .expected_next_lsn()
            .ok_or_else(|| ArchiveError::Config("LSN space exhausted".into()))?;
        if lsn != expected {
            return Err(ArchiveError::OutOfOrder {
                expected,
                found: lsn,
            });
        }
        if self.open.is_none() && self.manifest.has_trailing_unknown_gap() {
            return Err(ArchiveError::Config(
                "cannot append after a trailing gap with unknown end_digest; use record_gap_with_head or backfill the trailing gap first".into(),
            ));
        }

        let rec_bytes = (RECORD_HEADER_LEN as u64) + u64::from(payload_len_u32);
        let policy = self.manifest.cut_policy;
        let close_before = if let Some(open) = &self.open {
            let exceeds_size =
                open.encoded_len().saturating_add(rec_bytes) > policy.max_segment_bytes;
            let age_ns = timestamp.0.saturating_sub(open.first_timestamp.0);
            let exceeds_age = policy.max_segment_age_ns > 0 && age_ns >= policy.max_segment_age_ns;
            exceeds_size || exceeds_age
        } else {
            false
        };

        let base_len = match &self.open {
            Some(open) if !close_before => open.encoded_len(),
            _ => SEGMENT_OVERHEAD_LEN as u64,
        };
        let next_encoded_len = base_len
            .checked_add(rec_bytes)
            .ok_or_else(|| ArchiveError::Config("segment byte length overflow".into()))?;

        let close_after = next_encoded_len >= policy.max_segment_bytes;
        let needed_segments = self
            .manifest
            .segments
            .len()
            .saturating_add(usize::from(close_before))
            .saturating_add(1);
        if needed_segments > MAX_MANIFEST_SEGMENTS {
            return Err(ArchiveError::Config(format!(
                "manifest segment limit {MAX_MANIFEST_SEGMENTS} reached"
            )));
        }
        let closes_planned = u64::from(close_before) + u64::from(close_after);
        if self
            .manifest
            .generation
            .checked_add(closes_planned)
            .is_none()
        {
            return Err(ArchiveError::Config("manifest generation overflow".into()));
        }

        let mut closed = 0usize;
        if close_before && let Some(prev_ref) = self.open.as_ref() {
            let prepared = self.prepare_close_segment(prev_ref)?;
            if let Some(prev_open) = self.open.take() {
                self.commit_open_segment(prev_open, prepared)?;
                closed += 1;
            }
        }

        let mut open = match self.open.take() {
            Some(existing) => existing,
            None => self.create_open_segment(lsn, timestamp)?,
        };

        let rec_hdr = encode_record_header(lsn, timestamp, payload_len_u32);
        let write_offset = open.write_offset;
        if let Err(err) = open.file.write_at(write_offset, &rec_hdr) {
            return Err(self.latch_io("write record frame header", err));
        }
        if !record_bytes.is_empty()
            && let Err(err) = open
                .file
                .write_at(write_offset + RECORD_HEADER_LEN as u64, record_bytes)
        {
            return Err(self.latch_io("write record payload", err));
        }

        open.hasher.update(rec_hdr);
        open.hasher.update(record_bytes);
        open.write_offset = write_offset + rec_bytes;
        open.last_lsn = lsn;
        open.last_timestamp = timestamp;
        open.record_count += 1;

        if close_after {
            let prepared = match self.prepare_close_segment(&open) {
                Ok(prepared) => prepared,
                Err(err) => {
                    self.open = Some(open);
                    return Err(err);
                }
            };
            self.commit_open_segment(open, prepared)?;
            closed += 1;
        } else {
            self.open = Some(open);
        }

        Ok(closed)
    }

    /// Durably closes the currently open staging segment (if non-empty) and
    /// commits it to `manifest.zrm`.
    ///
    /// Manifest capacity, generation overflow, and encoding are validated
    /// before consuming the open staging segment, so a pre-I/O error leaves
    /// the open segment intact.
    ///
    /// Note: forcing an early flush outside the deterministic [`CutPolicy`]
    /// produces a segment boundary that replicas will match only if flushed at
    /// the exact same [`Lsn`].
    pub fn flush_segment(&mut self) -> Result<Option<SegmentMeta>, ArchiveError> {
        self.check_stopped()?;
        let Some(open_ref) = self.open.as_ref() else {
            return Ok(None);
        };
        let prepared = self.prepare_close_segment(open_ref)?;
        let Some(open) = self.open.take() else {
            return Ok(None);
        };
        let meta = self.commit_open_segment(open, prepared)?;
        Ok(Some(meta))
    }

    /// Discards any currently open staging `.part` segment without closing it
    /// into the manifest, removing its `.part` file and syncing the directory.
    ///
    /// Used when the partition log releases records ahead of the archive after
    /// installing a peer snapshot so an incomplete `.part` segment cannot force
    /// a non-deterministic segment boundary that diverges from quorum members.
    /// Returns the discarded staging segment's `first_lsn`, or `None` when no
    /// staging segment was open.
    pub fn discard_open_segment(&mut self) -> Result<Option<Lsn>, ArchiveError> {
        self.check_stopped()?;
        let Some(open) = self.open.take() else {
            return Ok(None);
        };
        let first_lsn = open.first_lsn;
        drop(open);
        let part_name = part_file_name(first_lsn);
        self.remove_if_exists(&part_name, "remove discarded staging segment")?;
        if let Err(err) = self.dir.sync() {
            return Err(self.latch_io("sync directory after discarding staging segment", err));
        }
        Ok(Some(first_lsn))
    }

    /// Reconciles the archive against the partition log's current earliest
    /// retained position `log_first` (`reader.first()`).
    ///
    /// When `log_first` is at or below [`expected_next_lsn`](Self::expected_next_lsn),
    /// no needed records were released and any open `.part` staging segment is
    /// left intact (`Ok(false)`). When `log_first > expected_next_lsn`, any
    /// open `.part` staging segment is discarded and a trailing unknown
    /// [`GapSpan`] through `log_first - 1` is recorded (or extended in place
    /// when a trailing unknown gap is already present) and durably committed to
    /// `manifest.zrm`, returning `Ok(true)`.
    pub fn reconcile_log_first(&mut self, log_first: Lsn) -> Result<bool, ArchiveError> {
        self.check_stopped()?;
        if log_first <= Lsn(1) {
            return Ok(false);
        }
        let Some(expected) = self.expected_next_lsn() else {
            return Ok(false);
        };
        if log_first <= expected {
            return Ok(false);
        }

        let released_through = Lsn(log_first.0 - 1);
        let extend_existing = self.open.is_none() && self.manifest.has_trailing_unknown_gap();
        if !extend_existing && self.manifest.gaps.len() >= MAX_MANIFEST_GAPS {
            return Err(ArchiveError::Config(format!(
                "manifest gap limit {MAX_MANIFEST_GAPS} reached"
            )));
        }
        let next_gen = self
            .manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;

        if self.open.is_some() {
            self.discard_open_segment()?;
        }

        let mut next = self.manifest.clone();
        next.generation = next_gen;
        if next.has_trailing_unknown_gap() {
            if let Some(last_gap) = next.gaps.last_mut() {
                last_gap.last_lsn = released_through;
            }
        } else {
            let gap_first = Lsn(next.highest_lsn().0 + 1);
            next.gaps.push(GapSpan {
                first_lsn: gap_first,
                last_lsn: released_through,
                end_digest: GENESIS_DIGEST,
            });
        }
        let encoded = encode_manifest(&next)?;
        self.write_manifest_bytes(&encoded)?;
        self.manifest = next;
        Ok(true)
    }

    /// Uploads the closed local segment starting at `first_lsn` to `remote`,
    /// reads the complete object back, verifies its length and full SHA-256
    /// digest against the manifest, and durably records `verified_remote = true`
    /// in `manifest.zrm`.
    ///
    /// Corrupted local files are detected before uploading and never sent to
    /// `remote`. Local corruption or remote backend errors do not latch the
    /// archive stopped; only a local manifest write/sync error does.
    pub fn copy_and_verify<S: SecondCopy + ?Sized>(
        &mut self,
        first_lsn: Lsn,
        remote: &S,
    ) -> Result<SecondCopyKey, ArchiveError> {
        self.check_stopped()?;
        let idx = self.find_segment_index(first_lsn)?;
        let meta = self.manifest.segments[idx];
        if !meta.local {
            return Err(ArchiveError::Config(format!(
                "segment starting at LSN {first_lsn} is not present locally"
            )));
        }

        let bytes = self.read_verified_local_bytes(&meta)?;
        let key = SecondCopyKey {
            partition: self.manifest.partition,
            first_lsn: meta.first_lsn,
            digest: meta.digest,
        };

        remote.put(&key, &bytes)?;
        let readback = remote.get(&key)?;
        if readback != bytes {
            if readback.len() as u64 != meta.byte_len {
                return Err(ArchiveError::Corrupt(format!(
                    "second copy read-back length {} != expected {} for segment at LSN {first_lsn}",
                    readback.len(),
                    meta.byte_len
                )));
            }
            let rb_verified = verify_segment_bytes(
                &readback,
                Some(self.manifest.partition),
                Some(self.manifest.incarnation),
            )?;
            if rb_verified.trailer.digest != meta.digest {
                return Err(ArchiveError::DigestMismatch {
                    first_lsn,
                    expected: meta.digest,
                    actual: rb_verified.trailer.digest,
                });
            }
            return Err(ArchiveError::Corrupt(format!(
                "second copy read-back content mismatch for segment at LSN {first_lsn}"
            )));
        }

        if !meta.verified_remote {
            let mut next = self.manifest.clone();
            next.generation = next
                .generation
                .checked_add(1)
                .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
            next.segments[idx].verified_remote = true;
            let encoded = encode_manifest(&next)?;
            self.write_manifest_bytes(&encoded)?;
            self.manifest = next;
        }

        Ok(key)
    }

    /// Removes the local `.zra` file for the closed segment starting at
    /// `first_lsn` and returns the freed byte count.
    ///
    /// Eviction is strictly forbidden unless `verified_remote == true` is
    /// already durably recorded via [`copy_and_verify`](Self::copy_and_verify).
    /// To stay crash-safe, `manifest.zrm` is durably updated with `local = false`
    /// **before** the local file is deleted and the directory is synced.
    pub fn evict_local(&mut self, first_lsn: Lsn) -> Result<u64, ArchiveError> {
        self.check_stopped()?;
        let idx = self.find_segment_index(first_lsn)?;
        let meta = self.manifest.segments[idx];
        if !meta.verified_remote {
            return Err(ArchiveError::EvictionForbidden {
                first_lsn,
                reason: "segment has no verified second copy",
            });
        }
        if !meta.local {
            return Err(ArchiveError::EvictionForbidden {
                first_lsn,
                reason: "segment is already evicted from local disk",
            });
        }

        let mut next = self.manifest.clone();
        next.generation = next
            .generation
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
        next.segments[idx].local = false;
        let encoded = encode_manifest(&next)?;
        self.write_manifest_bytes(&encoded)?;
        self.manifest = next;
        self.local_bytes = self.local_bytes.saturating_sub(meta.byte_len);

        let name = segment_file_name(first_lsn);
        if let Err(err) = self.dir.remove(&name) {
            return Err(self.latch_io("remove evicted segment file", err));
        }
        if let Err(err) = self.dir.sync() {
            return Err(self.latch_io("sync directory after segment eviction", err));
        }

        Ok(meta.byte_len)
    }

    /// Records a skipped inclusive [`Lsn`] range `[first_lsn, last_lsn]` with
    /// unknown ending digest (`[0u8; 32]`).
    ///
    /// Calling [`append`](Self::append) while the trailing manifest entry is a
    /// gap with an unknown ending digest is rejected with
    /// [`ArchiveError::Config`] so new segments cannot sever chain continuity;
    /// use [`record_gap_with_head`](Self::record_gap_with_head) or backfill the
    /// trailing gap first.
    pub fn record_gap(&mut self, first_lsn: Lsn, last_lsn: Lsn) -> Result<(), ArchiveError> {
        self.record_gap_with_head(first_lsn, last_lsn, None)
    }

    /// Records a skipped inclusive [`Lsn`] range `[first_lsn, last_lsn]` (for
    /// example, records before an installed peer checkpoint) with an optional
    /// expected SHA-256 digest of the segment ending at `last_lsn`.
    ///
    /// Passing `Some(GENESIS_DIGEST)` is rejected with
    /// [`ArchiveError::Config`] because `[0u8; 32]` is reserved on disk for an
    /// unknown ending digest; pass `None` instead. While any gap span remains
    /// unfilled, [`is_whole`](Self::is_whole) returns `false`.
    pub fn record_gap_with_head(
        &mut self,
        first_lsn: Lsn,
        last_lsn: Lsn,
        end_digest: Option<Digest>,
    ) -> Result<(), ArchiveError> {
        self.check_stopped()?;
        if self.open.is_some() {
            return Err(ArchiveError::Config(
                "flush open staging segment before recording a gap".into(),
            ));
        }
        if end_digest == Some(GENESIS_DIGEST) {
            return Err(ArchiveError::Config(
                "end_digest cannot be the zero sentinel digest; pass None when unknown".into(),
            ));
        }
        if first_lsn == Lsn::ZERO || last_lsn < first_lsn {
            return Err(ArchiveError::Config(format!(
                "invalid gap span {first_lsn}..={last_lsn}"
            )));
        }
        let expected = self
            .expected_next_lsn()
            .ok_or_else(|| ArchiveError::Config("LSN space exhausted".into()))?;
        if first_lsn != expected {
            return Err(ArchiveError::OutOfOrder {
                expected,
                found: first_lsn,
            });
        }
        if self.manifest.gaps.len() >= MAX_MANIFEST_GAPS {
            return Err(ArchiveError::Config(format!(
                "manifest gap limit {MAX_MANIFEST_GAPS} reached"
            )));
        }

        let mut next = self.manifest.clone();
        next.generation = next
            .generation
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
        next.gaps.push(GapSpan {
            first_lsn,
            last_lsn,
            end_digest: end_digest.unwrap_or(GENESIS_DIGEST),
        });
        let encoded = encode_manifest(&next)?;
        self.write_manifest_bytes(&encoded)?;
        self.manifest = next;
        Ok(())
    }

    /// Verifies and installs a candidate segment fetched from a peer or second
    /// copy.
    ///
    /// The candidate must either:
    /// 1. Match an existing manifest entry at the same `first_lsn` (replacing a
    ///    corrupted/missing local file or re-hydrating an evicted segment while
    ///    preserving `verified_remote`), or
    /// 2. Fall wholly inside a single recorded [`GapSpan`] (or, when
    ///    authenticated by `expected_digest: Some(...)` and no closed or open
    ///    segment follows, straddle the right edge of the trailing unknown
    ///    gap), linking cleanly to any adjacent segment or recorded
    ///    `end_digest`. Every gap repair must be cryptographically
    ///    authenticated either by an explicit `expected_digest: Some(...)` or
    ///    by ending at a cryptographically anchored right edge
    ///    (`gap.end_digest != GENESIS_DIGEST`, or an immediately following
    ///    closed or open segment with non-zero `prev_digest`). Forward
    ///    left-edge splits, middle splits, straddling right-edge repairs, and
    ///    repairs into unanchored gaps require `expected_digest: Some(...)`.
    ///    When a left remainder gap is created, its `end_digest` is pinned to
    ///    the installed segment's `prev_digest` so reverse-order backfill is
    ///    cryptographically authenticated back to genesis.
    ///
    /// Invalid or mismatched candidates are rejected with zero on-disk mutation
    /// and without latching the archive stopped.
    pub fn install_repaired_segment(
        &mut self,
        bytes: &[u8],
        expected_digest: Option<Digest>,
    ) -> Result<SegmentMeta, ArchiveError> {
        self.check_stopped()?;
        let verified = verify_segment_bytes(bytes, None, None)?;
        if verified.header.partition != self.manifest.partition {
            return Err(ArchiveError::RepairRejected(format!(
                "candidate partition {} != archive partition {}",
                verified.header.partition, self.manifest.partition
            )));
        }
        if verified.header.incarnation != self.manifest.incarnation {
            return Err(ArchiveError::RepairRejected(format!(
                "candidate incarnation {} != archive incarnation {}",
                verified.header.incarnation, self.manifest.incarnation
            )));
        }
        if let Some(expected) = expected_digest
            && verified.trailer.digest != expected
        {
            return Err(ArchiveError::DigestMismatch {
                first_lsn: verified.header.first_lsn,
                expected,
                actual: verified.trailer.digest,
            });
        }

        let first_lsn = verified.header.first_lsn;
        let last_lsn = verified.trailer.last_lsn;
        let (next_manifest, new_meta, added_local_bytes) = match self
            .manifest
            .segments
            .binary_search_by_key(&first_lsn, |s| s.first_lsn)
        {
            Ok(idx) => {
                let existing = self.manifest.segments[idx];
                if !existing.matches_verified(&verified) {
                    return Err(ArchiveError::RepairRejected(format!(
                        "candidate segment at LSN {first_lsn} does not match manifest metadata"
                    )));
                }
                let mut next = self.manifest.clone();
                next.generation = next
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
                next.segments[idx].local = true;
                let updated = next.segments[idx];
                let added = if existing.local { 0 } else { existing.byte_len };
                (next, updated, added)
            }
            Err(insert_idx) => {
                if first_lsn > Lsn(1) && verified.header.prev_digest == GENESIS_DIGEST {
                    return Err(ArchiveError::RepairRejected(
                        "non-genesis repair segment must have non-zero prev_digest".into(),
                    ));
                }
                if insert_idx > 0 && self.manifest.segments[insert_idx - 1].last_lsn >= first_lsn {
                    return Err(ArchiveError::RepairRejected(format!(
                        "candidate segment {first_lsn}..={last_lsn} overlaps existing segment ending at {}",
                        self.manifest.segments[insert_idx - 1].last_lsn
                    )));
                }
                if insert_idx < self.manifest.segments.len()
                    && self.manifest.segments[insert_idx].first_lsn <= last_lsn
                {
                    return Err(ArchiveError::RepairRejected(format!(
                        "candidate segment {first_lsn}..={last_lsn} overlaps existing segment starting at {}",
                        self.manifest.segments[insert_idx].first_lsn
                    )));
                }

                let num_gaps = self.manifest.gaps.len();
                let is_tail_insert =
                    insert_idx == self.manifest.segments.len() && self.open.is_none();
                let gi = self
                    .manifest
                    .gaps
                    .iter()
                    .enumerate()
                    .position(|(i, g)| {
                        (g.first_lsn <= first_lsn && last_lsn <= g.last_lsn)
                            || (i + 1 == num_gaps
                                && is_tail_insert
                                && g.end_digest == GENESIS_DIGEST
                                && g.first_lsn <= first_lsn
                                && first_lsn <= g.last_lsn
                                && last_lsn > g.last_lsn)
                    })
                    .ok_or_else(|| {
                        ArchiveError::RepairRejected(format!(
                            "candidate segment {first_lsn}..={last_lsn} does not match an existing segment or fit inside one gap"
                        ))
                    })?;
                let gap = self.manifest.gaps[gi];

                let touches_left = first_lsn == gap.first_lsn;
                let touches_right = last_lsn == gap.last_lsn;
                let covers_right = last_lsn >= gap.last_lsn;
                let has_succ_anchor = insert_idx < self.manifest.segments.len()
                    && last_lsn.0.checked_add(1)
                        == Some(self.manifest.segments[insert_idx].first_lsn.0)
                    && self.manifest.segments[insert_idx].prev_digest != GENESIS_DIGEST;
                let has_open_anchor = self.open.as_ref().is_some_and(|open| {
                    last_lsn.0.checked_add(1) == Some(open.first_lsn.0)
                        && open.prev_digest != GENESIS_DIGEST
                });
                let right_anchored =
                    gap.end_digest != GENESIS_DIGEST || has_succ_anchor || has_open_anchor;
                if expected_digest.is_none() && !(touches_right && right_anchored) {
                    return Err(ArchiveError::RepairRejected(
                        "gap repair requires expected_digest or a cryptographically anchored right edge".into(),
                    ));
                }

                // Verify left chain link.
                if first_lsn == Lsn(1) {
                    if verified.header.prev_digest != GENESIS_DIGEST {
                        return Err(ArchiveError::RepairRejected(
                            "genesis repair segment must have zero prev_digest".into(),
                        ));
                    }
                } else if touches_left {
                    if insert_idx > 0
                        && self.manifest.segments[insert_idx - 1]
                            .last_lsn
                            .0
                            .checked_add(1)
                            == Some(first_lsn.0)
                    {
                        let pred = self.manifest.segments[insert_idx - 1];
                        if verified.header.prev_digest != pred.digest {
                            return Err(ArchiveError::RepairRejected(format!(
                                "candidate prev_digest does not chain to preceding segment ending at {}",
                                pred.last_lsn
                            )));
                        }
                    } else if gi > 0
                        && self.manifest.gaps[gi - 1].last_lsn.0.checked_add(1) == Some(first_lsn.0)
                        && self.manifest.gaps[gi - 1].end_digest != GENESIS_DIGEST
                        && verified.header.prev_digest != self.manifest.gaps[gi - 1].end_digest
                    {
                        return Err(ArchiveError::RepairRejected(
                            "candidate prev_digest does not match preceding gap end_digest".into(),
                        ));
                    }
                }

                // Verify right chain link against gap.end_digest, successor segment,
                // and any currently open staging segment.
                if touches_right {
                    if gap.end_digest != GENESIS_DIGEST && verified.trailer.digest != gap.end_digest
                    {
                        return Err(ArchiveError::RepairRejected(format!(
                            "candidate digest does not match gap end_digest at LSN {last_lsn}"
                        )));
                    }
                    if insert_idx < self.manifest.segments.len()
                        && last_lsn.0.checked_add(1)
                            == Some(self.manifest.segments[insert_idx].first_lsn.0)
                    {
                        let succ = self.manifest.segments[insert_idx];
                        if verified.trailer.digest != succ.prev_digest {
                            return Err(ArchiveError::RepairRejected(format!(
                                "candidate digest does not match successor prev_digest at LSN {}",
                                succ.first_lsn
                            )));
                        }
                    }
                    if let Some(open) = &self.open
                        && last_lsn.0.checked_add(1) == Some(open.first_lsn.0)
                        && verified.trailer.digest != open.prev_digest
                    {
                        return Err(ArchiveError::RepairRejected(format!(
                            "candidate digest does not match open segment prev_digest at LSN {}",
                            open.first_lsn
                        )));
                    }
                }

                let mut replacement_gaps = Vec::with_capacity(2);
                if !touches_left {
                    replacement_gaps.push(GapSpan {
                        first_lsn: gap.first_lsn,
                        last_lsn: Lsn(first_lsn.0 - 1),
                        end_digest: verified.header.prev_digest,
                    });
                }
                if !covers_right {
                    replacement_gaps.push(GapSpan {
                        first_lsn: Lsn(last_lsn.0 + 1),
                        last_lsn: gap.last_lsn,
                        end_digest: gap.end_digest,
                    });
                }

                let reserved_open = usize::from(self.open.is_some());
                if self
                    .manifest
                    .segments
                    .len()
                    .saturating_add(1)
                    .saturating_add(reserved_open)
                    > MAX_MANIFEST_SEGMENTS
                {
                    return Err(ArchiveError::Config(format!(
                        "manifest segment limit {MAX_MANIFEST_SEGMENTS} reached"
                    )));
                }
                if self.manifest.gaps.len() - 1 + replacement_gaps.len() > MAX_MANIFEST_GAPS {
                    return Err(ArchiveError::Config(format!(
                        "manifest gap limit {MAX_MANIFEST_GAPS} reached"
                    )));
                }

                let mut next = self.manifest.clone();
                next.generation = next
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
                let meta = verified.to_meta(true, false);
                next.segments.insert(insert_idx, meta);
                next.gaps.splice(gi..=gi, replacement_gaps);
                (next, meta, meta.byte_len)
            }
        };

        let encoded_manifest = encode_manifest(&next_manifest)?;

        let part_name = part_file_name(new_meta.first_lsn);
        let seg_name = segment_file_name(new_meta.first_lsn);
        self.remove_if_exists(&part_name, "remove stale repair staging file")?;
        let mut part = self
            .dir
            .create(&part_name)
            .map_err(|e| self.latch_io("create repair staging file", e))?;
        if let Err(err) = part.write_at(0, bytes) {
            return Err(self.latch_io("write repair staging file", err));
        }
        if let Err(err) = part.sync() {
            return Err(self.latch_io("sync repair staging file", err));
        }
        drop(part);
        if let Err(err) = self.dir.rename(&part_name, &seg_name) {
            return Err(self.latch_io("rename repaired segment file", err));
        }
        if let Err(err) = self.dir.sync() {
            return Err(self.latch_io("sync directory after repair rename", err));
        }
        self.write_manifest_bytes(&encoded_manifest)?;

        self.manifest = next_manifest;
        self.local_bytes = self.local_bytes.saturating_add(added_local_bytes);
        Ok(new_meta)
    }

    /// Reads and verifies the complete local bytes of the closed segment
    /// starting at `first_lsn` (for example, to answer a peer repair request).
    pub fn read_segment_bytes(&self, first_lsn: Lsn) -> Result<Vec<u8>, ArchiveError> {
        let idx = self.find_segment_index(first_lsn)?;
        let meta = self.manifest.segments[idx];
        if !meta.local {
            return Err(ArchiveError::NotFound(first_lsn));
        }
        self.read_verified_local_bytes(&meta)
    }

    /// Streams every closed segment in the manifest, checking its full SHA-256
    /// digest and `prev_digest` chain link with a single 64 KiB read buffer.
    ///
    /// Recorded gaps and damaged, missing, or unchained segments are reported
    /// with their exact `[first_lsn, last_lsn]` bounds. Evicted remote-only
    /// segments are fetched and verified when `remote` is `Some`, or counted in
    /// [`VerifyReport::remote_only_unchecked`] when `remote` is `None`.
    pub fn verify_archive<S: SecondCopy + ?Sized>(&self, remote: Option<&S>) -> VerifyReport {
        let mut damage = Vec::new();
        for gap in &self.manifest.gaps {
            damage.push(DamageSpan {
                first_lsn: gap.first_lsn,
                last_lsn: gap.last_lsn,
                kind: DamageKind::Gap,
                detail: format!("unfilled gap span {}..={}", gap.first_lsn, gap.last_lsn),
            });
        }

        let mut buf = vec![0u8; STREAM_READ_BUF_LEN];
        let mut segments_checked = 0usize;
        let mut bytes_checked = 0u64;
        let mut remote_only_unchecked = 0usize;
        let mut prev_seg: Option<SegmentMeta> = None;

        for &meta in &self.manifest.segments {
            if meta.first_lsn == Lsn(1) && meta.prev_digest != GENESIS_DIGEST {
                damage.push(DamageSpan {
                    first_lsn: meta.first_lsn,
                    last_lsn: meta.last_lsn,
                    kind: DamageKind::BrokenChain,
                    detail: "genesis segment manifest prev_digest is non-zero".into(),
                });
            } else if let Some(prev) = prev_seg
                && prev.last_lsn.0.checked_add(1) == Some(meta.first_lsn.0)
                && meta.prev_digest != prev.digest
            {
                damage.push(DamageSpan {
                    first_lsn: meta.first_lsn,
                    last_lsn: meta.last_lsn,
                    kind: DamageKind::BrokenChain,
                    detail: format!(
                        "manifest prev_digest at LSN {} does not equal predecessor digest ending at {}",
                        meta.first_lsn, prev.last_lsn
                    ),
                });
            }

            if meta.local {
                let name = segment_file_name(meta.first_lsn);
                match self.dir.open(&name) {
                    Ok(file) => {
                        match verify_segment_file_with_buf(
                            file.as_ref(),
                            Some(self.manifest.partition),
                            Some(self.manifest.incarnation),
                            &mut buf,
                        ) {
                            Ok(verified) => {
                                if let Some(span) = compare_verified_against_manifest(
                                    &meta,
                                    prev_seg.as_ref(),
                                    &verified,
                                ) {
                                    damage.push(span);
                                } else {
                                    segments_checked += 1;
                                    bytes_checked = bytes_checked.saturating_add(meta.byte_len);
                                }
                            }
                            Err(err) => {
                                damage.push(classify_local_verify_error(&meta, err));
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        damage.push(DamageSpan {
                            first_lsn: meta.first_lsn,
                            last_lsn: meta.last_lsn,
                            kind: DamageKind::MissingLocal,
                            detail: format!("local segment file {name} is missing"),
                        });
                    }
                    Err(err) => {
                        damage.push(DamageSpan {
                            first_lsn: meta.first_lsn,
                            last_lsn: meta.last_lsn,
                            kind: DamageKind::IoError,
                            detail: format!("failed opening {name}: {err}"),
                        });
                    }
                }
            } else if meta.verified_remote {
                if let Some(store) = remote {
                    let key = SecondCopyKey {
                        partition: self.manifest.partition,
                        first_lsn: meta.first_lsn,
                        digest: meta.digest,
                    };
                    match store.get(&key) {
                        Ok(bytes) => {
                            match verify_segment_bytes(
                                &bytes,
                                Some(self.manifest.partition),
                                Some(self.manifest.incarnation),
                            ) {
                                Ok(verified) if meta.matches_verified(&verified) => {
                                    segments_checked += 1;
                                    bytes_checked = bytes_checked.saturating_add(meta.byte_len);
                                }
                                Ok(_) => {
                                    damage.push(DamageSpan {
                                        first_lsn: meta.first_lsn,
                                        last_lsn: meta.last_lsn,
                                        kind: DamageKind::RemoteMismatch,
                                        detail: format!(
                                            "remote segment {} metadata/digest mismatch",
                                            key.object_name()
                                        ),
                                    });
                                }
                                Err(err) => {
                                    damage.push(DamageSpan {
                                        first_lsn: meta.first_lsn,
                                        last_lsn: meta.last_lsn,
                                        kind: DamageKind::RemoteMismatch,
                                        detail: format!(
                                            "remote segment {} failed verification: {err}",
                                            key.object_name()
                                        ),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            damage.push(DamageSpan {
                                first_lsn: meta.first_lsn,
                                last_lsn: meta.last_lsn,
                                kind: DamageKind::MissingRemote,
                                detail: format!(
                                    "failed reading remote segment {}: {err}",
                                    key.object_name()
                                ),
                            });
                        }
                    }
                } else {
                    remote_only_unchecked += 1;
                }
            } else {
                damage.push(DamageSpan {
                    first_lsn: meta.first_lsn,
                    last_lsn: meta.last_lsn,
                    kind: DamageKind::Lost,
                    detail: format!(
                        "segment {}..={} has neither a local copy nor a verified second copy",
                        meta.first_lsn, meta.last_lsn
                    ),
                });
            }

            prev_seg = Some(meta);
        }

        damage.sort_by_key(|span| (span.first_lsn, span.last_lsn));
        VerifyReport {
            head: self.head(),
            segments_checked,
            bytes_checked,
            remote_only_unchecked,
            damage,
        }
    }

    /// Streams verified records starting at `from_lsn` (`Lsn::ZERO` starts from
    /// `Lsn(1)`) across closed local and (when evicted) verified remote segments.
    ///
    /// Every segment is verified end to end before any of its records is passed
    /// to `visit`. Restoring across any unfilled [`GapSpan`] or corrupt/missing
    /// segment fails closed. Returns the total count of records delivered.
    pub fn restore_each<S: SecondCopy + ?Sized>(
        &self,
        from_lsn: Lsn,
        remote: Option<&S>,
        mut visit: impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
    ) -> Result<u64, ArchiveError> {
        let start = if from_lsn == Lsn::ZERO {
            Lsn(1)
        } else {
            from_lsn
        };
        if let Some(gap) = self.manifest.gaps.iter().find(|g| g.last_lsn >= start) {
            return Err(ArchiveError::Corrupt(format!(
                "cannot restore across unfilled gap {}..={}",
                gap.first_lsn, gap.last_lsn
            )));
        }

        let mut buf = vec![0u8; STREAM_READ_BUF_LEN];
        let mut total = 0u64;
        let mut prev_last: Option<(Lsn, Digest)> = None;

        for &meta in &self.manifest.segments {
            if meta.last_lsn < start {
                continue;
            }
            if let Some((last, digest)) = prev_last
                && (last.0.checked_add(1) != Some(meta.first_lsn.0) || meta.prev_digest != digest)
            {
                return Err(ArchiveError::Corrupt(format!(
                    "broken archive chain before segment at LSN {}",
                    meta.first_lsn
                )));
            }

            let delivered = if meta.local {
                let name = segment_file_name(meta.first_lsn);
                let file = self.dir.open(&name).map_err(ArchiveError::from_io)?;
                let verified = verify_segment_file_with_buf(
                    file.as_ref(),
                    Some(self.manifest.partition),
                    Some(self.manifest.incarnation),
                    &mut buf,
                )?;
                if verified.trailer.digest != meta.digest {
                    return Err(ArchiveError::DigestMismatch {
                        first_lsn: meta.first_lsn,
                        expected: meta.digest,
                        actual: verified.trailer.digest,
                    });
                }
                if !meta.matches_verified(&verified) {
                    return Err(ArchiveError::Corrupt(format!(
                        "local segment at LSN {} does not match manifest metadata",
                        meta.first_lsn
                    )));
                }
                stream_verified_file_records(file.as_ref(), &verified, start, &mut buf, &mut visit)?
            } else if meta.verified_remote {
                let store = remote.ok_or_else(|| {
                    ArchiveError::SecondCopy(format!(
                        "segment at LSN {} is evicted locally and no second copy was provided",
                        meta.first_lsn
                    ))
                })?;
                let key = SecondCopyKey {
                    partition: self.manifest.partition,
                    first_lsn: meta.first_lsn,
                    digest: meta.digest,
                };
                let bytes = store.get(&key)?;
                let verified = verify_segment_bytes(
                    &bytes,
                    Some(self.manifest.partition),
                    Some(self.manifest.incarnation),
                )?;
                if verified.trailer.digest != meta.digest {
                    return Err(ArchiveError::DigestMismatch {
                        first_lsn: meta.first_lsn,
                        expected: meta.digest,
                        actual: verified.trailer.digest,
                    });
                }
                if !meta.matches_verified(&verified) {
                    return Err(ArchiveError::Corrupt(format!(
                        "remote segment at LSN {} does not match manifest metadata",
                        meta.first_lsn
                    )));
                }
                stream_verified_slice_records(&bytes, &verified, start, &mut visit)?
            } else {
                return Err(ArchiveError::Corrupt(format!(
                    "segment {}..={} is neither local nor verified remote",
                    meta.first_lsn, meta.last_lsn
                )));
            };

            total = total.saturating_add(delivered);
            prev_last = Some((meta.last_lsn, meta.digest));
        }

        Ok(total)
    }

    /// Collects all verified records from `from_lsn` (`Lsn::ZERO` starts at
    /// `Lsn(1)`) into a `Vec`. Prefer [`restore_each`](Self::restore_each) for
    /// large archives.
    pub fn restore_records<S: SecondCopy + ?Sized>(
        &self,
        from_lsn: Lsn,
        remote: Option<&S>,
    ) -> Result<Vec<ArchivedRecord>, ArchiveError> {
        let mut out = Vec::new();
        self.restore_each(from_lsn, remote, |record| {
            out.push(record);
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns the durable in-memory [`Manifest`].
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the metadata of the newest closed segment, if any.
    pub fn last_closed(&self) -> Option<&SegmentMeta> {
        self.manifest.segments.last()
    }

    /// Returns the next contiguous [`Lsn`] expected by [`append`](Self::append),
    /// or `None` if `Lsn(u64::MAX)` has already been recorded.
    pub fn expected_next_lsn(&self) -> Option<Lsn> {
        let highest = match &self.open {
            Some(open) => open.last_lsn,
            None => self.manifest.highest_lsn(),
        };
        highest.0.checked_add(1).map(Lsn)
    }

    /// Returns the log release pin: `last_lsn` of the newest **closed** segment,
    /// or [`Lsn::ZERO`] if no segment has been closed yet.
    ///
    /// Unclosed staging `.part` records never advance `log_floor`.
    pub fn log_floor(&self) -> Lsn {
        self.manifest
            .segments
            .last()
            .map_or(Lsn::ZERO, |s| s.last_lsn)
    }

    /// Returns the number of unclosed records currently buffered in the staging
    /// `.part` file (`0` when no segment is open).
    pub fn open_record_count(&self) -> u64 {
        self.open.as_ref().map_or(0, |o| o.record_count)
    }

    /// Returns the total encoded byte size of all closed local `.zra` segments.
    pub fn local_bytes(&self) -> u64 {
        self.local_bytes
    }

    /// Returns the current [`ArchiveQuota`] snapshot.
    pub fn quota(&self) -> ArchiveQuota {
        ArchiveQuota::new(self.local_bytes, self.local_max_bytes)
    }

    /// Returns the current [`ArchiveHealth`] (`Ok`, `Degraded`, or `Full`).
    pub fn health(&self) -> ArchiveHealth {
        self.quota().health()
    }

    /// Returns `true` iff there are zero gap spans and every closed segment is
    /// present locally or verified in a second copy.
    pub fn is_whole(&self) -> bool {
        self.manifest.is_whole()
    }

    /// Returns `true` if a prior write, sync, rename, or remove failure latched
    /// this archive stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// Returns the latched stop reason if [`is_stopped`](Self::is_stopped) is `true`.
    pub fn stop_reason(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// Returns the current [`ArchiveHead`] summarizing the newest closed segment.
    pub fn head(&self) -> ArchiveHead {
        let (last_lsn, digest) = self
            .manifest
            .segments
            .last()
            .map_or((Lsn::ZERO, GENESIS_DIGEST), |s| (s.last_lsn, s.digest));
        ArchiveHead {
            partition: self.manifest.partition,
            incarnation: self.manifest.incarnation,
            last_lsn,
            digest,
            is_whole: self.manifest.is_whole(),
            segment_count: self.manifest.segments.len(),
            gap_count: self.manifest.gaps.len(),
        }
    }

    fn check_stopped(&self) -> Result<(), ArchiveError> {
        if let Some(reason) = &self.stopped {
            return Err(ArchiveError::Stopped(reason.clone()));
        }
        Ok(())
    }

    fn latch_io(&mut self, op: &str, err: io::Error) -> ArchiveError {
        self.open = None;
        if self.stopped.is_none() {
            self.stopped = Some(format!("{op}: {err}"));
        }
        ArchiveError::from_io(err)
    }

    fn find_segment_index(&self, first_lsn: Lsn) -> Result<usize, ArchiveError> {
        self.manifest
            .segments
            .binary_search_by_key(&first_lsn, |s| s.first_lsn)
            .map_err(|_| ArchiveError::NotFound(first_lsn))
    }

    fn remove_if_exists(&mut self, name: &str, op: &str) -> Result<(), ArchiveError> {
        let exists = self
            .dir
            .exists(name)
            .map_err(|err| self.latch_io(op, err))?;
        if exists {
            self.dir
                .remove(name)
                .map_err(|err| self.latch_io(op, err))?;
        }
        Ok(())
    }

    fn create_open_segment(
        &mut self,
        first_lsn: Lsn,
        first_timestamp: Timestamp,
    ) -> Result<OpenSegment, ArchiveError> {
        let part_name = part_file_name(first_lsn);
        self.remove_if_exists(&part_name, "remove stale staging segment")?;
        let mut file = self
            .dir
            .create(&part_name)
            .map_err(|err| self.latch_io("create staging segment", err))?;

        let prev_digest = self.manifest.next_prev_digest();
        let header = SegmentHeader {
            partition: self.manifest.partition,
            incarnation: self.manifest.incarnation,
            first_lsn,
            prev_digest,
        };
        let hdr_bytes = encode_segment_header(&header);
        if let Err(err) = file.write_at(0, &hdr_bytes) {
            return Err(self.latch_io("write segment header", err));
        }

        let mut hasher = Sha256::new();
        hasher.update(hdr_bytes);
        Ok(OpenSegment {
            file,
            first_lsn,
            last_lsn: first_lsn,
            record_count: 0,
            first_timestamp,
            last_timestamp: first_timestamp,
            prev_digest,
            write_offset: SEGMENT_HEADER_LEN as u64,
            hasher,
        })
    }

    fn prepare_close_segment(&self, open: &OpenSegment) -> Result<PreparedClose, ArchiveError> {
        if self.manifest.segments.len().saturating_add(1) > MAX_MANIFEST_SEGMENTS {
            return Err(ArchiveError::Config(format!(
                "manifest segment limit {MAX_MANIFEST_SEGMENTS} reached"
            )));
        }
        let next_gen = self
            .manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;

        let prefix = encode_trailer_prefix(
            open.record_count,
            open.last_lsn,
            open.first_timestamp,
            open.last_timestamp,
        );
        let mut hasher = open.hasher.clone();
        hasher.update(prefix);
        let digest: Digest = hasher.finalize().into();

        let mut trailer = [0u8; SEGMENT_TRAILER_LEN];
        trailer[..36].copy_from_slice(&prefix);
        trailer[36..].copy_from_slice(&digest);

        let byte_len = open.write_offset + SEGMENT_TRAILER_LEN as u64;
        let meta = SegmentMeta {
            first_lsn: open.first_lsn,
            last_lsn: open.last_lsn,
            record_count: open.record_count,
            byte_len,
            first_timestamp: open.first_timestamp,
            last_timestamp: open.last_timestamp,
            prev_digest: open.prev_digest,
            digest,
            local: true,
            verified_remote: false,
        };

        let mut next_manifest = self.manifest.clone();
        next_manifest.generation = next_gen;
        next_manifest.segments.push(meta);
        let encoded_manifest = encode_manifest(&next_manifest)?;

        Ok(PreparedClose {
            trailer,
            meta,
            next_manifest,
            encoded_manifest,
        })
    }

    fn commit_open_segment(
        &mut self,
        mut open: OpenSegment,
        prepared: PreparedClose,
    ) -> Result<SegmentMeta, ArchiveError> {
        if let Err(err) = open.file.write_at(open.write_offset, &prepared.trailer) {
            return Err(self.latch_io("write segment trailer", err));
        }
        if let Err(err) = open.file.sync() {
            return Err(self.latch_io("sync segment file", err));
        }
        drop(open.file);

        let part_name = part_file_name(prepared.meta.first_lsn);
        let seg_name = segment_file_name(prepared.meta.first_lsn);
        if let Err(err) = self.dir.rename(&part_name, &seg_name) {
            return Err(self.latch_io("rename segment file", err));
        }
        if let Err(err) = self.dir.sync() {
            return Err(self.latch_io("sync directory after segment rename", err));
        }

        self.write_manifest_bytes(&prepared.encoded_manifest)?;
        self.manifest = prepared.next_manifest;
        self.local_bytes = self.local_bytes.saturating_add(prepared.meta.byte_len);
        Ok(prepared.meta)
    }

    fn write_manifest_bytes(&mut self, bytes: &[u8]) -> Result<(), ArchiveError> {
        persist_manifest_raw(self.dir.as_ref(), bytes)
            .map_err(|err| self.latch_io("persist manifest", err))
    }

    fn read_verified_local_bytes(&self, meta: &SegmentMeta) -> Result<Vec<u8>, ArchiveError> {
        let name = segment_file_name(meta.first_lsn);
        let file = self.dir.open(&name).map_err(ArchiveError::from_io)?;
        let bytes = read_exact_len_file(file.as_ref(), meta.byte_len, &name)?;
        let verified = verify_segment_bytes(
            &bytes,
            Some(self.manifest.partition),
            Some(self.manifest.incarnation),
        )?;
        if verified.trailer.digest != meta.digest {
            return Err(ArchiveError::DigestMismatch {
                first_lsn: meta.first_lsn,
                expected: meta.digest,
                actual: verified.trailer.digest,
            });
        }
        if !meta.matches_verified(&verified) {
            return Err(ArchiveError::Corrupt(format!(
                "local segment {name} metadata does not match manifest"
            )));
        }
        Ok(bytes)
    }
}

fn remove_temp_entries(dir: &dyn Dir, entries: &[String]) -> io::Result<bool> {
    let mut removed_any = false;
    for name in entries {
        if name == MANIFEST_TMP || name.ends_with(PART_EXT) {
            dir.remove(name)?;
            removed_any = true;
        }
    }
    Ok(removed_any)
}

fn persist_manifest_raw(dir: &dyn Dir, bytes: &[u8]) -> io::Result<()> {
    if dir.exists(MANIFEST_TMP)? {
        dir.remove(MANIFEST_TMP)?;
    }
    let mut tmp = dir.create(MANIFEST_TMP)?;
    tmp.write_at(0, bytes)?;
    tmp.sync()?;
    drop(tmp);
    dir.rename(MANIFEST_TMP, MANIFEST_FILE)?;
    dir.sync()?;
    Ok(())
}

fn parse_segment_file_name(name: &str) -> Option<Lsn> {
    let rest = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_EXT)?;
    if rest.len() != 20 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok().map(Lsn)
}

fn compare_verified_against_manifest(
    meta: &SegmentMeta,
    prev_seg: Option<&SegmentMeta>,
    verified: &VerifiedSegment,
) -> Option<DamageSpan> {
    if let Some(prev) = prev_seg
        && prev.last_lsn.0.checked_add(1) == Some(meta.first_lsn.0)
        && verified.header.prev_digest != prev.digest
    {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: format!(
                "segment prev_digest at LSN {} does not equal predecessor digest ending at {}",
                meta.first_lsn, prev.last_lsn
            ),
        });
    }
    if verified.header.first_lsn == Lsn(1) && verified.header.prev_digest != GENESIS_DIGEST {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: "genesis segment on-disk prev_digest is non-zero".into(),
        });
    }
    if verified.trailer.digest != meta.digest {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::DigestMismatch,
            detail: format!(
                "segment at LSN {} on-disk digest differs from manifest",
                meta.first_lsn
            ),
        });
    }
    if !meta.matches_verified(verified) {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::Corrupt,
            detail: format!(
                "segment at LSN {} on-disk metadata differs from manifest",
                meta.first_lsn
            ),
        });
    }
    None
}

fn classify_local_verify_error(meta: &SegmentMeta, err: ArchiveError) -> DamageSpan {
    let kind = match &err {
        ArchiveError::DigestMismatch { .. } => DamageKind::DigestMismatch,
        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => DamageKind::IoError,
        _ => DamageKind::Corrupt,
    };
    DamageSpan {
        first_lsn: meta.first_lsn,
        last_lsn: meta.last_lsn,
        kind,
        detail: err.to_string(),
    }
}
