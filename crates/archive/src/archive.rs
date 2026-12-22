//! Per-partition immutable hash-chained archive manager and operator tools
//! (`verify_archive`, `head`, `compare_heads`, `restore_each`, `restore_records`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use zr_core::{Lsn, PartitionId, Timestamp};
use zr_io::{Dir, File};

use crate::error::ArchiveError;
use crate::format::{
    ACTIVE_MANIFEST_MAX_SEGMENTS, ArchivedRecord, CutPolicy, Digest, GENESIS_DIGEST, GapSpan,
    MANIFEST_FILE, MANIFEST_PAGE_MAX_SEGMENTS, MANIFEST_PAGE_TMP, MANIFEST_TMP, MAX_MANIFEST_BYTES,
    MAX_MANIFEST_GAPS, MAX_MANIFEST_PAGE_BYTES, MAX_MANIFEST_SEGMENTS, MAX_RECORD_BYTES, Manifest,
    ManifestPage, PART_EXT, RECORD_HEADER_LEN, SEGMENT_EXT, SEGMENT_HEADER_LEN,
    SEGMENT_OVERHEAD_LEN, SEGMENT_PREFIX, SEGMENT_TRAILER_LEN, STREAM_READ_BUF_LEN, SealedPrefix,
    SegmentHeader, SegmentMeta, VerifiedSegment, compute_manifest_page_chain_digest,
    decode_manifest, decode_manifest_page, encode_manifest, encode_manifest_page,
    encode_record_header, encode_segment_header, encode_trailer_prefix, manifest_page_file_name,
    parse_manifest_page_file_name, part_file_name, read_exact_len_file, read_whole_bounded,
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

/// Configuration for [`Archive::rebuild_from_second_copy`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RebuildConfig {
    /// Partition identifier to rebuild from the [`SecondCopy`] backend.
    pub partition: PartitionId,
    /// When `true`, writes verified `.zra` segment files into the target
    /// directory (`local = true, verified_remote = true`). When `false`,
    /// writes only `mpage-*.zrm` and `manifest.zrm` (`local = false,
    /// verified_remote = true`).
    pub hydrate_segments: bool,
    /// When `false`, fails closed if any missing LSN range (gap) is detected.
    pub allow_gaps: bool,
    /// Maximum segment entries placed in each sealed `mpage-*.zrm` page
    /// (`1..=MANIFEST_PAGE_MAX_SEGMENTS`).
    pub max_entries_per_manifest_page: usize,
}

impl RebuildConfig {
    /// Creates a fail-closed, metadata-only rebuild configuration using
    /// [`MANIFEST_PAGE_MAX_SEGMENTS`].
    pub const fn new(partition: PartitionId) -> Self {
        RebuildConfig {
            partition,
            hydrate_segments: false,
            allow_gaps: false,
            max_entries_per_manifest_page: MANIFEST_PAGE_MAX_SEGMENTS,
        }
    }

    /// Validates rebuild configuration bounds.
    pub fn validate(&self) -> Result<(), ArchiveError> {
        if self.max_entries_per_manifest_page == 0
            || self.max_entries_per_manifest_page > MANIFEST_PAGE_MAX_SEGMENTS
        {
            return Err(ArchiveError::Config(format!(
                "max_entries_per_manifest_page {} must be in 1..={MANIFEST_PAGE_MAX_SEGMENTS}",
                self.max_entries_per_manifest_page
            )));
        }
        Ok(())
    }
}

/// Summary returned by [`Archive::rebuild_from_second_copy`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RebuildReport {
    /// Chain head recorded in the rebuilt `manifest.zrm`.
    pub head: ArchiveHead,
    /// Cut policy recorded in the rebuilt `manifest.zrm`.
    pub cut_policy: CutPolicy,
    /// Whether an uploaded `manifest.zrm` snapshot was present in the second copy.
    pub used_remote_manifest: bool,
    /// Number of closed segments fetched and cryptographically verified.
    pub segments_verified: usize,
    /// Total encoded bytes fetched and verified across all segments.
    pub bytes_verified: u64,
    /// Number of verified `.zra` segment files materialized locally.
    pub segments_hydrated: usize,
    /// Total bytes of hydrated local `.zra` files.
    pub local_bytes_hydrated: u64,
    /// Number of sealed `mpage-*.zrm` pages written.
    pub pages_written: usize,
    /// Number of segments discovered in `remote.list` beyond the remote
    /// manifest's `highest_lsn()`.
    pub trailing_segments_recovered: usize,
    /// Synthesized missing LSN gap spans (non-empty only when `allow_gaps` is `true`).
    pub gaps: Vec<GapSpan>,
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

/// Verified index entry for one sealed `mpage-<first_lsn:020>-<last_lsn:020>.zrm`
/// page file discovered in an archive directory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedPageRef {
    /// Canonical `mpage-<first_lsn:020>-<last_lsn:020>.zrm` file name.
    pub file_name: String,
    /// First record [`Lsn`] covered by this page.
    pub first_lsn: Lsn,
    /// Last record [`Lsn`] covered by this page.
    pub last_lsn: Lsn,
    /// Number of segment entries in this page (`1..=MANIFEST_PAGE_MAX_SEGMENTS`).
    pub segment_count: u32,
    /// Sum of `byte_len` across segments in this page marked `local == true`.
    pub local_bytes: u64,
    /// `first_lsn` of the preceding page, or [`Lsn::ZERO`] for the first page.
    pub prev_page_first_lsn: Lsn,
    /// Immutable `chain_digest` of the preceding page, or [`GENESIS_DIGEST`] for the first page.
    pub prev_page_chain_digest: Digest,
    /// SHA-256 digest of the segment preceding `segments[0]`, or [`GENESIS_DIGEST`] at genesis.
    pub prev_segment_digest: Digest,
    /// Verified immutable `chain_digest` of this page.
    pub chain_digest: Digest,
    /// SHA-256 digest of the last segment in this page.
    pub last_segment_digest: Digest,
}

impl VerifiedPageRef {
    fn from_page(file_name: String, page: &ManifestPage) -> Self {
        let last_segment_digest = page
            .segments
            .last()
            .map_or(GENESIS_DIGEST, |seg| seg.digest);
        VerifiedPageRef {
            file_name,
            first_lsn: page.first_lsn,
            last_lsn: page.last_lsn,
            segment_count: page.segments.len() as u32,
            local_bytes: page.local_bytes(),
            prev_page_first_lsn: page.prev_page_first_lsn,
            prev_page_chain_digest: page.prev_page_chain_digest,
            prev_segment_digest: page.prev_segment_digest,
            chain_digest: page.chain_digest,
            last_segment_digest,
        }
    }
}

/// Verifies the complete sealed `mpage-*.zrm` page chain referenced by
/// `manifest.sealed` strictly read-only, returning the verified page index in
/// ascending [`Lsn`] order.
pub fn verify_dir_manifest_pages(
    dir: &dyn Dir,
    entries: &[String],
    manifest: &Manifest,
) -> Result<Vec<VerifiedPageRef>, ArchiveError> {
    let (pages, _, _) = load_verified_page_chain(dir, entries, manifest, true)?;
    Ok(pages)
}

/// Reads and verifies one sealed [`ManifestPage`] referenced by `page_ref`
/// against `manifest` and `page_ref.chain_digest`.
pub fn read_dir_manifest_page(
    dir: &dyn Dir,
    page_ref: &VerifiedPageRef,
    manifest: &Manifest,
) -> Result<ManifestPage, ArchiveError> {
    let file = dir
        .open(&page_ref.file_name)
        .map_err(ArchiveError::from_io)?;
    let bytes = read_whole_bounded(file.as_ref(), MAX_MANIFEST_PAGE_BYTES, &page_ref.file_name)?;
    drop(file);
    let page = decode_manifest_page(&bytes)?;
    if page.partition != manifest.partition || page.incarnation != manifest.incarnation {
        return Err(ArchiveError::Corrupt(format!(
            "{} identity ({}, {}) != manifest ({}, {})",
            page_ref.file_name,
            page.partition,
            page.incarnation,
            manifest.partition,
            manifest.incarnation
        )));
    }
    if page.first_lsn != page_ref.first_lsn
        || page.last_lsn != page_ref.last_lsn
        || page.segments.len() as u32 != page_ref.segment_count
        || page.chain_digest != page_ref.chain_digest
    {
        return Err(ArchiveError::Corrupt(format!(
            "{} metadata or chain_digest does not match verified page index",
            page_ref.file_name
        )));
    }
    Ok(page)
}

struct PreparedClose {
    trailer: [u8; SEGMENT_TRAILER_LEN],
    meta: SegmentMeta,
    next_manifest: Manifest,
    preencoded_manifest: Option<Vec<u8>>,
}

/// Fail-stop, hash-chained immutable archive for one partition stored in a
/// [`zr_io::Dir`].
///
/// Segments are staged in `seg-<first_lsn:020>.part`, synced, atomically
/// renamed to `seg-<first_lsn:020>.zra`, directory-synced, and then recorded
/// via an atomic `manifest.tmp` -> `manifest.zrm` commit. Contiguous gap-free
/// prefix batches automatically spill into sealed `mpage-*.zrm` page files so
/// `manifest.zrm` stays bounded (`<= 8 KiB`) and per-close cost stays O(1) at
/// millions of segments. Any write, sync, rename, remove, or directory-sync
/// error latches the archive stopped without retrying.
pub struct Archive {
    dir: Arc<dyn Dir>,
    local_max_bytes: u64,
    manifest: Manifest,
    pages: Vec<VerifiedPageRef>,
    local_bytes: u64,
    open: Option<OpenSegment>,
    stopped: Option<String>,
}

impl Archive {
    /// Opens an existing archive directory or initializes a new empty manifest.
    ///
    /// Validation runs strictly before any file deletion: if `manifest.zrm` or
    /// any referenced `mpage-*.zrm` page is corrupt or mismatches `config`, or
    /// if `manifest.zrm` is absent while any `seg-*.zra` or `mpage-*.zrm` file
    /// exists, opening returns an error without removing `manifest.tmp`,
    /// `mpage.tmp`, or `*.part`. Once validated, leftover staging files and
    /// unreferenced `mpage-*.zrm` or `seg-*.zra` files left by an interrupted
    /// close, page coalesce, or local eviction are removed and the directory is
    /// synced. Legacy `0.3.1` v1 manifests with more than
    /// [`ACTIVE_MANIFEST_MAX_SEGMENTS`] contiguous prefix segments are
    /// automatically compacted into sealed `mpage-*.zrm` pages.
    pub fn open(dir: Arc<dyn Dir>, config: ArchiveConfig) -> Result<Self, ArchiveError> {
        config.validate()?;
        let mut entries = dir.list().map_err(ArchiveError::from_io)?;
        entries.sort();

        let (mut manifest, pages) = if dir.exists(MANIFEST_FILE).map_err(ArchiveError::from_io)? {
            let file = dir.open(MANIFEST_FILE).map_err(ArchiveError::from_io)?;
            let bytes = read_whole_bounded(file.as_ref(), MAX_MANIFEST_BYTES, MANIFEST_FILE)?;
            drop(file);
            let mut manifest = decode_manifest(&bytes)?;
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

            let (pages, local_sealed_lsns, computed_sealed_local_bytes) =
                load_verified_page_chain(dir.as_ref(), &entries, &manifest, false)?;

            if manifest.sealed.local_bytes != computed_sealed_local_bytes {
                manifest.sealed.local_bytes = computed_sealed_local_bytes;
                if let Some(next_gen) = manifest.generation.checked_add(1) {
                    manifest.generation = next_gen;
                }
                let encoded = encode_manifest(&manifest)?;
                persist_manifest_raw(dir.as_ref(), &encoded).map_err(ArchiveError::from_io)?;
            }

            let referenced_pages: BTreeSet<&str> =
                pages.iter().map(|p| p.file_name.as_str()).collect();
            let mut removed_any =
                remove_temp_entries(dir.as_ref(), &entries).map_err(ArchiveError::from_io)?;
            for name in &entries {
                if parse_manifest_page_file_name(name).is_some() {
                    if !referenced_pages.contains(name.as_str()) {
                        dir.remove(name).map_err(ArchiveError::from_io)?;
                        removed_any = true;
                    }
                } else if let Some(first_lsn) = parse_segment_file_name(name) {
                    let keep = if first_lsn <= manifest.sealed.last_lsn {
                        local_sealed_lsns.binary_search(&first_lsn).is_ok()
                    } else {
                        manifest
                            .segments
                            .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                            .ok()
                            .is_some_and(|idx| manifest.segments[idx].local)
                    };
                    if !keep {
                        dir.remove(name).map_err(ArchiveError::from_io)?;
                        removed_any = true;
                    }
                }
            }
            if removed_any {
                dir.sync().map_err(ArchiveError::from_io)?;
            }
            (manifest, pages)
        } else {
            if entries.iter().any(|name| {
                parse_segment_file_name(name).is_some()
                    || parse_manifest_page_file_name(name).is_some()
            }) {
                return Err(ArchiveError::Corrupt(
                    "manifest.zrm is missing while closed segment or manifest page files exist"
                        .into(),
                ));
            }
            let manifest = Manifest::empty(config.partition, config.incarnation, config.cut_policy);
            let encoded = encode_manifest(&manifest)?;
            remove_temp_entries(dir.as_ref(), &entries).map_err(ArchiveError::from_io)?;
            persist_manifest_raw(dir.as_ref(), &encoded).map_err(ArchiveError::from_io)?;
            (manifest, Vec::new())
        };

        let local_bytes = manifest.local_bytes();
        let mut archive = Archive {
            dir,
            local_max_bytes: config.local_max_bytes,
            manifest: Manifest::empty(config.partition, config.incarnation, config.cut_policy),
            pages,
            local_bytes,
            open: None,
            stopped: None,
        };
        if eligible_prefix_len(&manifest) > ACTIVE_MANIFEST_MAX_SEGMENTS
            && let Some(next_gen) = manifest.generation.checked_add(1)
        {
            manifest.generation = next_gen;
            archive.commit_manifest_with_spill(manifest, None)?;
        } else {
            archive.manifest = manifest;
        }
        archive.local_bytes = archive.manifest.local_bytes();
        Ok(archive)
    }

    /// Rebuilds a partition's local `manifest.zrm` (plus sealed `mpage-*.zrm`
    /// pages and optionally hydrated `.zra` segment files) purely from a
    /// [`SecondCopy`] backend.
    ///
    /// Requires `dir` to be completely empty so an existing archive is never
    /// clobbered. Combines any uploaded `manifest.zrm` from
    /// `remote.get_manifest(cfg.partition)` with the full object listing from
    /// `remote.list(cfg.partition)` so trailing segments uploaded after a stale
    /// manifest — or an entire partition with no remote manifest — are still
    /// recovered and cryptographically verified end to end. Fails closed on
    /// corruption, broken SHA-256 links, duplicate/overlapping spans, or
    /// missing LSN ranges (unless `cfg.allow_gaps` is `true`).
    pub fn rebuild_from_second_copy(
        dir: Arc<dyn Dir>,
        cfg: RebuildConfig,
        remote: &dyn SecondCopy,
    ) -> Result<RebuildReport, ArchiveError> {
        cfg.validate()?;
        let entries = dir.list().map_err(ArchiveError::from_io)?;
        if !entries.is_empty() {
            return Err(ArchiveError::Config(format!(
                "rebuild target directory is not empty ({} entries present)",
                entries.len()
            )));
        }

        let remote_manifest = match remote.get_manifest(cfg.partition)? {
            Some(bytes) => {
                let decoded = decode_manifest(&bytes)?;
                if decoded.partition != cfg.partition {
                    return Err(ArchiveError::Corrupt(format!(
                        "remote manifest partition {} != requested {}",
                        decoded.partition, cfg.partition
                    )));
                }
                Some(decoded)
            }
            None => None,
        };
        let used_remote_manifest = remote_manifest.is_some();

        let mut keys = remote.list(cfg.partition)?;
        keys.sort_by(|a, b| {
            a.first_lsn
                .cmp(&b.first_lsn)
                .then_with(|| a.digest.cmp(&b.digest))
        });

        if keys.is_empty() {
            let Some(rm) = remote_manifest else {
                return Err(ArchiveError::SecondCopy(format!(
                    "no segments or manifest found in second copy for partition {}",
                    cfg.partition
                )));
            };
            if rm.total_segment_count() > 0 || !rm.gaps.is_empty() {
                return Err(ArchiveError::SecondCopy(format!(
                    "remote manifest for partition {} claims {} segment(s) and {} gap(s), but second copy lists no segments",
                    cfg.partition,
                    rm.total_segment_count(),
                    rm.gaps.len()
                )));
            }
            let manifest = Manifest {
                partition: rm.partition,
                incarnation: rm.incarnation,
                cut_policy: rm.cut_policy,
                generation: rm.generation.saturating_add(1),
                sealed: SealedPrefix::default(),
                segments: Vec::new(),
                gaps: Vec::new(),
            };
            let encoded = encode_manifest(&manifest)?;
            persist_manifest_raw(dir.as_ref(), &encoded).map_err(ArchiveError::from_io)?;
            return Ok(RebuildReport {
                head: manifest_head_summary(&manifest),
                cut_policy: manifest.cut_policy,
                used_remote_manifest: true,
                segments_verified: 0,
                bytes_verified: 0,
                segments_hydrated: 0,
                local_bytes_hydrated: 0,
                pages_written: 0,
                trailing_segments_recovered: 0,
                gaps: Vec::new(),
            });
        }

        let mut expected_incarnation = remote_manifest.as_ref().map(|m| m.incarnation);
        let rm_inline_by_lsn: BTreeMap<Lsn, SegmentMeta> = remote_manifest
            .as_ref()
            .map(|m| {
                m.segments
                    .iter()
                    .copied()
                    .map(|s| (s.first_lsn, s))
                    .collect()
            })
            .unwrap_or_default();

        let mut segments: Vec<SegmentMeta> = Vec::with_capacity(keys.len());
        let mut hydrated_files: Vec<String> = Vec::new();
        let mut bytes_verified = 0u64;
        let mut segments_hydrated = 0usize;
        let mut local_bytes_hydrated = 0u64;

        let build_result: Result<(Vec<GapSpan>, usize, u64, CutPolicy, usize), ArchiveError> =
            (|| {
                for key in &keys {
                    if key.partition != cfg.partition {
                        return Err(ArchiveError::Corrupt(format!(
                            "listed segment {} belongs to partition {}, expected {}",
                            key.object_name(),
                            key.partition,
                            cfg.partition
                        )));
                    }
                    let max_bytes = rm_inline_by_lsn
                        .get(&key.first_lsn)
                        .filter(|meta| meta.digest == key.digest)
                        .map(|meta| meta.byte_len)
                        .unwrap_or_else(|| {
                            const MAX_SINGLE_RECORD_SEGMENT_BYTES: u64 =
                                (MAX_RECORD_BYTES + SEGMENT_OVERHEAD_LEN + RECORD_HEADER_LEN)
                                    as u64;
                            remote_manifest
                                .as_ref()
                                .map_or(MAX_SINGLE_RECORD_SEGMENT_BYTES, |m| {
                                    m.cut_policy
                                        .max_segment_bytes
                                        .max(MAX_SINGLE_RECORD_SEGMENT_BYTES)
                                })
                        });
                    let bytes = remote.get_bounded(key, max_bytes)?;
                    let verified =
                        verify_segment_bytes(&bytes, Some(cfg.partition), expected_incarnation)?;
                    if verified.header.first_lsn != key.first_lsn {
                        return Err(ArchiveError::Corrupt(format!(
                            "segment {} header first_lsn {} != key first_lsn {}",
                            key.object_name(),
                            verified.header.first_lsn,
                            key.first_lsn
                        )));
                    }
                    if verified.trailer.digest != key.digest {
                        return Err(ArchiveError::DigestMismatch {
                            first_lsn: key.first_lsn,
                            expected: key.digest,
                            actual: verified.trailer.digest,
                        });
                    }
                    if expected_incarnation.is_none() {
                        expected_incarnation = Some(verified.header.incarnation);
                    }
                    if let Some(rm_meta) = rm_inline_by_lsn.get(&verified.header.first_lsn)
                        && !rm_meta.matches_verified(&verified)
                    {
                        return Err(ArchiveError::Corrupt(format!(
                            "remote segment {} disagrees with uploaded manifest metadata",
                            key.object_name()
                        )));
                    }
                    if let Some(prev) = segments.last() {
                        if prev.first_lsn == verified.header.first_lsn {
                            return Err(ArchiveError::Corrupt(format!(
                                "duplicate segment objects in second copy at first_lsn {}",
                                key.first_lsn
                            )));
                        }
                        if prev.last_lsn >= verified.header.first_lsn {
                            return Err(ArchiveError::Corrupt(format!(
                                "overlapping segments {}..={} and {}..={} in second copy",
                                prev.first_lsn,
                                prev.last_lsn,
                                verified.header.first_lsn,
                                verified.trailer.last_lsn
                            )));
                        }
                    }

                    let meta = verified.to_meta(cfg.hydrate_segments, true);
                    if cfg.hydrate_segments {
                        let part_name = part_file_name(meta.first_lsn);
                        let seg_name = segment_file_name(meta.first_lsn);
                        let mut part = dir.create(&part_name).map_err(ArchiveError::from_io)?;
                        if let Err(err) = part.write_at(0, &bytes) {
                            drop(part);
                            let _ = dir.remove(&part_name);
                            return Err(ArchiveError::from_io(err));
                        }
                        if let Err(err) = part.sync() {
                            drop(part);
                            let _ = dir.remove(&part_name);
                            return Err(ArchiveError::from_io(err));
                        }
                        drop(part);
                        if let Err(err) = dir.rename(&part_name, &seg_name) {
                            let _ = dir.remove(&part_name);
                            return Err(ArchiveError::from_io(err));
                        }
                        hydrated_files.push(seg_name);
                        segments_hydrated += 1;
                        local_bytes_hydrated = local_bytes_hydrated.saturating_add(meta.byte_len);
                    }

                    bytes_verified = bytes_verified.saturating_add(meta.byte_len);
                    segments.push(meta);
                }

                if let Some(ref rm) = remote_manifest
                    && rm.sealed.segment_count > 0
                    && let Some(matched) =
                        segments.iter().find(|s| s.last_lsn == rm.sealed.last_lsn)
                    && matched.digest != rm.sealed.last_digest
                {
                    return Err(ArchiveError::Corrupt(format!(
                        "remote segment ending at {} disagrees with uploaded manifest sealed last_digest",
                        rm.sealed.last_lsn
                    )));
                }

                let mut gaps = Vec::new();
                let first = segments[0];
                if first.first_lsn == Lsn(1) {
                    if first.prev_digest != GENESIS_DIGEST {
                        return Err(ArchiveError::Corrupt(
                            "genesis segment in second copy has non-zero prev_digest".into(),
                        ));
                    }
                } else {
                    if first.prev_digest == GENESIS_DIGEST {
                        return Err(ArchiveError::Corrupt(format!(
                            "non-genesis segment at LSN {} in second copy has zero prev_digest",
                            first.first_lsn
                        )));
                    }
                    gaps.push(GapSpan {
                        first_lsn: Lsn(1),
                        last_lsn: Lsn(first.first_lsn.0 - 1),
                        end_digest: first.prev_digest,
                    });
                }

                for pair in segments.windows(2) {
                    let prev = pair[0];
                    let curr = pair[1];
                    if prev.last_lsn.0.checked_add(1) == Some(curr.first_lsn.0) {
                        if curr.prev_digest != prev.digest {
                            return Err(ArchiveError::Corrupt(format!(
                                "broken SHA-256 chain in second copy between {} and {}",
                                prev.last_lsn, curr.first_lsn
                            )));
                        }
                    } else {
                        if curr.prev_digest == GENESIS_DIGEST {
                            return Err(ArchiveError::Corrupt(format!(
                                "segment at LSN {} after missing range in second copy has zero prev_digest",
                                curr.first_lsn
                            )));
                        }
                        gaps.push(GapSpan {
                            first_lsn: Lsn(prev.last_lsn.0 + 1),
                            last_lsn: Lsn(curr.first_lsn.0 - 1),
                            end_digest: curr.prev_digest,
                        });
                    }
                }

                let mut trailing_segments_recovered = 0usize;
                if let Some(ref rm) = remote_manifest {
                    let rm_high = rm.highest_lsn();
                    trailing_segments_recovered =
                        segments.iter().filter(|s| s.first_lsn > rm_high).count();
                    let last_seg = segments[segments.len() - 1];
                    if rm_high > last_seg.last_lsn {
                        let end_digest =
                            if rm.segments.last().is_some_and(|s| s.last_lsn == rm_high) {
                                rm.segments.last().map_or(GENESIS_DIGEST, |s| s.digest)
                            } else if rm.sealed.last_lsn == rm_high {
                                rm.sealed.last_digest
                            } else {
                                rm.gaps.last().map_or(GENESIS_DIGEST, |g| g.end_digest)
                            };
                        gaps.push(GapSpan {
                            first_lsn: Lsn(last_seg.last_lsn.0 + 1),
                            last_lsn: rm_high,
                            end_digest,
                        });
                    }
                }

                if gaps.len() > MAX_MANIFEST_GAPS {
                    return Err(ArchiveError::Config(format!(
                        "synthesized gap count {} exceeds limit {MAX_MANIFEST_GAPS}",
                        gaps.len()
                    )));
                }
                if !gaps.is_empty() && !cfg.allow_gaps {
                    return Err(ArchiveError::Corrupt(format!(
                        "second copy has {} missing LSN gap span(s) (first: {}..={})",
                        gaps.len(),
                        gaps[0].first_lsn,
                        gaps[0].last_lsn
                    )));
                }

                let incarnation = expected_incarnation.unwrap_or(0);
                let cut_policy = remote_manifest
                    .as_ref()
                    .map(|m| m.cut_policy)
                    .unwrap_or_default();
                Ok((
                    gaps,
                    trailing_segments_recovered,
                    incarnation,
                    cut_policy,
                    segments.len(),
                ))
            })();

        let (gaps, trailing_segments_recovered, incarnation, cut_policy, segments_verified) =
            match build_result {
                Ok(ok) => ok,
                Err(err) => {
                    for name in &hydrated_files {
                        let _ = dir.remove(name);
                    }
                    return Err(err);
                }
            };

        let prefix_len = match gaps.first() {
            None => segments.len(),
            Some(first_gap) => segments.partition_point(|s| s.last_lsn < first_gap.first_lsn),
        };
        let spill_trigger = cfg
            .max_entries_per_manifest_page
            .min(ACTIVE_MANIFEST_MAX_SEGMENTS);
        let to_spill = if prefix_len > spill_trigger {
            prefix_len - 1
        } else {
            0
        };
        let inline_count = segments.len() - to_spill;
        if inline_count > MAX_MANIFEST_SEGMENTS {
            for name in &hydrated_files {
                let _ = dir.remove(name);
            }
            return Err(ArchiveError::Config(format!(
                "manifest inline segment count {inline_count} exceeds limit {MAX_MANIFEST_SEGMENTS} behind unfilled gap"
            )));
        }

        let mut pages_written = 0usize;
        let mut written_pages: Vec<String> = Vec::new();
        let mut prev_page_first_lsn = Lsn::ZERO;
        let mut prev_page_chain_digest = GENESIS_DIGEST;
        let mut prev_segment_digest = GENESIS_DIGEST;
        let mut spilled_local_bytes = 0u64;
        let mut sealed = SealedPrefix::default();

        if to_spill > 0 {
            let mut cursor = 0usize;
            while cursor < to_spill {
                let take = (to_spill - cursor).min(cfg.max_entries_per_manifest_page);
                let chunk = &segments[cursor..cursor + take];
                cursor += take;

                let first_lsn = chunk[0].first_lsn;
                let last_lsn = chunk[chunk.len() - 1].last_lsn;
                let chain_digest = compute_manifest_page_chain_digest(
                    cfg.partition,
                    incarnation,
                    first_lsn,
                    last_lsn,
                    prev_page_first_lsn,
                    &prev_page_chain_digest,
                    &prev_segment_digest,
                    chunk,
                );
                let page = ManifestPage {
                    partition: cfg.partition,
                    incarnation,
                    first_lsn,
                    last_lsn,
                    prev_page_first_lsn,
                    prev_page_chain_digest,
                    prev_segment_digest,
                    chain_digest,
                    segments: chunk.to_vec(),
                };
                let page_name = manifest_page_file_name(first_lsn, last_lsn);
                let encoded_page = match encode_manifest_page(&page) {
                    Ok(b) => b,
                    Err(err) => {
                        cleanup_files(dir.as_ref(), &written_pages, &hydrated_files);
                        return Err(err);
                    }
                };
                if let Err(err) =
                    write_page_raw_no_dir_sync(dir.as_ref(), &page_name, &encoded_page)
                {
                    cleanup_files(dir.as_ref(), &written_pages, &hydrated_files);
                    return Err(ArchiveError::from_io(err));
                }
                written_pages.push(page_name);
                pages_written += 1;
                spilled_local_bytes = spilled_local_bytes.saturating_add(page.local_bytes());
                prev_page_first_lsn = first_lsn;
                prev_page_chain_digest = chain_digest;
                prev_segment_digest = chunk[chunk.len() - 1].digest;
            }
            sealed = SealedPrefix {
                segment_count: to_spill as u64,
                page_count: pages_written as u64,
                last_lsn: segments[to_spill - 1].last_lsn,
                last_digest: prev_segment_digest,
                local_bytes: spilled_local_bytes,
                head_page_first_lsn: prev_page_first_lsn,
                head_page_chain_digest: prev_page_chain_digest,
            };
        }

        if (cfg.hydrate_segments || pages_written > 0)
            && let Err(err) = dir.sync()
        {
            cleanup_files(dir.as_ref(), &written_pages, &hydrated_files);
            return Err(ArchiveError::from_io(err));
        }

        let inline_segments = segments.split_off(to_spill);
        let generation = remote_manifest
            .as_ref()
            .map_or(1, |m| m.generation.saturating_add(1));
        let manifest = Manifest {
            partition: cfg.partition,
            incarnation,
            cut_policy,
            generation,
            sealed,
            segments: inline_segments,
            gaps: gaps.clone(),
        };
        let encoded_manifest = match encode_manifest(&manifest) {
            Ok(b) => b,
            Err(err) => {
                cleanup_files(dir.as_ref(), &written_pages, &hydrated_files);
                return Err(err);
            }
        };
        if let Err(err) = persist_manifest_raw(dir.as_ref(), &encoded_manifest) {
            cleanup_files(dir.as_ref(), &written_pages, &hydrated_files);
            return Err(ArchiveError::from_io(err));
        }

        Ok(RebuildReport {
            head: manifest_head_summary(&manifest),
            cut_policy,
            used_remote_manifest,
            segments_verified,
            bytes_verified,
            segments_hydrated,
            local_bytes_hydrated,
            pages_written,
            trailing_segments_recovered,
            gaps,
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
        let added_segments = usize::from(close_before).saturating_add(1);
        if projected_inline_segments_after_spill(&self.manifest, added_segments)
            > MAX_MANIFEST_SEGMENTS
        {
            return Err(ArchiveError::Config(format!(
                "manifest inline segment limit {MAX_MANIFEST_SEGMENTS} reached behind unfilled gap"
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
        let meta = self.find_segment_meta(first_lsn)?;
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
        let readback = remote.get_bounded(&key, meta.byte_len)?;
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

        let mut pending_sealed_page: Option<(String, Vec<u8>)> = None;
        let next = if !meta.verified_remote {
            let next_gen = self
                .manifest
                .generation
                .checked_add(1)
                .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
            let mut next = self.manifest.clone();
            next.generation = next_gen;
            if first_lsn > self.manifest.sealed.last_lsn {
                let idx = self.find_inline_segment_index(first_lsn)?;
                next.segments[idx].verified_remote = true;
            } else {
                let page_idx = self.find_page_index_containing(first_lsn)?;
                let mut page = self.load_page(page_idx)?;
                let seg_idx = page
                    .segments
                    .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                    .map_err(|_| ArchiveError::NotFound(first_lsn))?;
                page.segments[seg_idx].verified_remote = true;
                let encoded_page = encode_manifest_page(&page)?;
                let page_name = self.pages[page_idx].file_name.clone();
                pending_sealed_page = Some((page_name, encoded_page));
            }
            Some(next)
        } else {
            None
        };

        let remote_manifest =
            normalize_manifest_for_remote(next.as_ref().unwrap_or(&self.manifest));
        let encoded_remote = encode_manifest(&remote_manifest)?;
        remote.put_manifest(self.manifest.partition, &encoded_remote)?;

        if let Some(next) = next {
            let encoded_manifest = encode_manifest(&next)?;
            if let Some((page_name, encoded_page)) = pending_sealed_page {
                self.write_page_bytes(&page_name, &encoded_page)?;
            }
            self.write_manifest_bytes(&encoded_manifest)?;
            self.manifest = next;
        }

        Ok(key)
    }

    /// Removes the local `.zra` file for the closed segment starting at
    /// `first_lsn` and returns the freed byte count.
    ///
    /// Eviction is strictly forbidden unless `verified_remote == true` is
    /// already durably recorded via [`copy_and_verify`](Self::copy_and_verify).
    /// To stay crash-safe, the manifest (and any containing sealed `mpage-*.zrm`
    /// page) is durably updated with `local = false` **before** the local file
    /// is deleted and the directory is synced.
    pub fn evict_local(&mut self, first_lsn: Lsn) -> Result<u64, ArchiveError> {
        self.check_stopped()?;
        let meta = self.find_segment_meta(first_lsn)?;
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

        let next_gen = self
            .manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;

        if first_lsn > self.manifest.sealed.last_lsn {
            let idx = self.find_inline_segment_index(first_lsn)?;
            let mut next = self.manifest.clone();
            next.generation = next_gen;
            next.segments[idx].local = false;
            let encoded = encode_manifest(&next)?;
            self.write_manifest_bytes(&encoded)?;
            self.manifest = next;
        } else {
            let page_idx = self.find_page_index_containing(first_lsn)?;
            let mut page = self.load_page(page_idx)?;
            let seg_idx = page
                .segments
                .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                .map_err(|_| ArchiveError::NotFound(first_lsn))?;
            page.segments[seg_idx].local = false;
            let new_page_local_bytes = page.local_bytes();
            let encoded_page = encode_manifest_page(&page)?;

            let mut next = self.manifest.clone();
            next.generation = next_gen;
            next.sealed.local_bytes = next.sealed.local_bytes.saturating_sub(meta.byte_len);
            let encoded_manifest = encode_manifest(&next)?;
            let page_name = self.pages[page_idx].file_name.clone();
            self.write_page_bytes(&page_name, &encoded_page)?;
            self.pages[page_idx].local_bytes = new_page_local_bytes;
            self.write_manifest_bytes(&encoded_manifest)?;
            self.manifest = next;
        }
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
        if first_lsn <= self.manifest.sealed.last_lsn {
            let page_idx = self.find_page_index_containing(first_lsn).map_err(|_| {
                ArchiveError::RepairRejected(format!(
                    "candidate segment at LSN {first_lsn} does not match any sealed page"
                ))
            })?;
            let mut page = self.load_page(page_idx)?;
            let seg_idx = page
                .segments
                .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                .map_err(|_| {
                    ArchiveError::RepairRejected(format!(
                        "candidate segment at LSN {first_lsn} does not match sealed manifest entry"
                    ))
                })?;
            let existing = page.segments[seg_idx];
            if !existing.matches_verified(&verified) {
                return Err(ArchiveError::RepairRejected(format!(
                    "candidate segment at LSN {first_lsn} does not match manifest metadata"
                )));
            }
            let next_gen = self
                .manifest
                .generation
                .checked_add(1)
                .ok_or_else(|| ArchiveError::Config("manifest generation overflow".into()))?;
            let added = if existing.local { 0 } else { existing.byte_len };
            page.segments[seg_idx].local = true;
            let updated = page.segments[seg_idx];
            let new_page_local_bytes = page.local_bytes();
            let encoded_page = if existing.local {
                None
            } else {
                Some(encode_manifest_page(&page)?)
            };
            let mut next = self.manifest.clone();
            next.generation = next_gen;
            next.sealed.local_bytes = next.sealed.local_bytes.saturating_add(added);
            let encoded_manifest = encode_manifest(&next)?;

            self.stage_and_rename_segment_bytes(first_lsn, bytes)?;
            if let Some(ref page_bytes) = encoded_page {
                let page_name = self.pages[page_idx].file_name.clone();
                self.write_page_bytes(&page_name, page_bytes)?;
                self.pages[page_idx].local_bytes = new_page_local_bytes;
            }
            self.write_manifest_bytes(&encoded_manifest)?;
            self.manifest = next;
            self.local_bytes = self.local_bytes.saturating_add(added);
            return Ok(updated);
        }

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
                    } else if insert_idx == 0
                        && self.manifest.sealed.segment_count > 0
                        && self.manifest.sealed.last_lsn.0.checked_add(1) == Some(first_lsn.0)
                    {
                        if verified.header.prev_digest != self.manifest.sealed.last_digest {
                            return Err(ArchiveError::RepairRejected(format!(
                                "candidate prev_digest does not chain to sealed prefix ending at {}",
                                self.manifest.sealed.last_lsn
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

                let reserved_open = usize::from(self.open.is_some());
                if projected_inline_segments_after_spill(&next, reserved_open)
                    > MAX_MANIFEST_SEGMENTS
                {
                    return Err(ArchiveError::Config(format!(
                        "manifest inline segment limit {MAX_MANIFEST_SEGMENTS} reached behind unfilled gap"
                    )));
                }
                (next, meta, meta.byte_len)
            }
        };

        let preencoded = if eligible_prefix_len(&next_manifest) <= ACTIVE_MANIFEST_MAX_SEGMENTS {
            Some(encode_manifest(&next_manifest)?)
        } else {
            None
        };

        self.stage_and_rename_segment_bytes(new_meta.first_lsn, bytes)?;
        self.commit_manifest_with_spill(next_manifest, preencoded)?;
        self.local_bytes = self.local_bytes.saturating_add(added_local_bytes);
        Ok(new_meta)
    }

    /// Looks up the durable [`SegmentMeta`] for the closed segment starting at
    /// `first_lsn` across both active tail segments and sealed `mpage-*.zrm`
    /// pages.
    pub fn find_segment_meta(&self, first_lsn: Lsn) -> Result<SegmentMeta, ArchiveError> {
        if first_lsn == Lsn::ZERO {
            return Err(ArchiveError::NotFound(first_lsn));
        }
        if first_lsn > self.manifest.sealed.last_lsn {
            let idx = self.find_inline_segment_index(first_lsn)?;
            return Ok(self.manifest.segments[idx]);
        }
        let page_idx = self.find_page_index_containing(first_lsn)?;
        let page = self.load_page(page_idx)?;
        let seg_idx = page
            .segments
            .binary_search_by_key(&first_lsn, |s| s.first_lsn)
            .map_err(|_| ArchiveError::NotFound(first_lsn))?;
        Ok(page.segments[seg_idx])
    }

    /// Finds the closed segment whose `[first_lsn, last_lsn]` range contains
    /// `target_lsn` across both active tail segments and sealed `mpage-*.zrm`
    /// pages, or `Ok(None)` when `target_lsn` is unclosed or lies in a gap.
    pub fn find_segment_containing(
        &self,
        target_lsn: Lsn,
    ) -> Result<Option<SegmentMeta>, ArchiveError> {
        if target_lsn == Lsn::ZERO {
            return Ok(None);
        }
        if target_lsn > self.manifest.sealed.last_lsn {
            return Ok(find_containing_in_slice(
                &self.manifest.segments,
                target_lsn,
            ));
        }
        let page_idx = self.pages.partition_point(|p| p.last_lsn < target_lsn);
        let Some(page_ref) = self.pages.get(page_idx) else {
            return Ok(None);
        };
        if target_lsn < page_ref.first_lsn {
            return Ok(None);
        }
        let page = self.load_page(page_idx)?;
        Ok(find_containing_in_slice(&page.segments, target_lsn))
    }

    /// Visits closed segments with `last_lsn >= from_lsn` in ascending [`Lsn`]
    /// order, jumping directly in `O(log P)` to the first sealed page with
    /// `last_lsn >= from_lsn` and stopping early when `visit` returns `Ok(false)`.
    pub fn visit_segments_from(
        &self,
        from_lsn: Lsn,
        mut visit: impl FnMut(SegmentMeta) -> Result<bool, ArchiveError>,
    ) -> Result<(), ArchiveError> {
        if from_lsn <= self.manifest.sealed.last_lsn {
            let start_page = self.pages.partition_point(|p| p.last_lsn < from_lsn);
            for page_idx in start_page..self.pages.len() {
                let page = self.load_page(page_idx)?;
                let start_seg = page.segments.partition_point(|s| s.last_lsn < from_lsn);
                for &meta in &page.segments[start_seg..] {
                    if !visit(meta)? {
                        return Ok(());
                    }
                }
            }
        }
        let start_inline = self
            .manifest
            .segments
            .partition_point(|s| s.last_lsn < from_lsn);
        for &meta in &self.manifest.segments[start_inline..] {
            if !visit(meta)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Reads and verifies the complete local bytes of the closed segment
    /// starting at `first_lsn` (for example, to answer a peer repair request).
    pub fn read_segment_bytes(&self, first_lsn: Lsn) -> Result<Vec<u8>, ArchiveError> {
        let meta = self.find_segment_meta(first_lsn)?;
        if !meta.local {
            return Err(ArchiveError::NotFound(first_lsn));
        }
        self.read_verified_local_bytes(&meta)
    }

    /// Streams every closed segment in the manifest (across sealed `mpage-*.zrm`
    /// pages and active inline tail segments), checking its full SHA-256 digest
    /// and `prev_digest` chain link with a single 64 KiB read buffer.
    ///
    /// Recorded gaps and damaged, missing, or unchained segments (or corrupted
    /// sealed manifest pages) are reported with their exact `[first_lsn,
    /// last_lsn]` bounds. Evicted remote-only segments are fetched and verified
    /// when `remote` is `Some`, or counted in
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

        for page_idx in 0..self.pages.len() {
            let page_ref = &self.pages[page_idx];
            match self.load_page(page_idx) {
                Ok(page) => {
                    for &meta in &page.segments {
                        self.verify_one_segment_meta(
                            meta,
                            remote,
                            &mut buf,
                            &mut prev_seg,
                            &mut segments_checked,
                            &mut bytes_checked,
                            &mut remote_only_unchecked,
                            &mut damage,
                        );
                    }
                }
                Err(err) => {
                    let kind = match &err {
                        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => DamageKind::IoError,
                        _ => DamageKind::Corrupt,
                    };
                    damage.push(DamageSpan {
                        first_lsn: page_ref.first_lsn,
                        last_lsn: page_ref.last_lsn,
                        kind,
                        detail: format!("sealed manifest page {}: {err}", page_ref.file_name),
                    });
                    prev_seg = None;
                }
            }
        }

        for &meta in &self.manifest.segments {
            self.verify_one_segment_meta(
                meta,
                remote,
                &mut buf,
                &mut prev_seg,
                &mut segments_checked,
                &mut bytes_checked,
                &mut remote_only_unchecked,
                &mut damage,
            );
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
    /// Jumps directly in `O(log P)` to the first sealed manifest page covering
    /// `from_lsn`, verifying every touched page and segment end to end before
    /// delivering any of its records to `visit`. Local segments are also
    /// re-hashed during the streaming delivery pass (checking header, trailer,
    /// record counts, digest, and file length at start and EOF), so concurrent
    /// external mutation fails closed at the end of the segment. Restoring
    /// across any unfilled [`GapSpan`] or corrupt/missing segment fails closed.
    /// Returns the total count of records delivered.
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

        if start <= self.manifest.sealed.last_lsn {
            let start_page = self.pages.partition_point(|p| p.last_lsn < start);
            for page_idx in start_page..self.pages.len() {
                let page = self.load_page(page_idx)?;
                let start_seg = page.segments.partition_point(|s| s.last_lsn < start);
                for &meta in &page.segments[start_seg..] {
                    let delivered = self.restore_one_segment(
                        meta,
                        start,
                        remote,
                        &mut buf,
                        &mut prev_last,
                        &mut visit,
                    )?;
                    total = total.saturating_add(delivered);
                }
            }
        }

        let start_inline = self
            .manifest
            .segments
            .partition_point(|s| s.last_lsn < start);
        for &meta in &self.manifest.segments[start_inline..] {
            let delivered = self.restore_one_segment(
                meta,
                start,
                remote,
                &mut buf,
                &mut prev_last,
                &mut visit,
            )?;
            total = total.saturating_add(delivered);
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
            .map_or(self.manifest.sealed.last_lsn, |s| s.last_lsn)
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
        let (last_lsn, digest) = self.manifest.segments.last().map_or(
            (
                self.manifest.sealed.last_lsn,
                self.manifest.sealed.last_digest,
            ),
            |s| (s.last_lsn, s.digest),
        );
        let segment_count =
            usize::try_from(self.manifest.total_segment_count()).unwrap_or(usize::MAX);
        ArchiveHead {
            partition: self.manifest.partition,
            incarnation: self.manifest.incarnation,
            last_lsn,
            digest,
            is_whole: self.manifest.is_whole(),
            segment_count,
            gap_count: self.manifest.gaps.len(),
        }
    }

    /// Returns the verified sealed manifest page index in ascending [`Lsn`] order.
    pub fn sealed_pages(&self) -> &[VerifiedPageRef] {
        &self.pages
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

    fn find_inline_segment_index(&self, first_lsn: Lsn) -> Result<usize, ArchiveError> {
        self.manifest
            .segments
            .binary_search_by_key(&first_lsn, |s| s.first_lsn)
            .map_err(|_| ArchiveError::NotFound(first_lsn))
    }

    fn find_page_index_containing(&self, target_lsn: Lsn) -> Result<usize, ArchiveError> {
        let page_idx = self.pages.partition_point(|p| p.last_lsn < target_lsn);
        let Some(page_ref) = self.pages.get(page_idx) else {
            return Err(ArchiveError::NotFound(target_lsn));
        };
        if target_lsn < page_ref.first_lsn {
            return Err(ArchiveError::NotFound(target_lsn));
        }
        Ok(page_idx)
    }

    fn load_page(&self, page_idx: usize) -> Result<ManifestPage, ArchiveError> {
        read_dir_manifest_page(self.dir.as_ref(), &self.pages[page_idx], &self.manifest)
    }

    fn stage_and_rename_segment_bytes(
        &mut self,
        first_lsn: Lsn,
        bytes: &[u8],
    ) -> Result<(), ArchiveError> {
        let part_name = part_file_name(first_lsn);
        let seg_name = segment_file_name(first_lsn);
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
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_one_segment_meta<S: SecondCopy + ?Sized>(
        &self,
        meta: SegmentMeta,
        remote: Option<&S>,
        buf: &mut [u8],
        prev_seg: &mut Option<SegmentMeta>,
        segments_checked: &mut usize,
        bytes_checked: &mut u64,
        remote_only_unchecked: &mut usize,
        damage: &mut Vec<DamageSpan>,
    ) {
        if meta.first_lsn == Lsn(1) && meta.prev_digest != GENESIS_DIGEST {
            damage.push(DamageSpan {
                first_lsn: meta.first_lsn,
                last_lsn: meta.last_lsn,
                kind: DamageKind::BrokenChain,
                detail: "genesis segment manifest prev_digest is non-zero".into(),
            });
        } else if let Some(prev) = *prev_seg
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
                        buf,
                    ) {
                        Ok(verified) => {
                            if let Some(span) = compare_verified_against_manifest(
                                &meta,
                                prev_seg.as_ref(),
                                &verified,
                            ) {
                                damage.push(span);
                            } else {
                                *segments_checked += 1;
                                *bytes_checked = bytes_checked.saturating_add(meta.byte_len);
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
                match store.get_bounded(&key, meta.byte_len) {
                    Ok(bytes) => {
                        match verify_segment_bytes(
                            &bytes,
                            Some(self.manifest.partition),
                            Some(self.manifest.incarnation),
                        ) {
                            Ok(verified) if meta.matches_verified(&verified) => {
                                *segments_checked += 1;
                                *bytes_checked = bytes_checked.saturating_add(meta.byte_len);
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
                    Err(err @ ArchiveError::Corrupt(_)) => {
                        damage.push(DamageSpan {
                            first_lsn: meta.first_lsn,
                            last_lsn: meta.last_lsn,
                            kind: DamageKind::RemoteMismatch,
                            detail: format!(
                                "remote segment {} failed size bound: {err}",
                                key.object_name()
                            ),
                        });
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
                *remote_only_unchecked += 1;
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

        *prev_seg = Some(meta);
    }

    fn restore_one_segment<S: SecondCopy + ?Sized>(
        &self,
        meta: SegmentMeta,
        start: Lsn,
        remote: Option<&S>,
        buf: &mut [u8],
        prev_last: &mut Option<(Lsn, Digest)>,
        visit: &mut impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
    ) -> Result<u64, ArchiveError> {
        if let Some((last, digest)) = *prev_last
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
                buf,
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
            stream_verified_file_records(file.as_ref(), &verified, start, buf, visit)?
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
            let bytes = store.get_bounded(&key, meta.byte_len)?;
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
            stream_verified_slice_records(&bytes, &verified, start, visit)?
        } else {
            return Err(ArchiveError::Corrupt(format!(
                "segment {}..={} is neither local nor verified remote",
                meta.first_lsn, meta.last_lsn
            )));
        };

        *prev_last = Some((meta.last_lsn, meta.digest));
        Ok(delivered)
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
        if projected_inline_segments_after_spill(&self.manifest, 1) > MAX_MANIFEST_SEGMENTS {
            return Err(ArchiveError::Config(format!(
                "manifest inline segment limit {MAX_MANIFEST_SEGMENTS} reached behind unfilled gap"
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
        let preencoded_manifest =
            if eligible_prefix_len(&next_manifest) <= ACTIVE_MANIFEST_MAX_SEGMENTS {
                Some(encode_manifest(&next_manifest)?)
            } else {
                None
            };

        Ok(PreparedClose {
            trailer,
            meta,
            next_manifest,
            preencoded_manifest,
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

        self.commit_manifest_with_spill(prepared.next_manifest, prepared.preencoded_manifest)?;
        self.local_bytes = self.local_bytes.saturating_add(prepared.meta.byte_len);
        Ok(prepared.meta)
    }

    fn commit_manifest_with_spill(
        &mut self,
        mut next_manifest: Manifest,
        preencoded: Option<Vec<u8>>,
    ) -> Result<(), ArchiveError> {
        if let Some(encoded) = preencoded {
            self.write_manifest_bytes(&encoded)?;
            self.manifest = next_manifest;
            return Ok(());
        }

        let prefix_len = eligible_prefix_len(&next_manifest);
        if prefix_len <= ACTIVE_MANIFEST_MAX_SEGMENTS {
            let encoded = encode_manifest(&next_manifest)?;
            self.write_manifest_bytes(&encoded)?;
            self.manifest = next_manifest;
            return Ok(());
        }

        let to_spill = prefix_len - 1;
        let mut next_pages = self.pages.clone();
        let mut superseded_tail: Option<String> = None;
        let mut pages_to_write: Vec<(String, Vec<u8>)> = Vec::new();
        let mut cursor = 0usize;

        if let Some(tail_ref) = next_pages
            .pop_if(|last_ref| (last_ref.segment_count as usize) < MANIFEST_PAGE_MAX_SEGMENTS)
        {
            let mut tail_page =
                match read_dir_manifest_page(self.dir.as_ref(), &tail_ref, &next_manifest) {
                    Ok(p) => p,
                    Err(ArchiveError::Io(io_err)) => {
                        return Err(self.latch_io("read tail manifest page for coalesce", io_err));
                    }
                    Err(ArchiveError::StorageFull(msg)) => {
                        return Err(self.latch_io(
                            "read tail manifest page for coalesce",
                            io::Error::new(io::ErrorKind::StorageFull, msg),
                        ));
                    }
                    Err(other) => return Err(other),
                };
            let room = MANIFEST_PAGE_MAX_SEGMENTS - tail_page.segments.len();
            let take = room.min(to_spill);
            tail_page
                .segments
                .extend_from_slice(&next_manifest.segments[..take]);
            cursor = take;
            tail_page.last_lsn = tail_page
                .segments
                .last()
                .expect("non-empty coalesced page")
                .last_lsn;
            tail_page.chain_digest = compute_manifest_page_chain_digest(
                tail_page.partition,
                tail_page.incarnation,
                tail_page.first_lsn,
                tail_page.last_lsn,
                tail_page.prev_page_first_lsn,
                &tail_page.prev_page_chain_digest,
                &tail_page.prev_segment_digest,
                &tail_page.segments,
            );
            let new_name = manifest_page_file_name(tail_page.first_lsn, tail_page.last_lsn);
            let encoded_page = encode_manifest_page(&tail_page)?;
            superseded_tail = Some(tail_ref.file_name);
            next_pages.push(VerifiedPageRef::from_page(new_name.clone(), &tail_page));
            pages_to_write.push((new_name, encoded_page));
        }

        while cursor < to_spill {
            let take = (to_spill - cursor).min(MANIFEST_PAGE_MAX_SEGMENTS);
            let chunk = &next_manifest.segments[cursor..cursor + take];
            cursor += take;

            let (prev_page_first_lsn, prev_page_chain_digest, prev_segment_digest) =
                match next_pages.last() {
                    None => (Lsn::ZERO, GENESIS_DIGEST, GENESIS_DIGEST),
                    Some(prev) => (prev.first_lsn, prev.chain_digest, prev.last_segment_digest),
                };
            let first_lsn = chunk[0].first_lsn;
            let last_lsn = chunk[chunk.len() - 1].last_lsn;
            let chain_digest = compute_manifest_page_chain_digest(
                next_manifest.partition,
                next_manifest.incarnation,
                first_lsn,
                last_lsn,
                prev_page_first_lsn,
                &prev_page_chain_digest,
                &prev_segment_digest,
                chunk,
            );
            let page = ManifestPage {
                partition: next_manifest.partition,
                incarnation: next_manifest.incarnation,
                first_lsn,
                last_lsn,
                prev_page_first_lsn,
                prev_page_chain_digest,
                prev_segment_digest,
                chain_digest,
                segments: chunk.to_vec(),
            };
            let new_name = manifest_page_file_name(first_lsn, last_lsn);
            let encoded_page = encode_manifest_page(&page)?;
            next_pages.push(VerifiedPageRef::from_page(new_name.clone(), &page));
            pages_to_write.push((new_name, encoded_page));
        }

        let spilled_local_bytes = next_manifest.segments[..to_spill]
            .iter()
            .filter(|s| s.local)
            .fold(0u64, |acc, s| acc.saturating_add(s.byte_len));
        next_manifest.segments.drain(..to_spill);
        let head_page = next_pages.last().expect("at least one sealed page");
        next_manifest.sealed = SealedPrefix {
            segment_count: next_manifest
                .sealed
                .segment_count
                .saturating_add(to_spill as u64),
            page_count: next_pages.len() as u64,
            last_lsn: head_page.last_lsn,
            last_digest: head_page.last_segment_digest,
            local_bytes: next_manifest
                .sealed
                .local_bytes
                .saturating_add(spilled_local_bytes),
            head_page_first_lsn: head_page.first_lsn,
            head_page_chain_digest: head_page.chain_digest,
        };
        let encoded_manifest = encode_manifest(&next_manifest)?;

        for (page_name, page_bytes) in &pages_to_write {
            self.stage_page_without_dir_sync(page_name, page_bytes)?;
        }
        if !pages_to_write.is_empty()
            && let Err(err) = self.dir.sync()
        {
            return Err(self.latch_io("sync directory after staging manifest page(s)", err));
        }

        self.write_manifest_bytes(&encoded_manifest)?;
        self.pages = next_pages;
        self.manifest = next_manifest;

        if let Some(old_name) = superseded_tail {
            self.remove_if_exists(&old_name, "remove superseded tail manifest page")?;
            if let Err(err) = self.dir.sync() {
                return Err(self.latch_io("sync directory after removing superseded page", err));
            }
        }
        Ok(())
    }

    fn stage_page_without_dir_sync(
        &mut self,
        page_name: &str,
        bytes: &[u8],
    ) -> Result<(), ArchiveError> {
        self.remove_if_exists(MANIFEST_PAGE_TMP, "remove stale manifest page temp file")?;
        let mut tmp = self
            .dir
            .create(MANIFEST_PAGE_TMP)
            .map_err(|err| self.latch_io("create manifest page temp file", err))?;
        if let Err(err) = tmp.write_at(0, bytes) {
            return Err(self.latch_io("write manifest page temp file", err));
        }
        if let Err(err) = tmp.sync() {
            return Err(self.latch_io("sync manifest page temp file", err));
        }
        drop(tmp);
        if let Err(err) = self.dir.rename(MANIFEST_PAGE_TMP, page_name) {
            return Err(self.latch_io("rename manifest page file", err));
        }
        Ok(())
    }

    fn write_page_bytes(&mut self, page_name: &str, bytes: &[u8]) -> Result<(), ArchiveError> {
        self.stage_page_without_dir_sync(page_name, bytes)?;
        if let Err(err) = self.dir.sync() {
            return Err(self.latch_io("sync directory after manifest page update", err));
        }
        Ok(())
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

fn eligible_prefix_len(manifest: &Manifest) -> usize {
    match manifest.gaps.first() {
        None => manifest.segments.len(),
        Some(first_gap) => manifest
            .segments
            .partition_point(|seg| seg.last_lsn < first_gap.first_lsn),
    }
}

fn projected_inline_segments_after_spill(manifest: &Manifest, added_at_tail: usize) -> usize {
    let total_inline = manifest.segments.len().saturating_add(added_at_tail);
    let prefix = match manifest.gaps.first() {
        None => total_inline,
        Some(first_gap) => manifest
            .segments
            .partition_point(|seg| seg.last_lsn < first_gap.first_lsn),
    };
    if prefix > ACTIVE_MANIFEST_MAX_SEGMENTS {
        total_inline - (prefix - 1)
    } else {
        total_inline
    }
}

fn find_containing_in_slice(segs: &[SegmentMeta], target_lsn: Lsn) -> Option<SegmentMeta> {
    match segs.binary_search_by_key(&target_lsn, |s| s.first_lsn) {
        Ok(i) => Some(segs[i]),
        Err(0) => None,
        Err(i) => {
            let cand = segs[i - 1];
            (target_lsn <= cand.last_lsn).then_some(cand)
        }
    }
}

fn load_verified_page_chain(
    dir: &dyn Dir,
    entries: &[String],
    manifest: &Manifest,
    require_exact_local_bytes: bool,
) -> Result<(Vec<VerifiedPageRef>, Vec<Lsn>, u64), ArchiveError> {
    let sealed = &manifest.sealed;
    if sealed.segment_count == 0 {
        return Ok((Vec::new(), Vec::new(), 0));
    }

    let mut by_first: BTreeMap<Lsn, Vec<(Lsn, String)>> = BTreeMap::new();
    let mut total_page_files = 0u64;
    for name in entries {
        if let Some((first_lsn, last_lsn)) = parse_manifest_page_file_name(name) {
            by_first
                .entry(first_lsn)
                .or_default()
                .push((last_lsn, name.clone()));
            total_page_files = total_page_files.saturating_add(1);
        }
    }
    if sealed.page_count > total_page_files {
        return Err(ArchiveError::Corrupt(format!(
            "manifest expects {} sealed page(s) while directory holds {total_page_files}",
            sealed.page_count
        )));
    }
    let expected_pages = usize::try_from(sealed.page_count)
        .map_err(|_| ArchiveError::Corrupt("manifest sealed page_count exceeds usize".into()))?;

    let mut rev_pages = Vec::with_capacity(expected_pages);
    let mut rev_local_lsns: Vec<Vec<Lsn>> = Vec::with_capacity(expected_pages);
    let mut expected_first = sealed.head_page_first_lsn;
    let mut expected_chain = sealed.head_page_chain_digest;

    for step in 0..expected_pages {
        let candidates = by_first.get(&expected_first).ok_or_else(|| {
            ArchiveError::Corrupt(format!(
                "missing sealed manifest page starting at LSN {expected_first}"
            ))
        })?;
        let mut matched: Option<(String, ManifestPage)> = None;
        for (cand_last, cand_name) in candidates {
            let file = match dir.open(cand_name) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(ArchiveError::from_io(err)),
            };
            let Ok(bytes) = read_whole_bounded(file.as_ref(), MAX_MANIFEST_PAGE_BYTES, cand_name)
            else {
                continue;
            };
            drop(file);
            let Ok(page) = decode_manifest_page(&bytes) else {
                continue;
            };
            if page.partition == manifest.partition
                && page.incarnation == manifest.incarnation
                && page.first_lsn == expected_first
                && page.last_lsn == *cand_last
                && page.chain_digest == expected_chain
            {
                matched = Some((cand_name.clone(), page));
                break;
            }
        }
        let Some((matched_name, page)) = matched else {
            return Err(ArchiveError::Corrupt(format!(
                "no valid sealed manifest page at LSN {expected_first} matches expected chain digest"
            )));
        };

        if step + 1 == expected_pages {
            if page.first_lsn != Lsn(1) || page.prev_page_first_lsn != Lsn::ZERO {
                return Err(ArchiveError::Corrupt(format!(
                    "oldest sealed manifest page {matched_name} starts at {}, expected LSN 1",
                    page.first_lsn
                )));
            }
        } else if page.first_lsn == Lsn(1) {
            return Err(ArchiveError::Corrupt(
                "sealed manifest page chain reached LSN 1 before page_count completed".into(),
            ));
        }

        expected_first = page.prev_page_first_lsn;
        expected_chain = page.prev_page_chain_digest;

        let local_in_page: Vec<Lsn> = page
            .segments
            .iter()
            .filter(|s| s.local)
            .map(|s| s.first_lsn)
            .collect();
        rev_pages.push(VerifiedPageRef::from_page(matched_name, &page));
        rev_local_lsns.push(local_in_page);
    }

    rev_pages.reverse();
    rev_local_lsns.reverse();
    let pages = rev_pages;

    let mut total_segs = 0u64;
    let mut total_local_bytes = 0u64;
    for (idx, p) in pages.iter().enumerate() {
        if idx == 0 {
            if p.first_lsn != Lsn(1) || p.prev_segment_digest != GENESIS_DIGEST {
                return Err(ArchiveError::Corrupt(
                    "first sealed manifest page does not start at genesis".into(),
                ));
            }
        } else {
            let prev = &pages[idx - 1];
            if prev.last_lsn.0.checked_add(1) != Some(p.first_lsn.0) {
                return Err(ArchiveError::Corrupt(format!(
                    "sealed manifest pages non-contiguous between {} and {}",
                    prev.last_lsn, p.first_lsn
                )));
            }
            if p.prev_segment_digest != prev.last_segment_digest {
                return Err(ArchiveError::Corrupt(format!(
                    "sealed manifest page segment digest link broken at LSN {}",
                    p.first_lsn
                )));
            }
            if p.prev_page_first_lsn != prev.first_lsn
                || p.prev_page_chain_digest != prev.chain_digest
            {
                return Err(ArchiveError::Corrupt(format!(
                    "sealed manifest page chain link broken at LSN {}",
                    p.first_lsn
                )));
            }
        }
        total_segs = total_segs.saturating_add(u64::from(p.segment_count));
        total_local_bytes = total_local_bytes.saturating_add(p.local_bytes);
    }

    if total_segs != sealed.segment_count {
        return Err(ArchiveError::Corrupt(format!(
            "sealed manifest pages hold {total_segs} segment(s), header says {}",
            sealed.segment_count
        )));
    }
    let head_page = pages.last().expect("non-empty sealed pages");
    if head_page.last_lsn != sealed.last_lsn || head_page.last_segment_digest != sealed.last_digest
    {
        return Err(ArchiveError::Corrupt(
            "tail sealed manifest page last_lsn or last_digest mismatches manifest header".into(),
        ));
    }
    if require_exact_local_bytes && total_local_bytes != sealed.local_bytes {
        return Err(ArchiveError::Corrupt(format!(
            "sealed manifest pages local_bytes {total_local_bytes} != header {}",
            sealed.local_bytes
        )));
    }

    let local_lsns: Vec<Lsn> = rev_local_lsns.into_iter().flatten().collect();
    Ok((pages, local_lsns, total_local_bytes))
}

fn remove_temp_entries(dir: &dyn Dir, entries: &[String]) -> io::Result<bool> {
    let mut removed_any = false;
    for name in entries {
        if name == MANIFEST_TMP || name == MANIFEST_PAGE_TMP || name.ends_with(PART_EXT) {
            dir.remove(name)?;
            removed_any = true;
        }
    }
    Ok(removed_any)
}

fn normalize_manifest_for_remote(manifest: &Manifest) -> Manifest {
    let mut remote = manifest.clone();
    remote.sealed.local_bytes = 0;
    for seg in &mut remote.segments {
        if seg.verified_remote {
            seg.local = false;
        }
    }
    remote
}

fn manifest_head_summary(manifest: &Manifest) -> ArchiveHead {
    let (last_lsn, digest) = manifest.segments.last().map_or(
        (manifest.sealed.last_lsn, manifest.sealed.last_digest),
        |s| (s.last_lsn, s.digest),
    );
    let segment_count = usize::try_from(manifest.total_segment_count()).unwrap_or(usize::MAX);
    ArchiveHead {
        partition: manifest.partition,
        incarnation: manifest.incarnation,
        last_lsn,
        digest,
        is_whole: manifest.is_whole(),
        segment_count,
        gap_count: manifest.gaps.len(),
    }
}

fn write_page_raw_no_dir_sync(dir: &dyn Dir, page_name: &str, bytes: &[u8]) -> io::Result<()> {
    if dir.exists(MANIFEST_PAGE_TMP)? {
        dir.remove(MANIFEST_PAGE_TMP)?;
    }
    let mut tmp = dir.create(MANIFEST_PAGE_TMP)?;
    tmp.write_at(0, bytes)?;
    tmp.sync()?;
    drop(tmp);
    dir.rename(MANIFEST_PAGE_TMP, page_name)?;
    Ok(())
}

fn cleanup_files(dir: &dyn Dir, pages: &[String], hydrated: &[String]) {
    let _ = dir.remove(MANIFEST_PAGE_TMP);
    let _ = dir.remove(MANIFEST_TMP);
    for name in pages {
        let _ = dir.remove(name);
    }
    for name in hydrated {
        let _ = dir.remove(name);
    }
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
