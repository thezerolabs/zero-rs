//! Offline and online full uncached integrity checks for disk-backed views and
//! backups, plus offline damage-mark clearing after a full check.
//!
//! Both [`check_view_dir`] (offline on a stopped view) and
//! [`super::DiskViewHandle::check`] (online on a running view) read every
//! sorted-run block directly from disk outside both the block cache and the
//! open-file handle cache, verify the manifest, and verify the journal. When
//! damage is discovered, a durable `DAMAGE` mark is written before returning
//! the report naming the counts read and the first finding.
//!
//! [`clear_damage_mark`] removes `DAMAGE` and `DAMAGE.tmp` only when handed an
//! unforgeable clean offline [`CheckReport`] covering the manifest, every run
//! block, and the journal, together with the caller's [`LogPositionConfirmation`]
//! that the view's checkpoint matches the partition log's chain hash where the
//! log still reaches it. Each mark cleared this way durably increments
//! `MARKS_CLEARED` in the view directory.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::sync::Arc;

use zr_core::{Lsn, StoreError};
use zr_io::{Clock, Dir, SystemClock};

use super::back::{BackError, Damage, FoundBy, LogAnchor};
use super::backup::{
    BACKUP_RECORD_NAME, BackupRecord, OnlineJournalMeta, ReadRecordError, read_record_counted,
};
use super::journal::{
    self, JournalCheckCounts, JournalCheckError, JournalCheckMode, JournalCheckParams,
    JournalTailFingerprint,
};
use super::manifest::{
    MANIFEST_HEADER_BYTES, MAX_MANIFEST_BYTES, Manifest, is_zero_manifest_name, manifest_file_name,
    parse_manifest_name, parse_manifest_unsynced_name, read_manifest_header,
};
use super::mark::{self, MARKS_CLEARED_NAME, MarkFingerprint, ReadMarksCleared};
use super::reader::Shared;
use super::run::{
    RunCheckCounts, RunError, RunReader, parse_run_name, parse_run_tmp_name, run_file_name,
    unit_for_dir,
};
use super::runs::{is_map_view_file, is_zero_run_name};
use super::store::validate_record;
use crate::util::{le_u64, read_full, zeroed};

/// Maximum retries when an online check races with a concurrent manifest swap
/// or journal segment release before returning transient `Interrupted`.
const MAX_ONLINE_RACE_RETRIES: usize = 16;

/// Category of file inspected when a full integrity check reports a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckFileKind {
    /// View directory missing its manifest while runs or journal segments exist.
    Directory,
    /// `MANIFEST-<generation>` file.
    Manifest,
    /// `<number>.run` sorted-run file.
    Run,
    /// `journal/<seq>.jseg` journal segment file.
    Journal,
    /// `BACKUP` metadata record inside a backup directory.
    BackupRecord,
    /// `MARKS_CLEARED` durable offline mark-clearing counter file.
    MarksCleared,
}

impl fmt::Display for CheckFileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory => f.write_str("directory"),
            Self::Manifest => f.write_str("manifest"),
            Self::Run => f.write_str("run"),
            Self::Journal => f.write_str("journal"),
            Self::BackupRecord => f.write_str("backup record"),
            Self::MarksCleared => f.write_str("marks cleared counter"),
        }
    }
}

/// First damage finding observed during an offline or online integrity check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckFinding {
    /// Category of file where damage was detected.
    pub kind: CheckFileKind,
    /// File name relative to the checked directory.
    pub file: String,
    /// Numeric file identifier matching `DAMAGE` (run number, manifest
    /// generation, or journal segment sequence; `0` if none).
    pub file_number: u64,
    /// Unit index within the file where damage was found.
    pub unit: u64,
    /// Lowest position held by the file where known (`Lsn(0)` otherwise).
    pub first_lsn: Lsn,
    /// Highest position held by the file where known (`Lsn(0)` otherwise).
    pub last_lsn: Lsn,
    /// Expected CRC-32C checksum when a checksum failed (`0` or equal to `found_crc` otherwise).
    pub expected_crc: u32,
    /// Observed CRC-32C checksum when a checksum failed.
    pub found_crc: u32,
    /// Human-readable description of the finding (and damage mark text when recorded).
    pub detail: String,
}

impl fmt::Display for CheckFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.expected_crc != self.found_crc {
            write!(
                f,
                "{} {} unit {} (expected {:08x}, found {:08x}): {}",
                self.kind, self.file, self.unit, self.expected_crc, self.found_crc, self.detail
            )
        } else {
            write!(
                f,
                "{} {} unit {}: {}",
                self.kind, self.file, self.unit, self.detail
            )
        }
    }
}

/// Private token attached only to a clean, complete offline check of an
/// already-marked, stopped view directory (manifest + every block of every run
/// + full journal + `MARKS_CLEARED`).
///
/// Binds manifest CRCs, the exact `DAMAGE` / `DAMAGE.tmp` file digests, the
/// `MARKS_CLEARED` count, and the journal tail fingerprint so a check report
/// cannot be forged or replayed across time, directories, or subsequent marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WholeCheckProof {
    pub manifest_generation: u64,
    pub manifest_header_crc: u32,
    pub manifest_body_crc: u32,
    pub checkpoint: Lsn,
    pub marks_cleared_count: u64,
    pub mark_fp: MarkFingerprint,
    pub journal_fp: JournalTailFingerprint,
}

/// Report returned by offline and online integrity checks, carrying exact read
/// counts and the first finding (if any) for operator tools.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckReport {
    /// Highest manifest generation checked (`0` if none could be decoded).
    pub manifest_generation: u64,
    /// Checkpoint position recorded in the manifest (`Lsn(0)` if none decoded).
    pub manifest_position: Lsn,
    /// Effective view checkpoint including valid journal records past the manifest.
    pub checkpoint: Lsn,
    /// Journal epoch recorded by the manifest (`0` if none decoded).
    pub journal_epoch: u64,
    /// Highest valid journal sequence checked.
    pub journal_seq: u64,
    /// Number of manifest files verified (`0` or `1`).
    pub manifests_read: u64,
    /// Manifest bytes read from disk.
    pub manifest_bytes_read: u64,
    /// Number of sorted-run files verified in full.
    pub runs_read: u64,
    /// Verified sorted-run blocks read outside the cache (header + top + filters + indexes + data).
    pub blocks_read: u64,
    /// Verified sorted-run data blocks read outside the cache.
    pub data_blocks_read: u64,
    /// Verified sorted-run index blocks read outside the cache.
    pub index_blocks_read: u64,
    /// Verified sorted-run Bloom filter blocks read outside the cache.
    pub filter_blocks_read: u64,
    /// Total entries checked across verified data blocks.
    pub entries_read: u64,
    /// Total delete marks checked across verified data blocks.
    pub deletes_read: u64,
    /// Total verified sorted-run bytes read directly from disk outside the cache.
    pub run_bytes_read: u64,
    /// Number of journal segment files scanned.
    pub journal_segments_read: u64,
    /// Number of valid journal records decoded past the manifest mark.
    pub journal_records_read: u64,
    /// Actual journal bytes read from disk.
    pub journal_bytes_read: u64,
    /// Total bytes read across manifest, backup record (if any), runs, and journal.
    pub total_bytes_read: u64,
    /// First finding encountered, or `None` when every checked file was whole.
    pub first_finding: Option<CheckFinding>,
    /// Whether `DAMAGE` or `DAMAGE.tmp` was already present before this check ran.
    pub already_marked: bool,
    /// Whether this check durably wrote a new `DAMAGE` mark.
    pub mark_written: bool,
    proof: Option<WholeCheckProof>,
}

impl CheckReport {
    fn empty(already_marked: bool) -> Self {
        Self {
            manifest_generation: 0,
            manifest_position: Lsn(0),
            checkpoint: Lsn(0),
            journal_epoch: 0,
            journal_seq: 0,
            manifests_read: 0,
            manifest_bytes_read: 0,
            runs_read: 0,
            blocks_read: 0,
            data_blocks_read: 0,
            index_blocks_read: 0,
            filter_blocks_read: 0,
            entries_read: 0,
            deletes_read: 0,
            run_bytes_read: 0,
            journal_segments_read: 0,
            journal_records_read: 0,
            journal_bytes_read: 0,
            total_bytes_read: 0,
            first_finding: None,
            already_marked,
            mark_written: false,
            proof: None,
        }
    }

    /// Returns `true` when every checked item passed with zero findings.
    #[inline]
    pub fn is_clean(&self) -> bool {
        self.first_finding.is_none()
    }

    /// Returns `true` when this report carries a valid offline whole-view proof
    /// accepted by [`clear_damage_mark`].
    #[inline]
    pub fn has_whole_view_proof(&self) -> bool {
        self.first_finding.is_none() && self.proof.is_some()
    }

    fn apply_run_counts(&mut self, rc: RunCheckCounts) {
        self.blocks_read = rc.blocks_read;
        self.data_blocks_read = rc.data_blocks_read;
        self.index_blocks_read = rc.index_blocks_read;
        self.filter_blocks_read = rc.filter_blocks_read;
        self.entries_read = rc.entries_read;
        self.deletes_read = rc.deletes_read;
        self.run_bytes_read = rc.bytes_read;
        self.recompute_total(0);
    }

    fn apply_journal_counts(&mut self, jc: JournalCheckCounts) {
        self.journal_segments_read = jc.segments_read;
        self.journal_records_read = jc.records_read;
        self.journal_bytes_read = jc.bytes_read;
        self.journal_seq = jc.last_seq;
        self.checkpoint = jc.last_checkpoint;
        self.recompute_total(0);
    }

    fn recompute_total(&mut self, extra_bytes: u64) {
        self.total_bytes_read = self
            .manifest_bytes_read
            .saturating_add(self.run_bytes_read)
            .saturating_add(self.journal_bytes_read)
            .saturating_add(extra_bytes);
    }
}

impl fmt::Display for CheckReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.first_finding {
            None => write!(
                f,
                "clean: manifest gen {} at position {} (epoch {}, journal seq {}); read {} \
                 manifest ({} B), {} runs ({} blocks: {} data, {} index, {} filter; {} entries, \
                 {} deletes; {} B), {} journal segments ({} records, {} B), {} B total",
                self.manifest_generation,
                self.checkpoint,
                self.journal_epoch,
                self.journal_seq,
                self.manifests_read,
                self.manifest_bytes_read,
                self.runs_read,
                self.blocks_read,
                self.data_blocks_read,
                self.index_blocks_read,
                self.filter_blocks_read,
                self.entries_read,
                self.deletes_read,
                self.run_bytes_read,
                self.journal_segments_read,
                self.journal_records_read,
                self.journal_bytes_read,
                self.total_bytes_read,
            ),
            Some(finding) => write!(
                f,
                "damaged: {finding}; read {} manifest ({} B), {} complete runs ({} blocks, {} B), \
                 {} journal segments ({} records, {} B), {} B total",
                self.manifests_read,
                self.manifest_bytes_read,
                self.runs_read,
                self.blocks_read,
                self.run_bytes_read,
                self.journal_segments_read,
                self.journal_records_read,
                self.journal_bytes_read,
                self.total_bytes_read,
            ),
        }
    }
}

/// Caller confirmation that the stopped view's checked checkpoint matches the
/// partition log's chain hash where the log still reaches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogPositionConfirmation {
    /// The partition log still holds the batch containing `checkpoint`, and its
    /// chain hash was confirmed to match.
    ChainHashMatched {
        /// View checkpoint confirmed against the partition log.
        checkpoint: Lsn,
        /// Batch anchor read from the partition log covering `checkpoint`.
        anchor: LogAnchor,
    },
    /// The partition log no longer reaches `checkpoint` (or the view is empty
    /// at `Lsn(0)`), so no chain hash exists to compare.
    LogDoesNotReach {
        /// View checkpoint below the log's retained start (or `Lsn(0)`).
        checkpoint: Lsn,
    },
}

impl LogPositionConfirmation {
    fn checkpoint(self) -> Lsn {
        match self {
            Self::ChainHashMatched { checkpoint, .. } | Self::LogDoesNotReach { checkpoint } => {
                checkpoint
            }
        }
    }
}

/// Reads a full manifest file and returns `(Manifest, bytes_read)`, `Missing`
/// (on `NotFound`), or a structured corruption finding.
enum ManifestReadOutcome {
    Ok(Box<Manifest>, u64),
    Missing,
    Corrupt {
        damage: Damage,
        reason: &'static str,
        bytes_read: u64,
    },
}

fn missing_manifest_damage(generation: u64) -> Damage {
    Damage {
        found_by: FoundBy::Check,
        file: generation,
        unit: 0,
        first: Lsn(0),
        last: Lsn(0),
        expected: 0,
        found: 0,
    }
}

fn read_manifest_for_check(
    dir: &dyn Dir,
    generation: u64,
) -> Result<ManifestReadOutcome, StoreError> {
    let name = manifest_file_name(generation);
    let file = match dir.open(&name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ManifestReadOutcome::Missing),
        Err(e) => return Err(StoreError::Io(e)),
    };
    let len = file.len()?;
    if len == 0 {
        return Ok(ManifestReadOutcome::Corrupt {
            damage: Damage {
                found_by: FoundBy::Check,
                file: generation,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            },
            reason: "manifest file is empty",
            bytes_read: 0,
        });
    }
    if len < MANIFEST_HEADER_BYTES as u64 {
        return Ok(ManifestReadOutcome::Corrupt {
            damage: Damage {
                found_by: FoundBy::Check,
                file: generation,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            },
            reason: "manifest shorter than 108-byte header",
            bytes_read: 0,
        });
    }
    if len > MAX_MANIFEST_BYTES {
        return Ok(ManifestReadOutcome::Corrupt {
            damage: Damage {
                found_by: FoundBy::Check,
                file: generation,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            },
            reason: "manifest exceeds maximum allowed size",
            bytes_read: 0,
        });
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        StoreError::Corrupt(format!("manifest {name} length {len} overflows memory"))
    })?;
    let mut raw = zeroed(len_usize)?;
    if !read_full(&*file, 0, &mut raw)? {
        return Ok(ManifestReadOutcome::Corrupt {
            damage: Damage {
                found_by: FoundBy::Check,
                file: generation,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            },
            reason: "unexpected end of manifest file",
            bytes_read: 0,
        });
    }
    match Manifest::decode(&raw, Some(generation)) {
        Ok(m) => {
            if m.header.journal_secret[8..16] != [0u8; 8] {
                return Ok(ManifestReadOutcome::Corrupt {
                    damage: Damage {
                        found_by: FoundBy::Check,
                        file: generation,
                        unit: 0,
                        first: Lsn(0),
                        last: m.header.position,
                        expected: 0,
                        found: 0,
                    },
                    reason: "nonzero high bytes in manifest journal secret",
                    bytes_read: len,
                });
            }
            Ok(ManifestReadOutcome::Ok(Box::new(m), len))
        }
        Err(err) => {
            if err.unsupported_version().is_some() {
                return Err(StoreError::Invalid(format!(
                    "manifest {}: {err}",
                    manifest_file_name(generation)
                )));
            }
            let reason = err.reason;
            Ok(ManifestReadOutcome::Corrupt {
                damage: err.into_damage(generation, FoundBy::Check),
                reason,
                bytes_read: len,
            })
        }
    }
}

fn format_view_label(manifest: Option<&Manifest>) -> String {
    match manifest {
        Some(m) => format!(
            "the view {:?} of partition {}",
            m.identity.name, m.identity.partition
        ),
        None => "the disk view".to_string(),
    }
}

struct RawFinding<'a> {
    kind: CheckFileKind,
    file: String,
    damage: Damage,
    reason: &'a str,
}

fn record_offline_finding(
    dir: &dyn Dir,
    clock: &dyn Clock,
    record_mark: bool,
    report: &mut CheckReport,
    view: &str,
    raw: RawFinding<'_>,
) {
    let at = clock.wall();
    let detail = if record_mark && !report.already_marked {
        let (written, mark_text) =
            mark::write_offline(dir, view, raw.damage, report.checkpoint, at);
        report.mark_written = written;
        format!("{}; {mark_text}", raw.reason)
    } else {
        let place = mark::format_finding(view, raw.damage, report.checkpoint, at);
        format!("{}; {place}", raw.reason)
    };
    report.first_finding = Some(CheckFinding {
        kind: raw.kind,
        file: raw.file,
        file_number: raw.damage.file,
        unit: raw.damage.unit,
        first_lsn: raw.damage.first,
        last_lsn: raw.damage.last,
        expected_crc: raw.damage.expected,
        found_crc: raw.damage.found,
        detail,
    });
}

fn check_manifest_runs(
    dir: &dyn Dir,
    manifest: &Manifest,
    run_counts: &mut RunCheckCounts,
    runs_read: &mut u64,
) -> Result<Option<(String, Damage, String)>, StoreError> {
    let unit_bytes = manifest.header.unit_bytes as usize;
    let filter_key = &manifest.header.filter_key;
    for entry in &manifest.runs {
        let num = entry.meta.header.run;
        let rname = run_file_name(num);
        let reader = match RunReader::open_expected(dir, &entry.meta, unit_bytes) {
            Ok(r) => r,
            Err(RunError::Corrupt(d)) => {
                let (reason, expected, found) = if let Some((exp, fnd)) = d.unsupported_version() {
                    (
                        format!("run has format version {fnd}; this code reads version {exp}"),
                        0,
                        0,
                    )
                } else {
                    (d.reason.to_string(), d.expected, d.found)
                };
                return Ok(Some((
                    rname,
                    Damage {
                        found_by: FoundBy::Check,
                        file: d.file,
                        unit: d.unit,
                        first: d.first,
                        last: d.last,
                        expected,
                        found,
                    },
                    reason,
                )));
            }
            Err(RunError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Some((
                    rname,
                    Damage {
                        found_by: FoundBy::Check,
                        file: num,
                        unit: 0,
                        first: entry.meta.header.first_lsn,
                        last: entry.meta.header.last_lsn,
                        expected: 0,
                        found: 0,
                    },
                    "run file named by manifest is missing".to_string(),
                )));
            }
            Err(RunError::Io(e)) => return Err(StoreError::Io(e)),
            Err(RunError::Invalid(msg)) => return Err(StoreError::Invalid(msg)),
        };
        match reader.check_counted_into(filter_key, run_counts) {
            Ok(()) => {
                *runs_read = runs_read.saturating_add(1);
            }
            Err(RunError::Corrupt(d)) => {
                let (reason, expected, found) = if let Some((exp, fnd)) = d.unsupported_version() {
                    (
                        format!("run has format version {fnd}; this code reads version {exp}"),
                        0,
                        0,
                    )
                } else {
                    (d.reason.to_string(), d.expected, d.found)
                };
                return Ok(Some((
                    rname,
                    Damage {
                        found_by: FoundBy::Check,
                        file: d.file,
                        unit: d.unit,
                        first: d.first,
                        last: d.last,
                        expected,
                        found,
                    },
                    reason,
                )));
            }
            Err(RunError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Some((
                    rname,
                    Damage {
                        found_by: FoundBy::Check,
                        file: num,
                        unit: 0,
                        first: entry.meta.header.first_lsn,
                        last: entry.meta.header.last_lsn,
                        expected: 0,
                        found: 0,
                    },
                    "run file vanished during check".to_string(),
                )));
            }
            Err(RunError::Io(e)) => return Err(StoreError::Io(e)),
            Err(RunError::Invalid(msg)) => return Err(StoreError::Invalid(msg)),
        }
    }
    Ok(None)
}

/// Runs a full offline uncached check of the stopped view kept in `dir` using
/// [`SystemClock`], writing `DAMAGE` on the first finding if not already marked.
///
/// Continues reading even when `dir` is already marked so an operator can prove
/// all files are whole before calling [`clear_damage_mark`]; passing never
/// removes an existing mark.
pub fn check_view_dir(dir: &dyn Dir) -> Result<CheckReport, StoreError> {
    let clock = SystemClock::new();
    check_view_dir_inner(dir, &clock, true)
}

/// Runs a full offline uncached check of `dir` with an explicit `clock` for
/// timestamping any newly written `DAMAGE` mark.
pub fn check_view_dir_with_clock(
    dir: &dyn Dir,
    clock: &dyn Clock,
) -> Result<CheckReport, StoreError> {
    check_view_dir_inner(dir, clock, true)
}

/// Shared offline check core. `record_mark = false` is used by restore step 4,
/// where the view is already marked during repair.
pub(crate) fn check_view_dir_inner(
    dir: &dyn Dir,
    clock: &dyn Clock,
    record_mark: bool,
) -> Result<CheckReport, StoreError> {
    let dir_unit = unit_for_dir(dir)?;
    let mark_fp = mark::fingerprint_marks(dir)?;
    let already_marked = mark_fp.is_marked();
    let mut report = CheckReport::empty(already_marked);

    let names = dir.list()?;
    let mut manifests = Vec::new();
    let mut zero_manifest = false;
    let mut runs = BTreeSet::new();
    let mut run_tmps = Vec::new();
    let mut zero_run = false;
    let mut has_map_view = false;
    for name in &names {
        if is_zero_manifest_name(name) {
            zero_manifest = true;
        } else if let Some(g) = parse_manifest_name(name) {
            manifests.push(g);
        } else if is_zero_run_name(name) {
            zero_run = true;
        } else if let Some(r) = parse_run_name(name) {
            runs.insert(r);
        } else if let Some(r) = parse_run_tmp_name(name) {
            run_tmps.push(r);
        } else if is_map_view_file(name) {
            has_map_view = true;
        }
    }
    manifests.sort_unstable();
    let Some(&highest) = manifests.last() else {
        if has_map_view && runs.is_empty() && run_tmps.is_empty() && !zero_manifest && !zero_run {
            return Err(StoreError::Invalid(
                "directory holds a map view (FileViewStore), not a disk-backed view".into(),
            ));
        }
        let has_journal = dir.open_subdir("journal")?.is_some();
        if zero_manifest || !runs.is_empty() || !run_tmps.is_empty() || zero_run || has_journal {
            let file_num = runs
                .iter()
                .next_back()
                .copied()
                .or_else(|| run_tmps.iter().copied().max())
                .unwrap_or(0);
            let (kind, fname, reason) = if zero_manifest {
                (
                    CheckFileKind::Manifest,
                    "MANIFEST-00000000000000000000".to_string(),
                    "zero-generation manifest found with no valid manifest",
                )
            } else if !runs.is_empty() || !run_tmps.is_empty() || zero_run {
                (
                    CheckFileKind::Directory,
                    if file_num > 0 {
                        run_file_name(file_num)
                    } else {
                        "00000000000000000000.run".to_string()
                    },
                    "run files found with no manifest",
                )
            } else {
                (
                    CheckFileKind::Directory,
                    "journal".to_string(),
                    "journal directory found with no manifest",
                )
            };
            let damage = Damage {
                found_by: FoundBy::Check,
                file: file_num,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            };
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &format_view_label(None),
                RawFinding {
                    kind,
                    file: fname,
                    damage,
                    reason,
                },
            );
            return Ok(report);
        }
        return Err(StoreError::Invalid(
            "directory holds no disk-backed view".into(),
        ));
    };

    let mname = manifest_file_name(highest);
    let manifest = match read_manifest_for_check(dir, highest)? {
        ManifestReadOutcome::Ok(m, bytes) => {
            report.manifest_generation = m.header.generation;
            report.manifest_position = m.header.position;
            report.checkpoint = m.header.position;
            report.journal_epoch = m.header.journal_epoch;
            report.journal_seq = m.header.journal_seq;
            report.manifests_read = 1;
            report.manifest_bytes_read = bytes;
            report.recompute_total(0);
            *m
        }
        ManifestReadOutcome::Missing => {
            report.manifest_generation = highest;
            report.recompute_total(0);
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &format_view_label(None),
                RawFinding {
                    kind: CheckFileKind::Manifest,
                    file: mname,
                    damage: missing_manifest_damage(highest),
                    reason: "manifest file is missing",
                },
            );
            return Ok(report);
        }
        ManifestReadOutcome::Corrupt {
            damage,
            reason,
            bytes_read,
        } => {
            report.manifest_generation = highest;
            report.manifest_bytes_read = bytes_read;
            report.recompute_total(0);
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &format_view_label(None),
                RawFinding {
                    kind: CheckFileKind::Manifest,
                    file: mname,
                    damage,
                    reason,
                },
            );
            return Ok(report);
        }
    };

    let manifest_unit = manifest.header.unit_bytes as usize;
    if dir_unit > manifest_unit {
        return Err(StoreError::Invalid(format!(
            "device write unit {dir_unit} exceeds manifest unit size {manifest_unit}"
        )));
    }
    let view_label = format_view_label(Some(&manifest));

    // Verify every block of every run directly from disk outside any cache.
    let mut run_counts = RunCheckCounts::default();
    let mut runs_read = 0u64;
    if let Some((rname, damage, reason)) =
        check_manifest_runs(dir, &manifest, &mut run_counts, &mut runs_read)?
    {
        report.runs_read = runs_read;
        report.apply_run_counts(run_counts);
        record_offline_finding(
            dir,
            clock,
            record_mark,
            &mut report,
            &view_label,
            RawFinding {
                kind: CheckFileKind::Run,
                file: rname,
                damage,
                reason: &reason,
            },
        );
        return Ok(report);
    }
    report.runs_read = runs_read;
    report.apply_run_counts(run_counts);

    // Verify the journal read-only in strict offline mode.
    let secret = le_u64(&manifest.header.journal_secret, 0);
    let mut jcounts = JournalCheckCounts {
        last_seq: manifest.header.journal_seq,
        last_checkpoint: manifest.header.position,
        ..JournalCheckCounts::default()
    };
    let jparams = JournalCheckParams {
        unit_bytes: manifest_unit,
        secret,
        epoch: manifest.header.journal_epoch,
        after: manifest.header.journal_seq,
        expected_segment_bytes: None,
        mode: JournalCheckMode::Strict,
    };
    let jres = journal::check_journal(dir, jparams, &mut jcounts, &mut |_, rec| {
        validate_record(rec)
    });
    report.apply_journal_counts(jcounts);
    match jres {
        Ok(()) => {}
        Err(JournalCheckError::Store(e)) => return Err(e),
        Err(JournalCheckError::SegmentVanished(seq)) => {
            let damage = Damage {
                found_by: FoundBy::Journal,
                file: seq,
                unit: 0,
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            };
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &view_label,
                RawFinding {
                    kind: CheckFileKind::Journal,
                    file: journal::segment_display_name(seq),
                    damage,
                    reason: "journal segment file vanished during check",
                },
            );
            return Ok(report);
        }
        Err(JournalCheckError::Damage(damage, reason)) => {
            let fname = if damage.file > 0 {
                journal::segment_display_name(damage.file)
            } else {
                "journal".to_string()
            };
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &view_label,
                RawFinding {
                    kind: CheckFileKind::Journal,
                    file: fname,
                    damage,
                    reason,
                },
            );
            return Ok(report);
        }
    }

    // Verify MARKS_CLEARED (if present) so open, check_dir, clear_damage_mark,
    // and restore agree on its health.
    let marks_cleared_count = match mark::read_marks_cleared_detailed(dir)? {
        ReadMarksCleared::Ok { count, bytes_read } => {
            report.recompute_total(bytes_read);
            count
        }
        ReadMarksCleared::Corrupt { err, bytes_read } => {
            report.recompute_total(bytes_read);
            let damage = Damage {
                found_by: FoundBy::Check,
                file: 0,
                unit: 0,
                first: Lsn(0),
                last: report.checkpoint,
                expected: err.expected_crc,
                found: err.found_crc,
            };
            record_offline_finding(
                dir,
                clock,
                record_mark,
                &mut report,
                &view_label,
                RawFinding {
                    kind: CheckFileKind::MarksCleared,
                    file: MARKS_CLEARED_NAME.to_string(),
                    damage,
                    reason: err.reason,
                },
            );
            return Ok(report);
        }
    };

    // Only attach a mark-clearing proof when the view was already marked at
    // check time, preventing a pre-damage check from clearing a later mark.
    if already_marked {
        report.proof = Some(WholeCheckProof {
            manifest_generation: manifest.header.generation,
            manifest_header_crc: manifest.header.header_crc,
            manifest_body_crc: manifest.header.body_crc,
            checkpoint: report.checkpoint,
            marks_cleared_count,
            mark_fp,
            journal_fp: jcounts.fingerprint,
        });
    }
    Ok(report)
}

/// Runs a full uncached integrity check over a backup directory (verifying its
/// manifest, `BACKUP` metadata record, and every block of every named run).
///
/// Never writes a `DAMAGE` mark into `backup_dir` and never grants an offline
/// whole-view proof for [`clear_damage_mark`].
pub fn check_backup_dir(backup_dir: &dyn Dir) -> Result<CheckReport, StoreError> {
    match check_backup_full(backup_dir, None)? {
        BackupCheckOutcome::Clean { report, .. } | BackupCheckOutcome::Damaged(report) => {
            Ok(*report)
        }
    }
}

/// Result of [`check_backup_full`], distinguishing a clean verified backup from
/// a structured corruption finding without carrying a large error variant.
pub(crate) enum BackupCheckOutcome {
    Clean {
        record: BackupRecord,
        manifest: Box<Manifest>,
        report: Box<CheckReport>,
    },
    Damaged(Box<CheckReport>),
}

/// Full uncached backup check returning decoded metadata and report on success
/// or [`BackupCheckOutcome::Damaged`] on any corruption finding. Never writes
/// `DAMAGE`.
pub(crate) fn check_backup_full(
    backup_dir: &dyn Dir,
    expected_generation: Option<u64>,
) -> Result<BackupCheckOutcome, StoreError> {
    let mut report = CheckReport::empty(false);
    let names = backup_dir.list()?;
    let mut manifests = Vec::new();
    let mut unsynced = BTreeSet::new();
    let mut zero_manifest = false;
    for name in &names {
        if is_zero_manifest_name(name) {
            zero_manifest = true;
        } else if let Some(g) = parse_manifest_name(name) {
            manifests.push(g);
        } else if let Some(g) = parse_manifest_unsynced_name(name) {
            unsynced.insert(g);
        }
    }
    manifests.sort_unstable();
    let target_gen = match expected_generation {
        Some(g) => {
            if g == 0 {
                return Err(StoreError::Invalid(
                    "backup generation must be nonzero".into(),
                ));
            }
            if !manifests.contains(&g) {
                report.first_finding = Some(CheckFinding {
                    kind: CheckFileKind::Manifest,
                    file: manifest_file_name(g),
                    file_number: g,
                    unit: 0,
                    first_lsn: Lsn(0),
                    last_lsn: Lsn(0),
                    expected_crc: 0,
                    found_crc: 0,
                    detail: format!("backup is missing manifest {}", manifest_file_name(g)),
                });
                return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
            }
            if unsynced.contains(&g) {
                report.manifest_generation = g;
                report.first_finding = Some(CheckFinding {
                    kind: CheckFileKind::Manifest,
                    file: manifest_file_name(g),
                    file_number: g,
                    unit: 0,
                    first_lsn: Lsn(0),
                    last_lsn: Lsn(0),
                    expected_crc: 0,
                    found_crc: 0,
                    detail: format!(
                        "backup manifest {} still has an unsynced doubt mark",
                        manifest_file_name(g)
                    ),
                });
                return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
            }
            g
        }
        None => match manifests
            .iter()
            .rev()
            .copied()
            .find(|g| !unsynced.contains(g))
        {
            Some(g) => g,
            None => {
                let (file, file_number, detail) = if let Some(g) = manifests.last().copied() {
                    report.manifest_generation = g;
                    let mname = manifest_file_name(g);
                    let detail =
                        format!("backup manifest {mname} still has an unsynced doubt mark");
                    (mname, g, detail)
                } else if zero_manifest {
                    (
                        "MANIFEST-00000000000000000000".to_string(),
                        0,
                        "backup holds invalid zero-generation manifest".to_string(),
                    )
                } else {
                    (
                        "MANIFEST".to_string(),
                        0,
                        "backup directory holds no manifest".to_string(),
                    )
                };
                report.first_finding = Some(CheckFinding {
                    kind: CheckFileKind::Manifest,
                    file,
                    file_number,
                    unit: 0,
                    first_lsn: Lsn(0),
                    last_lsn: Lsn(0),
                    expected_crc: 0,
                    found_crc: 0,
                    detail,
                });
                return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
            }
        },
    };

    let mname = manifest_file_name(target_gen);
    let manifest = match read_manifest_for_check(backup_dir, target_gen)? {
        ManifestReadOutcome::Ok(m, bytes) => {
            report.manifest_generation = m.header.generation;
            report.manifest_position = m.header.position;
            report.checkpoint = m.header.position;
            report.journal_epoch = m.header.journal_epoch;
            report.journal_seq = m.header.journal_seq;
            report.manifests_read = 1;
            report.manifest_bytes_read = bytes;
            report.recompute_total(0);
            m
        }
        ManifestReadOutcome::Missing => {
            report.manifest_generation = target_gen;
            report.recompute_total(0);
            report.first_finding = Some(CheckFinding {
                kind: CheckFileKind::Manifest,
                file: mname,
                file_number: target_gen,
                unit: 0,
                first_lsn: Lsn(0),
                last_lsn: Lsn(0),
                expected_crc: 0,
                found_crc: 0,
                detail: "manifest file is missing".to_string(),
            });
            return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
        }
        ManifestReadOutcome::Corrupt {
            damage,
            reason,
            bytes_read,
        } => {
            report.manifest_generation = target_gen;
            report.manifest_bytes_read = bytes_read;
            report.recompute_total(0);
            report.first_finding = Some(CheckFinding {
                kind: CheckFileKind::Manifest,
                file: mname,
                file_number: damage.file,
                unit: damage.unit,
                first_lsn: damage.first,
                last_lsn: damage.last,
                expected_crc: damage.expected,
                found_crc: damage.found,
                detail: reason.to_string(),
            });
            return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
        }
    };

    let (record, rec_bytes) =
        match read_record_counted(backup_dir, Some(manifest.header.unit_bytes as usize)) {
            Ok(pair) => pair,
            Err(ReadRecordError::Io(e)) => return Err(StoreError::Io(e)),
            Err(ReadRecordError::Missing) => {
                report.first_finding = Some(CheckFinding {
                    kind: CheckFileKind::BackupRecord,
                    file: BACKUP_RECORD_NAME.to_string(),
                    file_number: target_gen,
                    unit: 0,
                    first_lsn: Lsn(0),
                    last_lsn: manifest.header.position,
                    expected_crc: 0,
                    found_crc: 0,
                    detail: format!("the backup is missing its {BACKUP_RECORD_NAME} record"),
                });
                return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
            }
            Err(ReadRecordError::Corrupt(err)) => {
                if err.unsupported_version().is_some() {
                    return Err(StoreError::from(err));
                }
                report.first_finding = Some(CheckFinding {
                    kind: CheckFileKind::BackupRecord,
                    file: BACKUP_RECORD_NAME.to_string(),
                    file_number: target_gen,
                    unit: 0,
                    first_lsn: Lsn(0),
                    last_lsn: manifest.header.position,
                    expected_crc: err.expected_crc,
                    found_crc: err.found_crc,
                    detail: err.to_string(),
                });
                return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
            }
        };
    if let Err(reason) = record.matches_header(&manifest.header) {
        report.recompute_total(rec_bytes);
        report.first_finding = Some(CheckFinding {
            kind: CheckFileKind::BackupRecord,
            file: BACKUP_RECORD_NAME.to_string(),
            file_number: target_gen,
            unit: 0,
            first_lsn: Lsn(0),
            last_lsn: manifest.header.position,
            expected_crc: 0,
            found_crc: 0,
            detail: reason.to_string(),
        });
        return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
    }

    let mut run_counts = RunCheckCounts::default();
    let mut runs_read = 0u64;
    if let Some((rname, damage, reason)) =
        check_manifest_runs(backup_dir, &manifest, &mut run_counts, &mut runs_read)?
    {
        report.runs_read = runs_read;
        report.apply_run_counts(run_counts);
        report.recompute_total(rec_bytes);
        report.first_finding = Some(CheckFinding {
            kind: CheckFileKind::Run,
            file: rname,
            file_number: damage.file,
            unit: damage.unit,
            first_lsn: damage.first,
            last_lsn: damage.last,
            expected_crc: damage.expected,
            found_crc: damage.found,
            detail: reason,
        });
        return Ok(BackupCheckOutcome::Damaged(Box::new(report)));
    }
    report.runs_read = runs_read;
    report.apply_run_counts(run_counts);
    report.recompute_total(rec_bytes);
    Ok(BackupCheckOutcome::Clean {
        record,
        manifest,
        report: Box::new(report),
    })
}

fn online_superseded_error(msg: &'static str) -> StoreError {
    StoreError::Io(io::Error::new(io::ErrorKind::Interrupted, msg))
}

fn has_newer_manifest_on_disk(dir: &dyn Dir, gen_num: u64) -> Result<bool, StoreError> {
    Ok(dir
        .list()?
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .any(|h| h > gen_num))
}

fn record_online_finding(
    shared: &Shared,
    report: &mut CheckReport,
    checkpoint: Lsn,
    raw: RawFinding<'_>,
) {
    let (err, written, already) = shared.health.record_reporting(raw.damage, checkpoint);
    let mark_text = match err {
        StoreError::Corrupt(text) => text,
        other => other.to_string(),
    };
    report.mark_written = written;
    report.already_marked = already;
    let detail = if raw.reason.is_empty() {
        mark_text
    } else {
        format!("{}; {mark_text}", raw.reason)
    };
    report.first_finding = Some(CheckFinding {
        kind: raw.kind,
        file: raw.file,
        file_number: raw.damage.file,
        unit: raw.damage.unit,
        first_lsn: raw.damage.first,
        last_lsn: raw.damage.last,
        expected_crc: raw.damage.expected,
        found_crc: raw.damage.found,
        detail,
    });
}

/// Runs an online full uncached integrity check on the caller's thread over
/// the live store's manifest, every run of a fixed pinned version (one run at a
/// time), the journal, and `MARKS_CLEARED`.
///
/// Refuses immediately with `StoreError::Corrupt` if the store is already
/// marked. Records `DAMAGE` before returning `Ok(report)` on the first real
/// finding. If concurrent manifest sweeps or journal releases outpace bounded
/// retries, returns transient `StoreError::Io(ErrorKind::Interrupted)` without
/// writing `DAMAGE`.
pub(crate) fn check_online(
    shared: &Shared,
    journal_meta: OnlineJournalMeta,
) -> Result<CheckReport, StoreError> {
    shared.health.refuse()?;
    let dir = shared.health.dir();
    let mut report = CheckReport::empty(false);

    // 1. Snapshot a fixed version and check its manifest file. Because the
    //    backend sweeps superseded manifests before `Front::settle` updates
    //    `shared.state.version`, treat `NotFound` as a race whenever either
    //    memory or disk already holds a strictly newer manifest generation.
    let (version, mut checkpoint_snap) = {
        let mut attempt = 0usize;
        loop {
            shared.health.refuse()?;
            let (ver, dseq, cp, bmark) = {
                let st = shared.read();
                (
                    Arc::clone(&st.version),
                    st.journal_seq,
                    st.checkpoint,
                    st.back_mark,
                )
            };
            let Some(gen_num) = ver.manifest_generation() else {
                report.manifest_position = ver.position();
                report.checkpoint = cp;
                report.journal_epoch = bmark.epoch;
                report.journal_seq = dseq;
                break (ver, cp);
            };
            let mname = manifest_file_name(gen_num);
            match read_manifest_for_check(&**dir, gen_num)? {
                ManifestReadOutcome::Ok(m, bytes) => {
                    report.manifest_generation = m.header.generation;
                    report.manifest_position = m.header.position;
                    report.checkpoint = cp;
                    report.journal_epoch = m.header.journal_epoch;
                    report.journal_seq = m.header.journal_seq;
                    report.manifests_read = 1;
                    report.manifest_bytes_read = bytes;
                    report.recompute_total(0);
                    break (ver, cp);
                }
                ManifestReadOutcome::Missing => {
                    let moved_mem = shared
                        .read()
                        .version
                        .manifest_generation()
                        .is_some_and(|now| now > gen_num);
                    let moved = moved_mem || has_newer_manifest_on_disk(&**dir, gen_num)?;
                    if moved {
                        if attempt < MAX_ONLINE_RACE_RETRIES {
                            attempt += 1;
                            std::thread::yield_now();
                            continue;
                        }
                        return Err(online_superseded_error(
                            "online check superseded by concurrent manifest updates; retry",
                        ));
                    }
                    report.manifest_generation = gen_num;
                    report.checkpoint = cp;
                    report.recompute_total(0);
                    record_online_finding(
                        shared,
                        &mut report,
                        cp,
                        RawFinding {
                            kind: CheckFileKind::Manifest,
                            file: mname,
                            damage: missing_manifest_damage(gen_num),
                            reason: "manifest file is missing",
                        },
                    );
                    return Ok(report);
                }
                ManifestReadOutcome::Corrupt {
                    damage,
                    reason,
                    bytes_read,
                } => {
                    report.manifest_generation = gen_num;
                    report.manifest_bytes_read = bytes_read;
                    report.checkpoint = cp;
                    report.recompute_total(0);
                    record_online_finding(
                        shared,
                        &mut report,
                        cp,
                        RawFinding {
                            kind: CheckFileKind::Manifest,
                            file: mname,
                            damage,
                            reason,
                        },
                    );
                    return Ok(report);
                }
            }
        }
    };

    // 2. Check every part of the pinned version one run at a time outside the cache.
    let mut run_counts = RunCheckCounts::default();
    let total_parts = version.parts();
    for part in 0..total_parts {
        shared.health.refuse()?;
        match version.check_counted(part, &mut run_counts) {
            Ok(()) => {
                report.runs_read = report.runs_read.saturating_add(1);
                report.apply_run_counts(run_counts);
            }
            Err(BackError::Store(e)) => return Err(e),
            Err(BackError::Damage(damage)) => {
                report.apply_run_counts(run_counts);
                let (fname, _) = version.part_file(part);
                record_online_finding(
                    shared,
                    &mut report,
                    shared.checkpoint(),
                    RawFinding {
                        kind: CheckFileKind::Run,
                        file: fname,
                        damage,
                        reason: "",
                    },
                );
                return Ok(report);
            }
        }
    }

    let has_manifest = version.manifest_generation().is_some();
    let unit_bytes = version.unit_bytes().unwrap_or_else(|| dir.write_unit());
    let secret = version.journal_secret().unwrap_or(journal_meta.secret);
    // Drop the pinned version before scanning the journal so retired runs can be reaped.
    drop(version);

    // 3. Re-snapshot journal bounds right before scanning so segments released
    //    during Step 2 are never read against a stale `back_mark`.
    let snapshot_journal = || {
        let rel_gen = shared.journal_release_gen();
        let st = shared.read();
        (
            st.version.journal_mark().unwrap_or(st.back_mark),
            st.journal_seq,
            st.version.position(),
            st.checkpoint,
            rel_gen,
        )
    };
    let mut retry = 0usize;
    let (mut check_mark, mut check_durable, mut check_base_pos, fresh_cp, mut check_rel_gen) =
        snapshot_journal();
    checkpoint_snap = checkpoint_snap.max(fresh_cp);
    loop {
        shared.health.refuse()?;
        let (epoch, after) = (check_mark.epoch.max(1), check_mark.seq);
        let mut jcounts = JournalCheckCounts {
            last_seq: after,
            last_checkpoint: check_base_pos,
            ..JournalCheckCounts::default()
        };
        let jparams = JournalCheckParams {
            unit_bytes,
            secret,
            epoch,
            after,
            expected_segment_bytes: Some(journal_meta.segment_bytes),
            mode: JournalCheckMode::Online {
                durable_seq: check_durable,
            },
        };
        match journal::check_journal(&**dir, jparams, &mut jcounts, &mut |_, rec| {
            validate_record(rec)
        }) {
            Ok(()) => {
                report.apply_journal_counts(jcounts);
                report.checkpoint = report.checkpoint.max(checkpoint_snap);
                break;
            }
            Err(JournalCheckError::SegmentVanished(seq)) => {
                let (now_mark, now_durable, now_pos, now_cp, now_rel_gen) = snapshot_journal();
                if (check_rel_gen & 1) != 0
                    || now_rel_gen != check_rel_gen
                    || now_mark.seq > after
                    || now_mark.epoch > epoch
                {
                    if retry < MAX_ONLINE_RACE_RETRIES {
                        retry += 1;
                        check_mark = now_mark;
                        check_durable = now_durable;
                        check_base_pos = now_pos;
                        check_rel_gen = now_rel_gen;
                        checkpoint_snap = checkpoint_snap.max(now_cp);
                        std::thread::yield_now();
                        continue;
                    }
                    return Err(online_superseded_error(
                        "online check superseded by concurrent journal segment release; retry",
                    ));
                }
                let damage = Damage {
                    found_by: FoundBy::Journal,
                    file: seq,
                    unit: 0,
                    first: Lsn(0),
                    last: Lsn(0),
                    expected: 0,
                    found: 0,
                };
                report.apply_journal_counts(jcounts);
                record_online_finding(
                    shared,
                    &mut report,
                    shared.checkpoint(),
                    RawFinding {
                        kind: CheckFileKind::Journal,
                        file: journal::segment_display_name(seq),
                        damage,
                        reason: "journal segment vanished during check",
                    },
                );
                return Ok(report);
            }
            Err(JournalCheckError::Store(e)) => {
                if let StoreError::Io(ref io_err) = e
                    && io_err.kind() == io::ErrorKind::Unsupported
                    && !has_manifest
                {
                    break;
                }
                return Err(e);
            }
            Err(JournalCheckError::Damage(damage, reason)) => {
                let (now_mark, now_durable, now_pos, now_cp, now_rel_gen) = snapshot_journal();
                if (check_rel_gen & 1) != 0
                    || now_rel_gen != check_rel_gen
                    || now_mark.seq > after
                    || now_mark.epoch > epoch
                {
                    if retry < MAX_ONLINE_RACE_RETRIES {
                        retry += 1;
                        check_mark = now_mark;
                        check_durable = now_durable;
                        check_base_pos = now_pos;
                        check_rel_gen = now_rel_gen;
                        checkpoint_snap = checkpoint_snap.max(now_cp);
                        std::thread::yield_now();
                        continue;
                    }
                    return Err(online_superseded_error(
                        "online check superseded by concurrent journal release; retry",
                    ));
                }
                report.apply_journal_counts(jcounts);
                let fname = if damage.file > 0 {
                    journal::segment_display_name(damage.file)
                } else {
                    "journal".to_string()
                };
                record_online_finding(
                    shared,
                    &mut report,
                    shared.checkpoint(),
                    RawFinding {
                        kind: CheckFileKind::Journal,
                        file: fname,
                        damage,
                        reason,
                    },
                );
                return Ok(report);
            }
        }
    }

    // 4. Verify MARKS_CLEARED (offline-only writes, so never races with live commits).
    match mark::read_marks_cleared_detailed(&**dir)? {
        ReadMarksCleared::Ok { bytes_read, .. } => {
            report.recompute_total(bytes_read);
        }
        ReadMarksCleared::Corrupt { err, bytes_read } => {
            report.recompute_total(bytes_read);
            let cp = shared.checkpoint();
            let damage = Damage {
                found_by: FoundBy::Check,
                file: 0,
                unit: 0,
                first: Lsn(0),
                last: cp,
                expected: err.expected_crc,
                found: err.found_crc,
            };
            record_online_finding(
                shared,
                &mut report,
                cp,
                RawFinding {
                    kind: CheckFileKind::MarksCleared,
                    file: MARKS_CLEARED_NAME.to_string(),
                    damage,
                    reason: err.reason,
                },
            );
            return Ok(report);
        }
    }

    // Online checks never populate `report.proof`: marks may only be cleared
    // offline on a stopped view.
    Ok(report)
}

/// Removes `DAMAGE` and `DAMAGE.tmp` from a stopped view directory after a
/// complete offline integrity check on the marked view found every file whole
/// and the caller confirmed the view's checkpoint against the partition log's
/// chain hash.
///
/// Re-verifies the highest manifest checksums, `MARKS_CLEARED` count, exact
/// `DAMAGE` / `DAMAGE.tmp` digests, and the journal tail fingerprint so checks
/// cannot be replayed across time, directories, or subsequent marks. Durably
/// increments `MARKS_CLEARED` before removing the mark files so a removed mark
/// is never uncounted and a crash mid-clear leaves the view safely marked.
/// Returns the new cumulative count of cleared marks.
pub fn clear_damage_mark(
    dir: &dyn Dir,
    report: &CheckReport,
    confirmation: LogPositionConfirmation,
) -> Result<u64, StoreError> {
    if let Some(finding) = &report.first_finding {
        return Err(StoreError::Invalid(format!(
            "cannot clear damage mark: the check report contains a finding ({finding})"
        )));
    }
    let Some(proof) = report.proof else {
        if !report.already_marked && report.manifests_read > 0 {
            return Err(StoreError::Invalid(
                "cannot clear damage mark: the check report was not taken against an already-\
                 marked stopped view; run an offline check on the marked view first"
                    .into(),
            ));
        }
        return Err(StoreError::Invalid(
            "cannot clear damage mark without a clean full offline check covering the manifest, \
             every run block, the journal, and MARKS_CLEARED on the marked view"
                .into(),
        ));
    };
    if let LogPositionConfirmation::ChainHashMatched { checkpoint, anchor } = confirmation
        && !anchor.contains(checkpoint)
    {
        return Err(StoreError::Invalid(format!(
            "cannot clear damage mark: log anchor (first={}, count={}) does not contain \
             checkpoint {checkpoint}",
            anchor.first, anchor.count
        )));
    }
    if confirmation.checkpoint() != proof.checkpoint {
        return Err(StoreError::Invalid(format!(
            "cannot clear damage mark: log confirmation is for checkpoint {}, but the full check \
             verified checkpoint {}",
            confirmation.checkpoint(),
            proof.checkpoint
        )));
    }

    let current_marks = mark::fingerprint_marks(dir)?;
    if !current_marks.is_marked() {
        return Err(StoreError::Invalid(
            "cannot clear damage mark: view directory is not marked as damaged".into(),
        ));
    }
    if current_marks != proof.mark_fp {
        return Err(StoreError::Invalid(
            "cannot clear damage mark: DAMAGE or DAMAGE.tmp changed since the check ran; re-run \
             the full offline check"
                .into(),
        ));
    }

    let current_cleared = mark::read_marks_cleared(dir)?;
    if current_cleared != proof.marks_cleared_count {
        return Err(StoreError::Invalid(format!(
            "cannot clear damage mark: MARKS_CLEARED changed from {} to {current_cleared} since \
             the check ran; re-run the full offline check",
            proof.marks_cleared_count
        )));
    }

    // Re-verify the directory's highest manifest still matches the check report.
    let highest = dir
        .list()?
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .ok_or_else(|| {
            StoreError::Invalid(
                "cannot clear damage mark: view directory no longer holds a manifest".into(),
            )
        })?;
    if highest != proof.manifest_generation {
        return Err(StoreError::Invalid(format!(
            "cannot clear damage mark: manifest generation changed from {} to {highest} after \
             the check; re-run the full offline check",
            proof.manifest_generation
        )));
    }
    let header = read_manifest_header(dir, highest)?;
    if header.header_crc != proof.manifest_header_crc || header.body_crc != proof.manifest_body_crc
    {
        return Err(StoreError::Invalid(
            "cannot clear damage mark: manifest checksums changed after the check; re-run the \
             full offline check"
                .into(),
        ));
    }
    if !journal::matches_tail_fingerprint(dir, &proof.journal_fp)? {
        return Err(StoreError::Invalid(
            "cannot clear damage mark: journal state changed after the check; re-run the full \
             offline check"
                .into(),
        ));
    }

    // Increment MARKS_CLEARED durably BEFORE removing DAMAGE.tmp and DAMAGE.
    let new_count = mark::increment_marks_cleared(dir, header.unit_bytes as usize)?;
    mark::remove_marks(dir)?;
    Ok(new_count)
}
