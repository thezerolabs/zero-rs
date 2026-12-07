//! Offline inspection, backup, restore, single-run replacement, rebuild, and
//! damage-mark clearing tools for a stopped disk-backed view ([`DiskViewStore`]).
//!
//! Every partition log inspection opens the log strictly read-only through
//! [`ReadOnlyDir`] and never writes, truncates, or repairs log files. Mutating
//! commands acquire any enclosing node `lock` file exclusively first so a live
//! node's storage is never modified out from under it. [`view_status`] is
//! strictly read-only across the view, any supplied backup copy, and any
//! supplied partition log and never writes a `DAMAGE` mark.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zr_base::chain::siphash24;
use zr_base::crc::crc32c_append;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Log, LogError, LogReader, Lsn, PartitionId, StoreError};
use zr_io::{DirLock, File, ReadOnlyDir};
use zr_store::batches::{BatchReader, batch_of, inspect_batch_file};
use zr_store::dview::backup::{
    BACKUP_INDEX_NAME, BACKUP_INDEX_TMP, BACKUP_RECORD_NAME, BACKUP_RECORD_TMP, backup_dir_name,
    list_complete_backups, parse_backup_dir_name,
};
use zr_store::dview::manifest::{
    MANIFEST_HEADER_BYTES, MANIFEST_TMP, MAX_MANIFEST_BYTES, Manifest, is_zero_manifest_name,
    manifest_file_name, parse_manifest_name,
};
use zr_store::dview::run::{
    RunError, RunReader, parse_run_name, parse_run_tmp_name, run_file_name, unit_for_dir,
};
use zr_store::segments::{PARK_DIR, segment_of};
use zr_wal::batch::{BATCH_FLAG_GROUP, batch_header_hash};
use zr_wal::segments::{ItemKind, Layout, MIN_SEGMENT_UNITS, ReplicaSegment, scan_segment};
use zr_wal::{
    LogSecret, StoreKind, SuperblockState, Wal, WalConfig, list_headed_segments, list_segments,
    verify_superblock, verify_wal,
};

pub use zr_io::{Dir, StdDir, StdOptions};
pub use zr_store::{
    BackupRecord, BackupResult, CheckFileKind, CheckFinding, CheckReport, DiskViewConfig,
    DiskViewHandle, DiskViewStore, LogAnchor, LogOracle, LogPositionConfirmation,
    PEER_AHEAD_GUIDANCE, RestorePath, RestoreReport, StaticLogOracle,
};

/// Declaration bit in `ManifestIdentity::declared` for `reads_only_through_step`.
const READS_ONLY_THROUGH_STEP_BIT: u8 = 1;
/// Node directory lock file name matching [`crate::DirStorage`].
const LOCK_NAME: &str = "lock";
/// Node directory partition-count file name matching [`crate::DirStorage`].
const PARTITIONS_NAME: &str = "partitions";
/// Disk-view durable damage mark filename.
const DAMAGE_NAME: &str = "DAMAGE";
/// Disk-view temporary damage mark filename.
const DAMAGE_TMP_NAME: &str = "DAMAGE.tmp";
/// Disk-view durable cleared-mark counter filename.
const MARKS_CLEARED_NAME: &str = "MARKS_CLEARED";
/// Disk-view temporary cleared-mark counter filename.
const MARKS_CLEARED_TMP_NAME: &str = "MARKS_CLEARED.tmp";
/// Disk-view journal subdirectory name.
const JOURNAL_DIR_NAME: &str = "journal";
/// Disk-view manifest doubt-mark suffix.
const MANIFEST_UNSYNCED_SUFFIX: &str = ".unsynced";
/// Invalid zero-numbered run filename.
const RUN_ZERO_NAME: &str = "00000000000000000000.run";
/// Streaming copy and checksum buffer size (64 KiB).
const STREAM_BUF: usize = 64 * 1024;
/// Single-node WAL segment header length in bytes.
const WAL_SEG_HEADER: usize = 64;
/// Format-1 WAL batch header length in bytes.
const WAL_V1_FRAME_HEADER: usize = 32;
/// Formats 2, 3, and 5 WAL batch header length in bytes.
const WAL_FRAME_HEADER: usize = 48;
/// Bit shift of the padding length inside the 32-bit WAL flags word.
const WAL_PAD_SHIFT: u32 = 16;
/// SipHash seal key suffix for WAL format 3 and format 5 kind 0.
const WAL_SEAL_KEY: [u8; 8] = *b"ZRB3seal";
/// SipHash seal key suffix for WAL format 5 kind 1 (reused segments).
const WAL_SEAL_KEY_V5: [u8; 8] = *b"ZRB5seal";
/// SipHash batch-magic key suffix for WAL format 5 kind 1 (reused segments).
const WAL_MAGIC_KEY_V5: [u8; 8] = *b"ZRB5magc";
/// Maximum single journal batch overhead (header + length prefix + slack).
const JOURNAL_FRAME_OVERHEAD: u64 = 128;

/// Error returned by offline disk-view operations, preserving the distinction
/// between refused/corrupt/busy states and I/O failures.
#[derive(Debug)]
pub enum ViewToolError {
    /// Operation refused because a precondition, identity, anchor, or lock
    /// check failed (maps to exit code 1).
    Refused(String),
    /// On-disk corruption or checksum failure discovered (maps to exit code 1).
    Corrupt(String),
    /// Wrong or conflicting arguments or missing required flag (maps to exit code 2).
    Usage(String),
    /// Storage or operating-system I/O failure (maps to exit code 3).
    Io(io::Error),
}

impl std::fmt::Display for ViewToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(msg) | Self::Corrupt(msg) | Self::Usage(msg) => f.write_str(msg),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ViewToolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ViewToolError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::WouldBlock => Self::Refused(err.to_string()),
            _ => Self::Io(err),
        }
    }
}

impl From<StoreError> for ViewToolError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Corrupt(msg) => Self::Corrupt(msg),
            StoreError::Invalid(msg) => Self::Refused(msg),
            StoreError::Io(e) => Self::from(e),
            other => Self::Refused(other.to_string()),
        }
    }
}

/// Where to read the partition's committed log when inspecting anchors or log
/// retention bounds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogSource {
    /// Node data directory containing `p<NNNN>/log` or `p<NNNN>/replica`.
    pub data_dir: Option<PathBuf>,
    /// Direct partition, WAL (`log/`), replica (`replica/`), or batch/segment
    /// (`batches/`) directory.
    pub log_dir: Option<PathBuf>,
    /// Explicit replica superblock directory (`meta/`) when `log_dir` points
    /// straight at a replica `batches/` directory outside its parent `replica/`.
    pub replica_meta: Option<PathBuf>,
    /// Explicit zero-based partition index used with `data_dir` (and validated
    /// against a readable local manifest when both are known).
    pub partition: Option<PartitionId>,
}

/// Optional view identity and sizing overrides supplied on the command line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewConfigOverrides {
    /// Expected cluster identifier (`0` outside a replica group).
    pub cluster: Option<u64>,
    /// Expected partition identifier.
    pub partition: Option<PartitionId>,
    /// Expected projection name.
    pub projection: Option<String>,
    /// Expected application version string.
    pub app_version: Option<String>,
    /// Expected 16-byte Bloom filter key.
    pub filter_key: Option<[u8; 16]>,
    /// Expected 64-bit journal secret.
    pub journal_secret: Option<u64>,
    /// Expected `reads_only_through_step` declaration flag.
    pub reads_only_through_step: Option<bool>,
    /// Explicit journal segment size in bytes (inferred from existing `.jseg`
    /// files when omitted).
    pub journal_segment_bytes: Option<u64>,
    /// Explicit maximum journal batch size in bytes.
    pub max_batch_bytes: Option<usize>,
    /// Explicit target block size in bytes.
    pub block_bytes: Option<usize>,
    /// Explicit target run size in bytes.
    pub run_bytes: Option<u64>,
}

/// Kind of partition log discovered on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogKind {
    /// Single-node write-ahead log (`*.seg` files).
    SingleNodeWal,
    /// Replicated group log stored one batch per file (`*.frame` files).
    ReplicaBatches,
    /// Replicated group log stored in preallocated segments (`*.rseg` files).
    ReplicaSegments,
}

impl LogKind {
    /// Short lowercase identifier for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleNodeWal => "single_node_wal",
            Self::ReplicaBatches => "replica_batches",
            Self::ReplicaSegments => "replica_segments",
        }
    }
}

/// Read-only summary of a partition's log bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogSummary {
    /// Format/kind of log directory inspected.
    pub kind: LogKind,
    /// Earliest record position still retained, or `None` if no records are held.
    pub first_lsn: Option<Lsn>,
    /// Logical lower bound of the log (`1` unless earlier positions were released).
    pub log_start: Lsn,
    /// Highest committed record position known locally (`Lsn(0)` if empty).
    pub commit_lsn: Lsn,
    /// Released replica base position (`Lsn(0)` for single-node WALs or unreleased logs).
    pub base_lsn: Lsn,
    /// Whether the replica superblock is marked `recovering` (commit untrusted).
    pub recovering: bool,
    /// Whether the log still reaches its very first record (`Lsn(1)`).
    pub retains_start: bool,
}

/// Outcome of confirming a view checkpoint against the partition log during
/// mark clearing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckLogOutcome {
    /// Log check was not requested (plain `check` without `--clear-mark`).
    NotChecked,
    /// Partition log held the batch at `checkpoint` and its chain hash passed.
    ChainHashMatched {
        /// Confirmed view checkpoint.
        checkpoint: Lsn,
        /// Verified batch anchor from the partition log.
        anchor: LogAnchor,
    },
    /// Partition log no longer holds `checkpoint` (released or empty at `0`).
    LogReleased {
        /// View checkpoint.
        checkpoint: Lsn,
        /// Earliest logical position still retained by the log.
        log_start: Lsn,
    },
    /// Partition log holds `checkpoint` in a legacy format-1 segment without a chain hash.
    UnchainedFormat1 {
        /// View checkpoint.
        checkpoint: Lsn,
    },
}

/// Options for [`view_check`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewCheckOptions {
    /// Remove `DAMAGE` and `DAMAGE.tmp` if the entire view is clean and the
    /// checkpoint passes log verification.
    pub clear_mark: bool,
    /// Check local backup generation `backup-<GEN>` strictly read-only instead
    /// of the live view directory (cannot be combined with `clear_mark`).
    pub backup_generation: Option<u64>,
    /// Partition log source (required when `clear_mark` is `true`).
    pub log: LogSource,
    /// Optional operator-supplied expected 64-bit chain hash at the checkpoint
    /// when `clear_mark` is `true`.
    pub expect_chain_hash: Option<u64>,
}

/// Outcome returned by [`view_check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewCheckOutcome {
    /// Full uncached check report with read counts and any first finding.
    pub report: CheckReport,
    /// Backup generation checked when [`ViewCheckOptions::backup_generation`] was set.
    pub backup_generation: Option<u64>,
    /// Whether a damage mark was cleared by this invocation.
    pub mark_cleared: bool,
    /// Cumulative durable count of marks cleared offline after the operation,
    /// when readable (`Some` whenever `mark_cleared` is `true`).
    pub marks_cleared: Option<u64>,
    /// How the view checkpoint was checked against the partition log.
    pub log_outcome: CheckLogOutcome,
}

/// Options for [`view_backup`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewBackupOptions {
    /// Partition log source used to record the cryptographic batch anchor at `P`.
    pub log: LogSource,
    /// Allow taking an explicitly unanchored backup without reading a partition log.
    pub no_log: bool,
    /// Local replica identifier recorded in `BACKUP` (`0` for standalone nodes).
    pub replica: u64,
    /// Optional destination directory to receive an off-device verified copy of
    /// the completed backup.
    pub copy_to: Option<PathBuf>,
    /// Optional config overrides (inferred from the view's manifest when omitted).
    pub overrides: ViewConfigOverrides,
}

/// Outcome returned by [`view_backup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewBackupOutcome {
    /// Backup result returned by [`DiskViewStore::backup_offline`].
    pub result: BackupResult,
    /// Destination path when [`ViewBackupOptions::copy_to`] copied the backup off-device.
    pub copied_to: Option<PathBuf>,
    /// Human-readable explanation when `result.anchor` is `None`.
    pub anchor_note: Option<String>,
}

/// Target source for [`view_restore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreSource {
    /// Path (a): hard-linked `backup-<generation>/` inside the view directory.
    OwnBackup(u64),
    /// Path (b): off-device copy of a backup taken on this same replica.
    OffDeviceCopy(PathBuf),
    /// Path (c): copy of a backup taken on another replica of the same group.
    PeerCopy(PathBuf),
}

/// Options for [`view_restore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewRestoreOptions {
    /// Which restore path and backup source to use.
    pub source: RestoreSource,
    /// Local partition log source (required for all full restores).
    pub log: LogSource,
    /// Local replica identifier (`0` for standalone nodes; used by paths (a) and (b)).
    pub replica: u64,
    /// Optional expected identity and sizing overrides.
    pub overrides: ViewConfigOverrides,
}

/// Options for [`view_put_run`] (path `(b')`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewPutRunOptions {
    /// Directory containing the intact off-device replacement `<run>.run` file.
    pub from_dir: PathBuf,
    /// Nonzero sorted-run number to replace.
    pub run_number: u64,
    /// Optional node data directory whose `lock` file is held during replacement.
    pub data_dir: Option<PathBuf>,
}

/// Options for [`view_rebuild`] (path `(d)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewRebuildOptions {
    /// Local partition log source checked to confirm `Lsn(1)` is still retained.
    pub log: LogSource,
}

/// Outcome returned by [`view_rebuild`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewRebuildOutcome {
    /// Number of recognized disk-view files removed.
    pub files_removed: u64,
    /// Number of recognized disk-view subdirectories removed (`journal/`, `backup-*/`).
    pub dirs_removed: u64,
    /// Whether `DAMAGE` or `DAMAGE.tmp` was present and removed at completion.
    pub cleared_damage_mark: bool,
    /// Read-only log summary confirming the log retains its start.
    pub log: LogSummary,
}

/// Options for [`view_status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewStatusOptions {
    /// Optional partition log source used to evaluate log reach and chain hashes.
    pub log: LogSource,
    /// Optional off-device or peer backup copy directory used to evaluate paths
    /// `(b)`, `(b')`, and `(c)`.
    pub from_dir: Option<PathBuf>,
    /// Specific local backup generation to evaluate for path `(a)` (newest
    /// complete backup when omitted).
    pub backup_generation: Option<u64>,
    /// Specific run number to evaluate for path `(b')` when `from_dir` is given.
    pub run_number: Option<u64>,
    /// Local replica identifier (`0` for standalone nodes).
    pub replica: u64,
}

/// Read-only manifest summary included in [`ViewStatusReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSummary {
    /// Highest manifest generation present.
    pub generation: u64,
    /// Checkpoint recorded inside the manifest.
    pub position: Lsn,
    /// Journal epoch recorded inside the manifest.
    pub journal_epoch: u64,
    /// Last journal sequence covered by the manifest.
    pub journal_seq: u64,
    /// Partition identifier recorded inside the manifest.
    pub partition: PartitionId,
    /// Cluster identifier (`0` for standalone views).
    pub cluster: u64,
    /// Projection name recorded inside the manifest.
    pub projection: String,
    /// Application version string recorded inside the manifest.
    pub app_version: String,
    /// Whether the manifest declares `reads_only_through_step`.
    pub reads_only_through_step: bool,
    /// Storage alignment unit in bytes.
    pub unit_bytes: u32,
    /// Target run block size in bytes.
    pub block_bytes: u32,
    /// Number of sorted runs named by the manifest.
    pub run_count: usize,
}

/// Availability verdict for one repair path reported by [`view_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathStatus {
    /// Short identifier: `"a"`, `"b"`, `"b'"`, `"c"`, or `"d"`.
    pub code: &'static str,
    /// Human-readable path label.
    pub label: &'static str,
    /// `true` when every checked precondition passed and the path is open.
    pub open: bool,
    /// Human-readable details when `open` is `true`, or every refusal reason
    /// observed when `open` is `false`.
    pub reasons: Vec<String>,
}

/// Complete read-only inspection report returned by [`view_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewStatusReport {
    /// Active damage mark text, if `DAMAGE` is present and readable.
    pub damage_mark: Option<String>,
    /// Error reading `DAMAGE`, if the mark file exists but failed validation.
    pub damage_mark_error: Option<String>,
    /// Whether a leftover `DAMAGE.tmp` file is present.
    pub has_damage_tmp: bool,
    /// Cumulative durable offline marks-cleared count (`Ok(0)` when absent), or
    /// corruption detail if `MARKS_CLEARED` is damaged.
    pub marks_cleared: Result<u64, String>,
    /// Summary of the highest local manifest, if readable.
    pub manifest: Option<ManifestSummary>,
    /// Reason the local manifest could not be read, if absent or damaged.
    pub manifest_error: Option<String>,
    /// Complete hard-linked backups found inside `<dir>/backup-*/`.
    pub local_backups: Vec<BackupRecord>,
    /// Error enumerating local backups, if any.
    pub local_backups_error: Option<String>,
    /// Summary of the supplied partition log, if readable.
    pub log: Option<LogSummary>,
    /// Reason the supplied partition log could not be read (or `None` if omitted).
    pub log_error: Option<String>,
    /// Evaluated status for repair paths `(a)`, `(b)`, `(b')`, `(c)`, and `(d)`.
    pub paths: Vec<PathStatus>,
    /// Whether offline full-check mark clearing (`check --clear-mark`) applies.
    pub clear_mark_applicable: bool,
}

impl ViewStatusReport {
    /// Returns `true` when the view has no damage mark, no `DAMAGE.tmp`, a
    /// readable `MARKS_CLEARED` counter (or absent), and no manifest corruption.
    pub fn is_healthy(&self) -> bool {
        self.damage_mark.is_none()
            && self.damage_mark_error.is_none()
            && !self.has_damage_tmp
            && self.marks_cleared.is_ok()
            && self.manifest_error.is_none()
    }
}

/// Result of looking up an anchor inside a partition log, separating unchained
/// legacy format-1 batches from released positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnchorLookup {
    /// Batch exists at `at` and carries a validated chain-hash anchor.
    Anchor(LogAnchor),
    /// Batch exists at `at` in a legacy format-1 WAL segment with no chain hash.
    UnchainedFormat1,
    /// Position is zero, released below log start, or above `commit_lsn` / straddles it.
    Unavailable,
}

/// Runs a full uncached integrity check on a stopped disk-backed view (or one
/// of its hard-linked backups), optionally clearing `DAMAGE` and `DAMAGE.tmp`
/// once the whole view is verified clean and its checkpoint matches the log.
pub fn view_check(
    view_path: &Path,
    opts: &ViewCheckOptions,
) -> Result<ViewCheckOutcome, ViewToolError> {
    ensure_real_dir(view_path)?;
    if opts.clear_mark && opts.backup_generation.is_some() {
        return Err(ViewToolError::Usage(
            "--clear-mark cannot be combined with --backup".into(),
        ));
    }
    if !opts.clear_mark && opts.expect_chain_hash.is_some() {
        return Err(ViewToolError::Usage(
            "--expect-chain-hash requires --clear-mark".into(),
        ));
    }
    if let Some(generation) = opts.backup_generation {
        if generation == 0 {
            return Err(ViewToolError::Usage(
                "--backup generation must be nonzero".into(),
            ));
        }
        let bk_name = backup_dir_name(generation);
        let ro_view = ReadOnlyDir::open(view_path)?;
        let Some(ro_bk) = ro_view.open_subdir(&bk_name)? else {
            return Err(ViewToolError::Refused(format!(
                "backup directory {bk_name} does not exist in {}",
                view_path.display()
            )));
        };
        let report = DiskViewStore::check_backup(&*ro_bk)?;
        return Ok(ViewCheckOutcome {
            report,
            backup_generation: Some(generation),
            mark_cleared: false,
            marks_cleared: None,
            log_outcome: CheckLogOutcome::NotChecked,
        });
    }

    if opts.clear_mark && opts.log.data_dir.is_none() && opts.log.log_dir.is_none() {
        return Err(ViewToolError::Usage(
            "--clear-mark requires --data <DIR> or --log <DIR> to verify the view position \
             against the partition log's chain hash"
                .into(),
        ));
    }

    let _locks = acquire_related_locks(view_path, &opts.log, None)?;
    let view_dir = StdDir::open(view_path, StdOptions::default())?;
    let local_manifest = read_highest_manifest_opt(&*view_dir).ok().flatten();
    let inferred_part = local_manifest.as_ref().map(|(_, m)| m.identity.partition);

    if opts.clear_mark {
        validate_partition_match(inferred_part, opts.log.partition)?;
    }

    let report = DiskViewStore::check_dir(&*view_dir)?;
    let existing_cleared = DiskViewStore::marks_cleared_at(&*view_dir).ok();

    if !opts.clear_mark {
        return Ok(ViewCheckOutcome {
            report,
            backup_generation: None,
            mark_cleared: false,
            marks_cleared: existing_cleared,
            log_outcome: CheckLogOutcome::NotChecked,
        });
    }

    if !report.is_clean() {
        // Leave DAMAGE in place and return the report so the caller prints the
        // exact counts read and the first finding with exit status 1.
        return Ok(ViewCheckOutcome {
            report,
            backup_generation: None,
            mark_cleared: false,
            marks_cleared: existing_cleared,
            log_outcome: CheckLogOutcome::NotChecked,
        });
    }

    if !report.already_marked {
        return Err(ViewToolError::Refused(
            "view passed full check but has no damage mark to clear".into(),
        ));
    }

    let mut log = open_partition_log(&opts.log, inferred_part)?;
    let summary = log.summary();
    if summary.recovering {
        return Err(ViewToolError::Refused(
            "cannot clear damage mark: replica superblock is marked recovering; restart and \
             catch up with the group before verifying the view position (damage mark kept)"
                .into(),
        ));
    }

    let checkpoint = report.checkpoint;
    if checkpoint > summary.commit_lsn {
        return Err(ViewToolError::Refused(format!(
            "cannot clear damage mark: view checkpoint {checkpoint} is ahead of the partition \
             log's committed position {} (damage mark kept)",
            summary.commit_lsn
        )));
    }

    // Cross-check any complete local backup anchor that the partition log still retains.
    let local_backups = list_complete_backups(&*view_dir)?;
    for bk in &local_backups {
        if let Some(bk_anchor) = bk.anchor
            && bk.position <= checkpoint
            && summary.first_lsn.is_some_and(|first| first <= bk.position)
        {
            match log.lookup_anchor(bk.position)? {
                AnchorLookup::Anchor(log_anchor) if log_anchor != bk_anchor => {
                    return Err(ViewToolError::Refused(format!(
                        "cannot clear damage mark: local backup {} anchor at position {} differs \
                         from the partition log ({}) (damage mark kept)",
                        backup_dir_name(bk.generation),
                        bk.position,
                        format_anchor_diff(bk_anchor, log_anchor)
                    )));
                }
                AnchorLookup::Anchor(_)
                | AnchorLookup::UnchainedFormat1
                | AnchorLookup::Unavailable => {}
            }
        }
    }

    let (confirmation, log_outcome) = if checkpoint == Lsn::ZERO {
        if opts.expect_chain_hash.is_some() {
            return Err(ViewToolError::Refused(
                "cannot match --expect-chain-hash because view checkpoint is 0 (damage mark kept)"
                    .into(),
            ));
        }
        (
            LogPositionConfirmation::LogDoesNotReach { checkpoint },
            CheckLogOutcome::LogReleased {
                checkpoint,
                log_start: summary.log_start,
            },
        )
    } else if summary.first_lsn.is_some_and(|first| first <= checkpoint) {
        match log.lookup_anchor(checkpoint)? {
            AnchorLookup::Anchor(anchor) => {
                if let Some(expected) = opts.expect_chain_hash
                    && anchor.chain_hash != expected
                {
                    return Err(ViewToolError::Refused(format!(
                        "cannot clear damage mark: partition log chain hash at position \
                         {checkpoint} is {:016x}, expected {expected:016x} (damage mark kept)",
                        anchor.chain_hash
                    )));
                }
                (
                    LogPositionConfirmation::ChainHashMatched { checkpoint, anchor },
                    CheckLogOutcome::ChainHashMatched { checkpoint, anchor },
                )
            }
            AnchorLookup::UnchainedFormat1 => {
                if opts.expect_chain_hash.is_some() {
                    return Err(ViewToolError::Refused(format!(
                        "cannot match --expect-chain-hash: partition log batch at position \
                         {checkpoint} uses format 1 and carries no chain hash (damage mark kept)"
                    )));
                }
                (
                    LogPositionConfirmation::LogDoesNotReach { checkpoint },
                    CheckLogOutcome::UnchainedFormat1 { checkpoint },
                )
            }
            AnchorLookup::Unavailable => {
                return Err(ViewToolError::Refused(format!(
                    "cannot clear damage mark: partition log spans position {checkpoint} \
                     (first {}, commit {}) but does not hold a committed batch covering it \
                     (damage mark kept)",
                    summary.log_start, summary.commit_lsn
                )));
            }
        }
    } else {
        if opts.expect_chain_hash.is_some() {
            return Err(ViewToolError::Refused(format!(
                "cannot match --expect-chain-hash: partition log has released position \
                 {checkpoint} (earliest retained position is {}) (damage mark kept)",
                summary.log_start
            )));
        }
        (
            LogPositionConfirmation::LogDoesNotReach { checkpoint },
            CheckLogOutcome::LogReleased {
                checkpoint,
                log_start: summary.log_start,
            },
        )
    };

    let new_count = DiskViewStore::clear_damage_mark(&*view_dir, &report, confirmation)?;
    Ok(ViewCheckOutcome {
        report,
        backup_generation: None,
        mark_cleared: true,
        marks_cleared: Some(new_count),
        log_outcome,
    })
}

/// Takes an offline hard-linked backup of a stopped disk-backed view, reading
/// the batch chain-hash anchor at the backup's checkpoint directly from the
/// partition log (unless [`ViewBackupOptions::no_log`] is set).
pub fn view_backup(
    view_path: &Path,
    opts: &ViewBackupOptions,
) -> Result<ViewBackupOutcome, ViewToolError> {
    ensure_real_dir(view_path)?;
    let has_log = opts.log.data_dir.is_some() || opts.log.log_dir.is_some();
    if opts.no_log && has_log {
        return Err(ViewToolError::Usage(
            "--no-log cannot be combined with --data or --log".into(),
        ));
    }
    if !opts.no_log && !has_log {
        return Err(ViewToolError::Usage(
            "view backup requires --data <DIR> or --log <DIR> to record the log anchor (or pass \
             --no-log for an explicitly unanchored local backup)"
                .into(),
        ));
    }
    if let Some(dst) = &opts.copy_to {
        ensure_distinct_paths(view_path, dst)?;
        prepare_empty_copy_target(dst)?;
    }

    let _locks = acquire_related_locks(view_path, &opts.log, None)?;
    let view_dir = StdDir::open(view_path, StdOptions::default())?;
    let unit_bytes = unit_for_dir(&*view_dir)?;

    let local_manifest = match read_highest_manifest_opt(&*view_dir)? {
        Some((_, m)) => m,
        None => {
            // Check for an existing damage mark before reporting missing manifest.
            let fallback_cfg = DiskViewConfig::default();
            if let Some(mark) = DiskViewStore::damage_at(&*view_dir, &fallback_cfg)? {
                return Err(ViewToolError::Corrupt(mark));
            }
            return Err(ViewToolError::Refused(
                "directory holds no disk-backed view manifest to back up".into(),
            ));
        }
    };
    validate_partition_match(Some(local_manifest.identity.partition), opts.log.partition)?;

    let config = config_from_manifest(&*view_dir, &local_manifest, unit_bytes, &opts.overrides)?;

    if let Some(mark) = DiskViewStore::damage_at(&*view_dir, &config)? {
        return Err(ViewToolError::Corrupt(mark));
    }

    let mut log = if opts.no_log {
        None
    } else {
        let opened = open_partition_log(&opts.log, Some(config.partition))?;
        let summary = opened.summary();
        if summary.recovering {
            return Err(ViewToolError::Refused(
                "cannot read backup log anchor: replica superblock is marked recovering; restart \
                 and catch up with the group first (or pass --no-log for an unanchored backup)"
                    .into(),
            ));
        }
        if local_manifest.header.position > summary.commit_lsn {
            return Err(ViewToolError::Refused(format!(
                "view manifest position {} is ahead of the partition log's committed position {}",
                local_manifest.header.position, summary.commit_lsn
            )));
        }
        Some(opened)
    };

    let mut anchor_err: Option<ViewToolError> = None;
    let mut anchor_note: Option<String> = None;
    let result = DiskViewStore::backup_offline(view_dir.clone(), &config, opts.replica, |pos| {
        let Some(log_ref) = log.as_mut() else {
            anchor_note = Some(format!(
                "backup carries no chain hash at position {pos} (--no-log was given; repairs only \
                 replica {} and is refused for peer restore)",
                opts.replica
            ));
            return None;
        };
        if pos == Lsn::ZERO {
            anchor_note = Some(format!(
                "backup carries no chain hash at position 0 (empty view; repairs only replica {} \
                 and is refused for peer restore)",
                opts.replica
            ));
            return None;
        }
        let summary = log_ref.summary();
        if pos > summary.commit_lsn {
            anchor_err = Some(ViewToolError::Refused(format!(
                "view checkpoint {pos} is ahead of the partition log's committed position {}",
                summary.commit_lsn
            )));
            return None;
        }
        match log_ref.lookup_anchor(pos) {
            Ok(AnchorLookup::Anchor(anchor)) => Some(anchor),
            Ok(AnchorLookup::UnchainedFormat1) => {
                anchor_note = Some(format!(
                    "backup carries no chain hash at position {pos} (format-1 WAL segment has no \
                     chain hash; repairs only replica {} and is refused for peer restore)",
                    opts.replica
                ));
                None
            }
            Ok(AnchorLookup::Unavailable) => {
                anchor_note = Some(format!(
                    "backup carries no chain hash at position {pos} (batch is no longer in the \
                     local log starting at {}; repairs only replica {} and is refused for peer \
                     restore)",
                    summary.log_start, opts.replica
                ));
                None
            }
            Err(err) => {
                anchor_err = Some(err);
                None
            }
        }
    })?;

    if let Some(err) = anchor_err {
        return Err(err);
    }

    let copied_to = if let Some(dst) = &opts.copy_to {
        let bk_name = result.dir_name.as_deref().ok_or_else(|| {
            ViewToolError::Refused("backup did not create a backup directory".into())
        })?;
        let src_bk = view_path.join(bk_name);
        copy_complete_backup_dir(&src_bk, dst, result.generation)?;
        Some(dst.clone())
    } else {
        None
    };

    Ok(ViewBackupOutcome {
        result,
        copied_to,
        anchor_note,
    })
}

/// Restores a stopped disk-backed view via path `(a)` (`--backup`), path `(b)`
/// (`--from`), or path `(c)` (`--from --peer`).
pub fn view_restore(
    view_path: &Path,
    opts: &ViewRestoreOptions,
) -> Result<RestoreReport, ViewToolError> {
    ensure_real_dir(view_path)?;
    if opts.log.data_dir.is_none() && opts.log.log_dir.is_none() {
        return Err(ViewToolError::Usage(
            "view restore requires --data <DIR> or --log <DIR> to verify log reach and chain hash"
                .into(),
        ));
    }
    if let RestoreSource::OffDeviceCopy(from) | RestoreSource::PeerCopy(from) = &opts.source {
        ensure_real_dir(from)?;
        ensure_distinct_paths(view_path, from)?;
    }
    if let RestoreSource::OwnBackup(0) = opts.source {
        return Err(ViewToolError::Usage(
            "--backup generation must be nonzero".into(),
        ));
    }

    let _locks = acquire_related_locks(view_path, &opts.log, None)?;
    let view_dir = StdDir::open(view_path, StdOptions::default())?;
    let unit_bytes = unit_for_dir(&*view_dir)?;

    let local_manifest_res = read_highest_manifest_opt(&*view_dir);
    let local_manifest = match &local_manifest_res {
        Ok(Some((_, m))) => Some(m),
        _ => None,
    };
    let inferred_part = local_manifest
        .map(|m| m.identity.partition)
        .or(opts.overrides.partition);
    validate_partition_match(
        local_manifest.map(|m| m.identity.partition),
        opts.log.partition,
    )?;

    let log = open_partition_log(&opts.log, inferred_part)?;
    if log.summary().recovering {
        return Err(ViewToolError::Refused(
            "cannot restore view: replica superblock is marked recovering; restart and catch up \
             with the group before verifying commit position and chain hash"
                .into(),
        ));
    }
    let oracle = PartitionLogOracle::new(log);

    match &opts.source {
        RestoreSource::OwnBackup(generation) => {
            let config = resolve_local_restore_config(
                &*view_dir,
                local_manifest_res.as_ref(),
                unit_bytes,
                &opts.overrides,
            )?;
            Ok(DiskViewStore::restore_from_backup(
                &*view_dir,
                *generation,
                &config,
                opts.replica,
                &oracle,
            )?)
        }
        RestoreSource::OffDeviceCopy(from_path) => {
            let config = resolve_local_restore_config(
                &*view_dir,
                local_manifest_res.as_ref(),
                unit_bytes,
                &opts.overrides,
            )?;
            let from_dir = ReadOnlyDir::open(from_path)?;
            Ok(DiskViewStore::restore_from_copy(
                &*view_dir,
                &*from_dir,
                &config,
                opts.replica,
                &oracle,
            )?)
        }
        RestoreSource::PeerCopy(from_path) => {
            // Never derive receiver identity from the peer backup! Use the local
            // view's own manifest when readable; otherwise pass a structurally
            // valid config so `restore_from_peer` still evaluates anchor presence,
            // peer-ahead ordering guidance, anchor equality, log reach, and then
            // refuses by name that the receiver manifest cannot be read.
            let config = match local_manifest {
                Some(m) => config_from_manifest(&*view_dir, m, unit_bytes, &opts.overrides)?,
                None => config_from_overrides_only(&*view_dir, unit_bytes, &opts.overrides)?,
            };
            let from_dir = ReadOnlyDir::open(from_path)?;
            Ok(DiskViewStore::restore_from_peer(
                &*view_dir, &*from_dir, &config, &oracle,
            )?)
        }
    }
}

/// Replaces one damaged sorted run in a stopped disk-backed view from an
/// off-device copy (path `(b')`), keeping the view's own position with no
/// partition log required.
pub fn view_put_run(
    view_path: &Path,
    opts: &ViewPutRunOptions,
) -> Result<RestoreReport, ViewToolError> {
    if opts.run_number == 0 {
        return Err(ViewToolError::Usage("run number must be nonzero".into()));
    }
    ensure_real_dir(view_path)?;
    ensure_real_dir(&opts.from_dir)?;
    ensure_distinct_paths(view_path, &opts.from_dir)?;

    let log_source = LogSource {
        data_dir: opts.data_dir.clone(),
        ..LogSource::default()
    };
    let _locks = acquire_related_locks(view_path, &log_source, Some(&opts.from_dir))?;
    let view_dir = StdDir::open(view_path, StdOptions::default())?;
    let from_dir = ReadOnlyDir::open(&opts.from_dir)?;
    Ok(DiskViewStore::put_run(
        &*view_dir,
        &*from_dir,
        opts.run_number,
    )?)
}

/// Empties a stopped disk-backed view directory so the next node start rebuilds
/// the view from position 1 (path `(d)`), refusing if the partition log has
/// released its start or if `<dir>` holds unrecognized non-view entries.
pub fn view_rebuild(
    view_path: &Path,
    opts: &ViewRebuildOptions,
) -> Result<ViewRebuildOutcome, ViewToolError> {
    ensure_real_dir(view_path)?;
    if opts.log.data_dir.is_none() && opts.log.log_dir.is_none() {
        return Err(ViewToolError::Usage(
            "view rebuild requires --data <DIR> or --log <DIR> to verify the partition log still \
             reaches its start"
                .into(),
        ));
    }
    if let Some(data) = &opts.log.data_dir {
        ensure_distinct_paths(view_path, data)?;
    }
    if let Some(log_dir) = &opts.log.log_dir {
        ensure_distinct_paths(view_path, log_dir)?;
    }

    let _locks = acquire_related_locks(view_path, &opts.log, None)?;

    // Reject directories containing any unrecognized file, symlink, or
    // non-view subdirectory BEFORE checking or deleting anything.
    let plan = plan_view_dir_empty(view_path)?;

    let ro_view = ReadOnlyDir::open(view_path)?;
    let inferred_part = read_highest_manifest_opt(&*ro_view)
        .ok()
        .flatten()
        .map(|(_, m)| m.identity.partition);
    validate_partition_match(inferred_part, opts.log.partition)?;

    let log = open_partition_log(&opts.log, inferred_part)?;
    let summary = log.summary();
    if summary.recovering {
        return Err(ViewToolError::Refused(
            "cannot rebuild view from scratch: replica superblock is marked recovering; restart \
             and catch up with the group before confirming log start"
                .into(),
        ));
    }
    if !summary.retains_start {
        return Err(ViewToolError::Refused(format!(
            "cannot rebuild view from scratch: the partition log has released its start \
             (earliest retained position is {})",
            summary.log_start
        )));
    }

    // Empty subdirectories first, syncing each directory before removing it,
    // then remove view files, keeping DAMAGE.tmp and DAMAGE until the very end
    // so an interrupted rebuild leaves any existing mark intact.
    let mut files_removed = 0u64;
    let mut dirs_removed = 0u64;

    for (subdir_name, entries) in &plan.subdirs {
        let sub_path = view_path.join(subdir_name);
        for file_name in entries {
            remove_file_if_present(&sub_path.join(file_name))?;
            files_removed = files_removed.saturating_add(1);
        }
        sync_os_dir(&sub_path)?;
        fs::remove_dir(&sub_path)?;
        dirs_removed = dirs_removed.saturating_add(1);
    }

    // Remove manifests highest-first, then remaining non-mark files.
    for file_name in &plan.manifests_desc {
        remove_file_if_present(&view_path.join(file_name))?;
        files_removed = files_removed.saturating_add(1);
    }
    for file_name in &plan.other_files {
        remove_file_if_present(&view_path.join(file_name))?;
        files_removed = files_removed.saturating_add(1);
    }
    if files_removed > 0 || dirs_removed > 0 {
        sync_os_dir(view_path)?;
    }

    let mut cleared_damage_mark = false;
    if plan.has_damage_tmp {
        remove_file_if_present(&view_path.join(DAMAGE_TMP_NAME))?;
        files_removed = files_removed.saturating_add(1);
        cleared_damage_mark = true;
    }
    if plan.has_damage {
        remove_file_if_present(&view_path.join(DAMAGE_NAME))?;
        files_removed = files_removed.saturating_add(1);
        cleared_damage_mark = true;
    }
    if cleared_damage_mark {
        sync_os_dir(view_path)?;
    }

    Ok(ViewRebuildOutcome {
        files_removed,
        dirs_removed,
        cleared_damage_mark,
        log: summary,
    })
}

/// Inspects a disk-backed view directory strictly read-only, reporting any
/// damage mark, the durable `marks_cleared` counter, and whether each repair
/// path `(a)`, `(b)`, `(b')`, `(c)`, and `(d)` is open or refused with the
/// exact check(s) that refuse it.
///
/// Never creates, writes, truncates, or marks any file.
pub fn view_status(
    view_path: &Path,
    opts: &ViewStatusOptions,
) -> Result<ViewStatusReport, ViewToolError> {
    ensure_real_dir(view_path)?;
    if let Some(0) = opts.backup_generation {
        return Err(ViewToolError::Usage(
            "--backup generation must be nonzero".into(),
        ));
    }
    if let Some(0) = opts.run_number {
        return Err(ViewToolError::Usage("--run number must be nonzero".into()));
    }
    if let Some(from) = &opts.from_dir {
        ensure_real_dir(from)?;
    }

    let ro_view = ReadOnlyDir::open(view_path)?;
    let view_unit = unit_for_dir(&*ro_view).ok();
    let has_damage_tmp = ro_view.exists(DAMAGE_TMP_NAME)?;

    let (local_manifest, manifest_summary, manifest_error) =
        match read_highest_manifest_opt(&*ro_view) {
            Ok(Some((_, m))) => {
                let summary = summarize_manifest(&m);
                (Some(m), Some(summary), None)
            }
            Ok(None) => (
                None,
                None,
                Some("view directory holds no manifest".to_string()),
            ),
            Err(err) => (None, None, Some(err.to_string())),
        };

    let mut name_cfg = DiskViewConfig::default();
    if let Some(m) = &local_manifest {
        name_cfg.partition = m.identity.partition;
        name_cfg.projection = m.identity.name.clone();
        name_cfg.cluster = m.identity.cluster;
        name_cfg.app_version = m.identity.app_version.clone();
    }
    let (damage_mark, damage_mark_error) = match DiskViewStore::damage_at(&*ro_view, &name_cfg) {
        Ok(text) => (text, None),
        Err(StoreError::Io(e)) => return Err(ViewToolError::Io(e)),
        Err(err) => (None, Some(err.to_string())),
    };

    let marks_cleared = match DiskViewStore::marks_cleared_at(&*ro_view) {
        Ok(count) => Ok(count),
        Err(StoreError::Io(e)) => return Err(ViewToolError::Io(e)),
        Err(err) => Err(err.to_string()),
    };

    let (local_backups, local_backups_error) = match list_complete_backups(&*ro_view) {
        Ok(list) => (list, None),
        Err(StoreError::Io(e)) => return Err(ViewToolError::Io(e)),
        Err(err) => (Vec::new(), Some(err.to_string())),
    };

    let log_requested = opts.log.data_dir.is_some() || opts.log.log_dir.is_some();
    let inferred_part = local_manifest.as_ref().map(|m| m.identity.partition);
    let (mut log, log_summary, log_error) = if log_requested {
        match validate_partition_match(inferred_part, opts.log.partition)
            .and_then(|()| open_partition_log(&opts.log, inferred_part))
        {
            Ok(opened) => {
                let summary = opened.summary();
                (Some(opened), Some(summary), None)
            }
            Err(err) => (None, None, Some(err.to_string())),
        }
    } else {
        (None, None, None)
    };

    let from_ro = match &opts.from_dir {
        Some(path) => Some(ReadOnlyDir::open(path)?),
        None => None,
    };
    let from_dir: Option<&dyn Dir> = from_ro.as_deref().map(|d| d as &dyn Dir);

    let path_a = evaluate_path_a(
        &*ro_view,
        view_unit,
        local_manifest.as_ref(),
        &local_backups,
        local_backups_error.as_deref(),
        opts,
        log.as_mut(),
        log_error.as_deref(),
    );
    let path_b = evaluate_path_b(
        from_dir,
        view_unit,
        local_manifest.as_ref(),
        opts.replica,
        log.as_mut(),
        log_error.as_deref(),
    );
    let path_b_prime = evaluate_path_b_prime(
        from_dir,
        view_unit,
        local_manifest.as_ref(),
        manifest_error.as_deref(),
        opts.run_number,
    );
    let path_c = evaluate_path_c(
        from_dir,
        view_unit,
        local_manifest.as_ref(),
        manifest_error.as_deref(),
        log.as_mut(),
        log_error.as_deref(),
    );
    let path_d = evaluate_path_d(log_summary.as_ref(), log_error.as_deref());

    let clear_mark_applicable =
        damage_mark.is_some() || damage_mark_error.is_some() || has_damage_tmp;

    Ok(ViewStatusReport {
        damage_mark,
        damage_mark_error,
        has_damage_tmp,
        marks_cleared,
        manifest: manifest_summary,
        manifest_error,
        local_backups,
        local_backups_error,
        log: log_summary,
        log_error,
        paths: vec![path_a, path_b, path_b_prime, path_c, path_d],
        clear_mark_applicable,
    })
}

/// Evaluates repair path `(a)` (own hard-linked backup) strictly read-only.
#[allow(clippy::too_many_arguments)]
fn evaluate_path_a(
    ro_view: &dyn Dir,
    view_unit: Option<usize>,
    local_manifest: Option<&Manifest>,
    local_backups: &[BackupRecord],
    backups_err: Option<&str>,
    opts: &ViewStatusOptions,
    log: Option<&mut PartitionLog>,
    log_err: Option<&str>,
) -> PathStatus {
    let mut reasons = Vec::new();
    let chosen_gen = match opts.backup_generation {
        Some(g) => Some(g),
        None => local_backups.iter().map(|b| b.generation).max(),
    };
    let Some(generation) = chosen_gen else {
        if let Some(err) = backups_err {
            reasons.push(format!("cannot read local backup index: {err}"));
        } else {
            reasons.push("no backup".to_string());
        }
        return PathStatus {
            code: "a",
            label: "own hard-linked backup",
            open: false,
            reasons,
        };
    };
    let bk_name = backup_dir_name(generation);
    let bk_dir = match ro_view.open_subdir(&bk_name) {
        Ok(Some(d)) => d,
        Ok(None) => {
            reasons.push(format!("no backup ({bk_name} does not exist)"));
            return PathStatus {
                code: "a",
                label: "own hard-linked backup",
                open: false,
                reasons,
            };
        }
        Err(e) => {
            reasons.push(format!("cannot open {bk_name}: {e}"));
            return PathStatus {
                code: "a",
                label: "own hard-linked backup",
                open: false,
                reasons,
            };
        }
    };
    evaluate_local_backup_source(
        "a",
        "own hard-linked backup",
        &*bk_dir,
        Some(generation),
        view_unit,
        local_manifest,
        opts.replica,
        log,
        log_err,
    )
}

/// Evaluates repair path `(b)` (off-device backup copy) strictly read-only.
fn evaluate_path_b(
    from_ro: Option<&dyn Dir>,
    view_unit: Option<usize>,
    local_manifest: Option<&Manifest>,
    local_replica: u64,
    log: Option<&mut PartitionLog>,
    log_err: Option<&str>,
) -> PathStatus {
    let Some(from_dir) = from_ro else {
        return PathStatus {
            code: "b",
            label: "off-device backup copy",
            open: false,
            reasons: vec!["no backup copy supplied (pass --from <DIR> to check)".to_string()],
        };
    };
    evaluate_local_backup_source(
        "b",
        "off-device backup copy",
        from_dir,
        None,
        view_unit,
        local_manifest,
        local_replica,
        log,
        log_err,
    )
}

/// Shared read-only check for paths `(a)` and `(b)`.
#[allow(clippy::too_many_arguments)]
fn evaluate_local_backup_source(
    code: &'static str,
    label: &'static str,
    source_dir: &dyn Dir,
    expected_gen: Option<u64>,
    view_unit: Option<usize>,
    local_manifest: Option<&Manifest>,
    local_replica: u64,
    log: Option<&mut PartitionLog>,
    log_err: Option<&str>,
) -> PathStatus {
    let mut reasons = Vec::new();
    match DiskViewStore::check_backup(source_dir) {
        Ok(report) => {
            if let Some(finding) = &report.first_finding {
                reasons.push(format!("backup fails its check ({finding})"));
            } else if let Some(exp) = expected_gen
                && report.manifest_generation != exp
            {
                reasons.push(format!(
                    "backup fails its check (expected manifest gen {exp}, found {})",
                    report.manifest_generation
                ));
            }
        }
        Err(err) => reasons.push(format!("backup fails its check ({err})")),
    }

    let bk_manifest = read_highest_manifest_opt(source_dir).ok().flatten();
    let bk_record = bk_manifest.as_ref().and_then(|(_, m)| {
        BackupRecord::read_from(source_dir, Some(m.header.unit_bytes as usize)).ok()
    });

    if let Some((_, m)) = &bk_manifest {
        if let Some(unit) = view_unit
            && unit > m.header.unit_bytes as usize
        {
            reasons.push(format!(
                "device write unit {unit} exceeds backup manifest unit size {}",
                m.header.unit_bytes
            ));
        }
        if let Some(loc) = local_manifest {
            if !m.identity.matches(&loc.identity) {
                reasons.push("backup identity differs from this view".to_string());
            }
            if m.header.filter_key != loc.header.filter_key {
                reasons.push("backup filter_key differs from this view".to_string());
            }
            if m.header.journal_secret != loc.header.journal_secret {
                reasons.push("backup journal_secret differs from this view".to_string());
            }
        }
    }

    if let Some(rec) = bk_record {
        let pos = rec.position;
        if rec.replica != local_replica {
            if rec.anchor.is_none() {
                reasons.push(format!(
                    "the backup carries no chain hash at position {pos} and was taken on replica \
                     {}, not local replica {local_replica}",
                    rec.replica
                ));
            } else {
                reasons.push(format!(
                    "backup was taken on replica {}, not local replica {local_replica} (use path \
                     (c) with --peer for another replica)",
                    rec.replica
                ));
            }
        }
        check_backup_against_log(pos, rec.anchor, false, log, log_err, &mut reasons);
        if reasons.is_empty() {
            let anchor_desc = match rec.anchor {
                Some(a) => format!("chain hash {:016x} matched", a.chain_hash),
                None => "unanchored own-replica backup".to_string(),
            };
            let note = if local_manifest.is_none() {
                format!(
                    "backup gen {} at position {pos} ({anchor_desc}; local manifest unreadable, \
                     supply expected identity flags on restore)",
                    rec.generation
                )
            } else {
                format!(
                    "backup gen {} at position {pos} ({anchor_desc})",
                    rec.generation
                )
            };
            return PathStatus {
                code,
                label,
                open: true,
                reasons: vec![note],
            };
        }
    } else if reasons.is_empty() {
        reasons.push("backup fails its check (BACKUP record or manifest unreadable)".to_string());
    }

    PathStatus {
        code,
        label,
        open: false,
        reasons,
    }
}

/// Evaluates repair path `(b')` (single run replacement) strictly read-only.
fn evaluate_path_b_prime(
    from_ro: Option<&dyn Dir>,
    view_unit: Option<usize>,
    local_manifest: Option<&Manifest>,
    manifest_err: Option<&str>,
    run_number: Option<u64>,
) -> PathStatus {
    let mut reasons = Vec::new();
    let Some(loc) = local_manifest else {
        let why = manifest_err.unwrap_or("view holds no manifest");
        reasons.push(format!("view manifest cannot be read ({why})"));
        return PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: false,
            reasons,
        };
    };
    let unit_bytes = loc.header.unit_bytes as usize;
    if let Some(unit) = view_unit
        && unit > unit_bytes
    {
        reasons.push(format!(
            "device write unit {unit} exceeds manifest unit size {unit_bytes}"
        ));
    }
    let Some(from_dir) = from_ro else {
        reasons
            .push("no backup copy supplied (pass --from <DIR> [--run <N>] to check)".to_string());
        return PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: false,
            reasons,
        };
    };
    if let Some(target_run) = run_number {
        let Some(entry) = loc.runs.iter().find(|r| r.meta.header.run == target_run) else {
            reasons.push(format!("manifest does not name run {target_run}"));
            return PathStatus {
                code: "b'",
                label: "single run replacement (put-run)",
                open: false,
                reasons,
            };
        };
        let rname = run_file_name(target_run);
        match RunReader::open_expected(from_dir, &entry.meta, unit_bytes) {
            Ok(reader) => match reader.check_counted(&loc.header.filter_key) {
                Ok(_) if reasons.is_empty() => {
                    return PathStatus {
                        code: "b'",
                        label: "single run replacement (put-run)",
                        open: true,
                        reasons: vec![format!(
                            "run {target_run} ({rname}) matches manifest header CRC and passes \
                             block checks (no log needed)"
                        )],
                    };
                }
                Ok(_) => {}
                Err(err) => reasons.push(format!("replacement run {rname} fails check ({err})")),
            },
            Err(RunError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                reasons.push(format!(
                    "replacement run {rname} is missing from backup copy"
                ));
            }
            Err(err) => reasons.push(format!("replacement run {rname} fails check ({err})")),
        }
        return PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: false,
            reasons,
        };
    }

    if loc.runs.is_empty() {
        reasons.push("manifest names no sorted runs to replace".to_string());
        return PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: false,
            reasons,
        };
    }
    let mut intact = 0usize;
    for entry in &loc.runs {
        if let Ok(reader) = RunReader::open_expected(from_dir, &entry.meta, unit_bytes)
            && reader.check_counted(&loc.header.filter_key).is_ok()
        {
            intact += 1;
        }
    }
    if intact > 0 && reasons.is_empty() {
        PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: true,
            reasons: vec![format!(
                "{intact}/{} manifest runs present and intact in backup copy (no log needed)",
                loc.runs.len()
            )],
        }
    } else {
        if intact == 0 {
            reasons
                .push("backup copy holds no intact run matching this view's manifest".to_string());
        }
        PathStatus {
            code: "b'",
            label: "single run replacement (put-run)",
            open: false,
            reasons,
        }
    }
}

/// Evaluates repair path `(c)` (peer replica backup) strictly read-only.
fn evaluate_path_c(
    from_ro: Option<&dyn Dir>,
    view_unit: Option<usize>,
    local_manifest: Option<&Manifest>,
    manifest_err: Option<&str>,
    log: Option<&mut PartitionLog>,
    log_err: Option<&str>,
) -> PathStatus {
    let mut reasons = Vec::new();
    match local_manifest {
        Some(loc) => {
            if loc.identity.cluster == 0 {
                reasons.push("view cluster id is 0 (peer restore requires a replica group)".into());
            }
            if loc.identity.app_version.is_empty() {
                reasons.push("view app_version is empty (peer restore requires a version)".into());
            }
            if (loc.identity.declared & READS_ONLY_THROUGH_STEP_BIT) == 0 {
                reasons.push("the view does not declare reads_only_through_step".into());
            }
        }
        None => {
            let why = manifest_err.unwrap_or("no manifest present");
            reasons.push(format!(
                "cannot verify receiver's reads_only_through_step declaration because the view's \
                 manifest cannot be read ({why})"
            ));
        }
    }

    let Some(from_dir) = from_ro else {
        reasons.push("no backup copy supplied (pass --from <DIR> to check)".into());
        return PathStatus {
            code: "c",
            label: "peer replica backup (--peer)",
            open: false,
            reasons,
        };
    };

    let bk_manifest = match read_highest_manifest_opt(from_dir) {
        Ok(Some((_, m))) => Some(m),
        Ok(None) => {
            reasons.push("peer backup directory holds no manifest".into());
            None
        }
        Err(err) => {
            reasons.push(format!("backup fails its check ({err})"));
            None
        }
    };

    let bk_record = match &bk_manifest {
        Some(m) => match BackupRecord::read_from(from_dir, Some(m.header.unit_bytes as usize)) {
            Ok(rec) => {
                if let Err(why) = rec.matches_header(&m.header) {
                    reasons.push(format!("backup fails its check ({why})"));
                    None
                } else {
                    Some(rec)
                }
            }
            Err(err) => {
                reasons.push(format!("backup fails its check ({err})"));
                None
            }
        },
        None => None,
    };

    if let Some(rec) = bk_record {
        let pos = rec.position;
        if rec.anchor.is_none() {
            reasons.push(format!(
                "the backup carries no chain hash at position {pos}"
            ));
        }
        check_backup_against_log(pos, rec.anchor, true, log, log_err, &mut reasons);
    }

    if let Some(bm) = &bk_manifest {
        if bm.identity.cluster == 0 {
            reasons.push("peer backup cluster id is 0".into());
        }
        if bm.identity.app_version.is_empty() {
            reasons.push("peer backup app_version is empty".into());
        }
        if (bm.identity.declared & READS_ONLY_THROUGH_STEP_BIT) == 0 {
            reasons.push("the peer backup does not declare reads_only_through_step".into());
        }
        if let Some(unit) = view_unit
            && unit > bm.header.unit_bytes as usize
        {
            reasons.push(format!(
                "device write unit {unit} exceeds backup manifest unit size {}",
                bm.header.unit_bytes
            ));
        }
        if let Some(loc) = local_manifest {
            if bm.identity.cluster != 0
                && loc.identity.cluster != 0
                && bm.identity.cluster != loc.identity.cluster
            {
                reasons.push(format!(
                    "cluster id differs (backup {}, view {})",
                    bm.identity.cluster, loc.identity.cluster
                ));
            }
            if bm.identity.partition != loc.identity.partition {
                reasons.push(format!(
                    "partition differs (backup {}, view {})",
                    bm.identity.partition, loc.identity.partition
                ));
            }
            if bm.identity.name != loc.identity.name {
                reasons.push(format!(
                    "projection name differs (backup {:?}, view {:?})",
                    bm.identity.name, loc.identity.name
                ));
            }
            if !bm.identity.app_version.is_empty()
                && !loc.identity.app_version.is_empty()
                && bm.identity.app_version != loc.identity.app_version
            {
                reasons.push(format!(
                    "app_version differs (backup {:?}, view {:?})",
                    bm.identity.app_version, loc.identity.app_version
                ));
            }
            if bm.header.filter_key != loc.header.filter_key {
                reasons.push("filter_key differs between backup and view".into());
            }
        }
        match DiskViewStore::check_backup(from_dir) {
            Ok(report) => {
                if let Some(finding) = &report.first_finding {
                    reasons.push(format!("backup fails its check ({finding})"));
                }
            }
            Err(err) => reasons.push(format!("backup fails its check ({err})")),
        }
    }

    if reasons.is_empty()
        && let Some(rec) = bk_record
        && let Some(anchor) = rec.anchor
    {
        return PathStatus {
            code: "c",
            label: "peer replica backup (--peer)",
            open: true,
            reasons: vec![format!(
                "peer backup gen {} at position {} (chain hash {:016x} matched, mutual \
                 reads_only_through_step)",
                rec.generation, rec.position, anchor.chain_hash
            )],
        };
    }

    PathStatus {
        code: "c",
        label: "peer replica backup (--peer)",
        open: false,
        reasons,
    }
}

/// Evaluates repair path `(d)` (rebuild from start of log) strictly read-only.
fn evaluate_path_d(log_summary: Option<&LogSummary>, log_err: Option<&str>) -> PathStatus {
    match log_summary {
        None => {
            let reason = match log_err {
                Some(err) => format!("partition log unreadable ({err})"),
                None => "no partition log supplied (pass --data or --log to check)".to_string(),
            };
            PathStatus {
                code: "d",
                label: "rebuild from start of log",
                open: false,
                reasons: vec![reason],
            }
        }
        Some(summary) if summary.recovering => PathStatus {
            code: "d",
            label: "rebuild from start of log",
            open: false,
            reasons: vec![
                "replica superblock is marked recovering; restart and catch up first".to_string(),
            ],
        },
        Some(summary) if !summary.retains_start => PathStatus {
            code: "d",
            label: "rebuild from start of log",
            open: false,
            reasons: vec![format!(
                "the log has released its start (earliest retained position is {})",
                summary.log_start
            )],
        },
        Some(summary) => PathStatus {
            code: "d",
            label: "rebuild from start of log",
            open: true,
            reasons: vec![format!(
                "log retains position 1 (commit position {})",
                summary.commit_lsn
            )],
        },
    }
}

/// Appends log commit, anchor, and `P + 1` reachability check failures to `reasons`.
fn check_backup_against_log(
    pos: Lsn,
    bk_anchor: Option<LogAnchor>,
    is_peer: bool,
    log: Option<&mut PartitionLog>,
    log_err: Option<&str>,
    reasons: &mut Vec<String>,
) {
    let Some(log) = log else {
        match log_err {
            Some(err) => reasons.push(format!("partition log unreadable ({err})")),
            None => reasons.push("no partition log supplied (pass --data or --log)".to_string()),
        }
        return;
    };
    let summary = log.summary();
    if summary.recovering {
        reasons.push(
            "replica superblock is marked recovering; restart and catch up before restoring"
                .to_string(),
        );
        return;
    }
    if pos > summary.commit_lsn {
        if is_peer {
            reasons.push(format!(
                "peer backup position {pos} is ahead of this replica's committed position {}; to \
                 restore from a peer, {PEER_AHEAD_GUIDANCE}",
                summary.commit_lsn
            ));
        } else {
            reasons.push(format!(
                "backup position {pos} is ahead of committed position {}",
                summary.commit_lsn
            ));
        }
        return;
    }
    if let Some(expected) = bk_anchor {
        match log.lookup_anchor(pos) {
            Ok(AnchorLookup::Anchor(actual)) if actual != expected => {
                reasons.push(format!(
                    "the chain hash at position {pos} differs from this replica's log ({})",
                    format_anchor_diff(expected, actual)
                ));
            }
            Ok(AnchorLookup::Anchor(_)) => {}
            Ok(AnchorLookup::UnchainedFormat1 | AnchorLookup::Unavailable) => {
                reasons.push(format!(
                    "this replica's log does not hold a chain hash for batch at position {pos}"
                ));
            }
            Err(err) => reasons.push(format!("failed reading log anchor at {pos}: {err}")),
        }
    }
    match pos.0.checked_add(1).map(Lsn) {
        None => reasons.push("backup position overflows Lsn".to_string()),
        Some(next_lsn) if !log.reaches(next_lsn) => {
            reasons.push(format!(
                "the log no longer reaches position {next_lsn} (earliest retained position is {})",
                summary.log_start
            ));
        }
        Some(_) => {}
    }
}

fn format_anchor_diff(expected: LogAnchor, actual: LogAnchor) -> String {
    let mut parts = Vec::new();
    if expected.first != actual.first {
        parts.push(format!("first {} != {}", expected.first, actual.first));
    }
    if expected.count != actual.count {
        parts.push(format!("count {} != {}", expected.count, actual.count));
    }
    if expected.chain_hash != actual.chain_hash {
        parts.push(format!(
            "chain_hash {:016x} != {:016x}",
            expected.chain_hash, actual.chain_hash
        ));
    }
    parts.join(", ")
}

fn summarize_manifest(m: &Manifest) -> ManifestSummary {
    ManifestSummary {
        generation: m.header.generation,
        position: m.header.position,
        journal_epoch: m.header.journal_epoch,
        journal_seq: m.header.journal_seq,
        partition: m.identity.partition,
        cluster: m.identity.cluster,
        projection: m.identity.name.clone(),
        app_version: m.identity.app_version.clone(),
        reads_only_through_step: (m.identity.declared & READS_ONLY_THROUGH_STEP_BIT) != 0,
        unit_bytes: m.header.unit_bytes,
        block_bytes: m.header.block_bytes,
        run_count: m.runs.len(),
    }
}

fn validate_partition_match(
    inferred: Option<PartitionId>,
    explicit: Option<PartitionId>,
) -> Result<(), ViewToolError> {
    if let (Some(view_part), Some(flag_part)) = (inferred, explicit)
        && view_part != flag_part
    {
        return Err(ViewToolError::Refused(format!(
            "--partition {flag_part} does not match the view manifest's partition {view_part}"
        )));
    }
    Ok(())
}

/// Reads and strictly decodes the highest finalized `MANIFEST-<gen>` in `dir`.
fn read_highest_manifest_opt(dir: &dyn Dir) -> Result<Option<(u64, Manifest)>, StoreError> {
    let names = dir.list()?;
    let mut gens = Vec::new();
    let mut saw_zero = false;
    for name in &names {
        if is_zero_manifest_name(name) {
            saw_zero = true;
        } else if let Some(g) = parse_manifest_name(name) {
            gens.push(g);
        }
    }
    gens.sort_unstable();
    let Some(&highest) = gens.last() else {
        if saw_zero {
            return Err(StoreError::Corrupt(
                "directory holds invalid zero-generation manifest".into(),
            ));
        }
        return Ok(None);
    };
    let mname = manifest_file_name(highest);
    let file = match dir.open(&mname) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::Corrupt(format!("manifest {mname} is missing")));
        }
        Err(e) => return Err(StoreError::Io(e)),
    };
    let len = file.len()?;
    if len < MANIFEST_HEADER_BYTES as u64 || len > MAX_MANIFEST_BYTES {
        return Err(StoreError::Corrupt(format!(
            "manifest {mname} has invalid length {len}"
        )));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| StoreError::Corrupt(format!("manifest {mname} length overflows memory")))?;
    let mut raw = vec![0u8; len_usize];
    if !read_exact_file(&*file, 0, &mut raw)? {
        return Err(StoreError::Corrupt(format!(
            "unexpected end of manifest {mname}"
        )));
    }
    let manifest = Manifest::decode(&raw, Some(highest))
        .map_err(|err| StoreError::Corrupt(format!("manifest {mname} failed its check: {err}")))?;
    if manifest.header.journal_secret[8..16] != [0u8; 8] {
        return Err(StoreError::Corrupt(
            "nonzero high bytes in manifest journal secret".into(),
        ));
    }
    Ok(Some((highest, manifest)))
}

/// Resolves expected config for local restore paths `(a)` and `(b)`.
///
/// Uses the local manifest when readable; when the local manifest is absent or
/// corrupt, requires an explicit `--projection` override so a copy from an
/// unrelated view cannot be accepted silently.
fn resolve_local_restore_config(
    view_dir: &dyn Dir,
    local_manifest: Result<&Option<(u64, Manifest)>, &StoreError>,
    unit_bytes: usize,
    overrides: &ViewConfigOverrides,
) -> Result<DiskViewConfig, ViewToolError> {
    match local_manifest {
        Ok(Some((_, m))) => config_from_manifest(view_dir, m, unit_bytes, overrides),
        Ok(None) => {
            if overrides.projection.is_none() {
                return Err(ViewToolError::Refused(
                    "view directory holds no manifest; pass --projection (and --partition, \
                     --cluster, --app-version, --filter-key, --journal-secret if non-default) to \
                     verify identity before restoring"
                        .into(),
                ));
            }
            config_from_overrides_only(view_dir, unit_bytes, overrides)
        }
        Err(err) => {
            if overrides.projection.is_none() {
                return Err(ViewToolError::Refused(format!(
                    "view manifest cannot be read ({err}); pass --projection (and --partition, \
                     --cluster, --app-version, --filter-key, --journal-secret if non-default) to \
                     verify identity before restoring"
                )));
            }
            config_from_overrides_only(view_dir, unit_bytes, overrides)
        }
    }
}

fn config_from_manifest(
    view_dir: &dyn Dir,
    manifest: &Manifest,
    dir_unit: usize,
    overrides: &ViewConfigOverrides,
) -> Result<DiskViewConfig, ViewToolError> {
    let unit = (manifest.header.unit_bytes as usize).max(dir_unit);
    let mut cfg = DiskViewConfig {
        partition: overrides.partition.unwrap_or(manifest.identity.partition),
        projection: overrides
            .projection
            .clone()
            .unwrap_or_else(|| manifest.identity.name.clone()),
        app_version: overrides
            .app_version
            .clone()
            .unwrap_or_else(|| manifest.identity.app_version.clone()),
        cluster: overrides.cluster.unwrap_or(manifest.identity.cluster),
        reads_only_through_step: overrides
            .reads_only_through_step
            .unwrap_or((manifest.identity.declared & READS_ONLY_THROUGH_STEP_BIT) != 0),
        filter_key: overrides.filter_key.unwrap_or(manifest.header.filter_key),
        journal_secret: overrides
            .journal_secret
            .unwrap_or_else(|| le_u64(&manifest.header.journal_secret, 0)),
        block_bytes: overrides
            .block_bytes
            .unwrap_or(manifest.header.block_bytes as usize),
        ..DiskViewConfig::default()
    };
    apply_journal_and_run_sizing(view_dir, unit, &mut cfg, overrides)?;
    Ok(cfg)
}

fn config_from_overrides_only(
    view_dir: &dyn Dir,
    dir_unit: usize,
    overrides: &ViewConfigOverrides,
) -> Result<DiskViewConfig, ViewToolError> {
    let mut cfg = DiskViewConfig {
        partition: overrides.partition.unwrap_or(0),
        projection: overrides.projection.clone().unwrap_or_default(),
        app_version: overrides.app_version.clone().unwrap_or_default(),
        cluster: overrides.cluster.unwrap_or(0),
        reads_only_through_step: overrides.reads_only_through_step.unwrap_or(false),
        filter_key: overrides.filter_key.unwrap_or([0u8; 16]),
        journal_secret: overrides.journal_secret.unwrap_or(0),
        block_bytes: overrides.block_bytes.unwrap_or(dir_unit.max(16 << 10)),
        ..DiskViewConfig::default()
    };
    apply_journal_and_run_sizing(view_dir, dir_unit, &mut cfg, overrides)?;
    Ok(cfg)
}

/// Sizes `journal_segment_bytes`, `max_batch_bytes`, `run_bytes`, and
/// `step_bytes` to match existing `.jseg` files on disk unless overridden.
fn apply_journal_and_run_sizing(
    view_dir: &dyn Dir,
    unit_bytes: usize,
    cfg: &mut DiskViewConfig,
    overrides: &ViewConfigOverrides,
) -> Result<(), ViewToolError> {
    let seg_bytes = match overrides.journal_segment_bytes {
        Some(explicit) => explicit,
        None => {
            infer_journal_segment_bytes(view_dir, unit_bytes).unwrap_or(cfg.journal_segment_bytes)
        }
    };
    cfg.journal_segment_bytes = seg_bytes;
    let unit_u64 = unit_bytes as u64;
    let units = seg_bytes / unit_u64;
    let fit_batch = units
        .saturating_sub(2)
        .saturating_mul(unit_u64)
        .saturating_sub(JOURNAL_FRAME_OVERHEAD);
    cfg.max_batch_bytes = match overrides.max_batch_bytes {
        Some(explicit) => explicit,
        None => usize::try_from(fit_batch)
            .unwrap_or(cfg.max_batch_bytes)
            .min(cfg.max_batch_bytes),
    };
    if let Some(run_bytes) = overrides.run_bytes {
        cfg.run_bytes = run_bytes;
    } else if cfg.run_bytes < cfg.block_bytes as u64 {
        cfg.run_bytes = cfg.block_bytes as u64;
    }
    if cfg.step_bytes < unit_bytes {
        cfg.step_bytes = unit_bytes;
    }
    Ok(())
}

/// Reads the byte length of the first valid `<20 digits>.jseg` file under
/// `journal/` so offline backup and restore match the view's segment sizing.
fn infer_journal_segment_bytes(view_dir: &dyn Dir, unit_bytes: usize) -> Option<u64> {
    let jdir = view_dir.open_subdir(JOURNAL_DIR_NAME).ok()??;
    let mut names = jdir.list().ok()?;
    names.sort();
    let unit_u64 = unit_bytes as u64;
    let min_bytes = u64::from(MIN_SEGMENT_UNITS).checked_mul(unit_u64)?;
    for name in names {
        if parse_jseg_name(&name).is_none() {
            continue;
        }
        let len = jdir.open(&name).ok()?.len().ok()?;
        if len >= min_bytes && len.is_multiple_of(unit_u64) {
            return Some(len);
        }
    }
    None
}

fn parse_jseg_name(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".jseg")?;
    if stem.len() != 20 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&n| n > 0)
}

fn parse_jseg_tmp_name(name: &str) -> bool {
    name.ends_with(".jseg.tmp")
        && name
            .strip_suffix(".tmp")
            .and_then(parse_jseg_name)
            .is_some()
}

fn parse_manifest_unsynced_name(name: &str) -> Option<u64> {
    parse_manifest_name(name.strip_suffix(MANIFEST_UNSYNCED_SUFFIX)?)
}

/// Validated inventory of recognized disk-view files to remove on `rebuild`.
struct RebuildPlan {
    subdirs: Vec<(String, Vec<String>)>,
    manifests_desc: Vec<String>,
    other_files: Vec<String>,
    has_damage: bool,
    has_damage_tmp: bool,
}

fn plan_view_dir_empty(view_path: &Path) -> Result<RebuildPlan, ViewToolError> {
    let mut subdirs = Vec::new();
    let mut manifests = Vec::new();
    let mut other_files = Vec::new();
    let mut has_damage = false;
    let mut has_damage_tmp = false;

    let mut top_entries = Vec::new();
    for entry in fs::read_dir(view_path)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| {
            ViewToolError::Refused(
                "refusing to rebuild: directory contains a non-UTF-8 entry name".into(),
            )
        })?;
        let meta = fs::symlink_metadata(entry.path())?;
        top_entries.push((name, entry.path(), meta));
    }
    top_entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path, meta) in top_entries {
        if meta.file_type().is_symlink() {
            return Err(ViewToolError::Refused(format!(
                "refusing to rebuild: directory contains symbolic link {name:?}"
            )));
        }
        if meta.file_type().is_dir() {
            if name == JOURNAL_DIR_NAME {
                let files = collect_recognized_subdir(&path, &name, is_journal_entry)?;
                subdirs.push((name, files));
            } else if parse_backup_dir_name(&name).is_some() {
                let files = collect_recognized_subdir(&path, &name, is_backup_entry)?;
                subdirs.push((name, files));
            } else {
                return Err(ViewToolError::Refused(format!(
                    "refusing to rebuild: directory contains unrecognized subdirectory {name:?}"
                )));
            }
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(ViewToolError::Refused(format!(
                "refusing to rebuild: directory contains non-regular entry {name:?}"
            )));
        }
        if name == DAMAGE_NAME {
            has_damage = true;
        } else if name == DAMAGE_TMP_NAME {
            has_damage_tmp = true;
        } else if let Some(g) = parse_manifest_name(&name) {
            manifests.push((g, name));
        } else if is_recognized_top_view_file(&name) {
            other_files.push(name);
        } else {
            return Err(ViewToolError::Refused(format!(
                "refusing to rebuild: directory contains unrecognized file {name:?} (check that \
                 <DIR> is a disk-backed view directory)"
            )));
        }
    }

    manifests.sort_by(|a, b| b.0.cmp(&a.0));
    let manifests_desc = manifests.into_iter().map(|(_, n)| n).collect();
    other_files.sort();

    Ok(RebuildPlan {
        subdirs,
        manifests_desc,
        other_files,
        has_damage,
        has_damage_tmp,
    })
}

fn collect_recognized_subdir(
    dir_path: &Path,
    label: &str,
    allowed: fn(&str) -> bool,
) -> Result<Vec<String>, ViewToolError> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| {
            ViewToolError::Refused(format!(
                "refusing to rebuild: {label}/ contains a non-UTF-8 entry name"
            ))
        })?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_file() {
            return Err(ViewToolError::Refused(format!(
                "refusing to rebuild: {label}/{name} is not a regular file"
            )));
        }
        if !allowed(&name) {
            return Err(ViewToolError::Refused(format!(
                "refusing to rebuild: {label}/ contains unrecognized file {name:?}"
            )));
        }
        files.push(name);
    }
    // Remove highest-numbered entries first (manifests before runs/records).
    files.sort_by(|a, b| b.cmp(a));
    Ok(files)
}

fn is_recognized_top_view_file(name: &str) -> bool {
    name == MANIFEST_TMP
        || is_zero_manifest_name(name)
        || parse_manifest_unsynced_name(name).is_some()
        || name == RUN_ZERO_NAME
        || parse_run_name(name).is_some()
        || parse_run_tmp_name(name).is_some()
        || name == BACKUP_INDEX_NAME
        || name == BACKUP_INDEX_TMP
        || name == MARKS_CLEARED_NAME
        || name == MARKS_CLEARED_TMP_NAME
}

fn is_journal_entry(name: &str) -> bool {
    parse_jseg_name(name).is_some()
        || parse_jseg_tmp_name(name)
        || name == "00000000000000000000.jseg"
}

fn is_backup_entry(name: &str) -> bool {
    name == BACKUP_RECORD_NAME
        || name == BACKUP_RECORD_TMP
        || name == MANIFEST_TMP
        || parse_manifest_name(name).is_some()
        || parse_manifest_unsynced_name(name).is_some()
        || parse_run_name(name).is_some()
        || parse_run_tmp_name(name).is_some()
}

/// Ensures `dst` does not traverse a symlink and is either absent or empty.
fn prepare_empty_copy_target(dst: &Path) -> Result<(), ViewToolError> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ViewToolError::Refused(format!(
                    "backup copy target {} is not a real directory",
                    dst.display()
                )));
            }
            if fs::read_dir(dst)?.next().is_some() {
                return Err(ViewToolError::Refused(format!(
                    "backup copy target {} is not empty; copy into a fresh empty directory",
                    dst.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ViewToolError::Io(e)),
    }
}

/// Copies a completed backup directory streaming in 64 KiB chunks in crash-safe
/// order: runs synced first, then `BACKUP` synced, then `MANIFEST-<gen>` last.
fn copy_complete_backup_dir(src: &Path, dst: &Path, generation: u64) -> Result<(), ViewToolError> {
    ensure_real_dir(src)?;
    let mut created_ancestors = Vec::new();
    create_dir_all_tracking(dst, &mut created_ancestors)?;
    ensure_real_dir(dst)?;
    if fs::read_dir(dst)?.next().is_some() {
        return Err(ViewToolError::Refused(format!(
            "backup copy target {} is not empty",
            dst.display()
        )));
    }

    let manifest_name = manifest_file_name(generation);
    let mut run_names = Vec::new();
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| {
            ViewToolError::Corrupt("backup directory contains non-UTF-8 entry name".into())
        })?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_file() {
            return Err(ViewToolError::Corrupt(format!(
                "backup entry {name:?} is not a regular file"
            )));
        }
        if parse_run_name(&name).is_some() {
            run_names.push(name);
        }
    }
    run_names.sort();

    let mut buf = vec![0u8; STREAM_BUF];
    for rname in &run_names {
        stream_copy_atomic(&src.join(rname), dst, rname, &mut buf)?;
    }
    sync_os_dir(dst)?;
    stream_copy_atomic(
        &src.join(BACKUP_RECORD_NAME),
        dst,
        BACKUP_RECORD_NAME,
        &mut buf,
    )?;
    sync_os_dir(dst)?;
    stream_copy_atomic(&src.join(&manifest_name), dst, &manifest_name, &mut buf)?;
    sync_os_dir(dst)?;
    for ancestor in created_ancestors.iter().rev() {
        if let Some(parent) = ancestor.parent() {
            let dir_to_sync = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            sync_os_dir(dir_to_sync)?;
        }
    }
    Ok(())
}

fn create_dir_all_tracking(dst: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dst.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a real directory", cur.display()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                cur = parent.to_path_buf();
            }
            Err(e) => return Err(e),
        }
    }
    for dir in missing.into_iter().rev() {
        fs::create_dir(&dir)?;
        created.push(dir);
    }
    Ok(())
}

fn stream_copy_atomic(src: &Path, dst_dir: &Path, name: &str, buf: &mut [u8]) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file", src.display()),
        ));
    }
    let tmp = dst_dir.join(format!("{name}.tmp"));
    let final_path = dst_dir.join(name);
    let mut input = fs::File::open(src)?;
    let mut output = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let res = (|| -> io::Result<()> {
        loop {
            let n = match io::Read::read(&mut input, buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            output.write_all(&buf[..n])?;
        }
        output.sync_all()
    })();
    drop(output);
    if let Err(err) = res {
        let _ = remove_file_if_present(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, &final_path)
}

fn remove_file_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn sync_os_dir(path: &Path) -> io::Result<()> {
    let dir = fs::File::open(path)?;
    dir.sync_all()
}

fn ensure_real_dir(path: &Path) -> Result<(), ViewToolError> {
    let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            ViewToolError::Refused(format!("directory {} does not exist", path.display()))
        }
        _ => ViewToolError::Io(e),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ViewToolError::Refused(format!(
            "{} is not a real directory (symbolic links are refused)",
            path.display()
        )));
    }
    Ok(())
}

/// Resolves `path` up to its deepest existing ancestor so non-existent targets
/// are still caught when overlapping an existing source directory.
fn resolve_with_tail(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.as_os_str().is_empty() {
        std::env::current_dir()?
    } else if path.is_relative() {
        std::env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    loop {
        match fs::canonicalize(cur) {
            Ok(mut canon) => {
                for comp in tail.into_iter().rev() {
                    canon.push(comp);
                }
                return Ok(canon);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p,
                    _ => return Ok(abs),
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn ensure_distinct_paths(a: &Path, b: &Path) -> Result<(), ViewToolError> {
    let ca = resolve_with_tail(a)?;
    let cb = resolve_with_tail(b)?;
    if ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca) {
        return Err(ViewToolError::Refused(format!(
            "paths {} and {} must be distinct non-overlapping directories",
            a.display(),
            b.display()
        )));
    }
    Ok(())
}

fn path_exists_no_follow(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Acquires exclusive node `lock` files on `data_dir` (if given) and on any
/// existing enclosing node `lock` discovered around `view_path`, `log_dir`, or
/// `extra`, in sorted canonical order to avoid lock-order inversion.
fn acquire_related_locks(
    view_path: &Path,
    log: &LogSource,
    extra: Option<&Path>,
) -> Result<Vec<DirLock>, ViewToolError> {
    let mut candidates = BTreeSet::new();
    if let Some(data) = &log.data_dir {
        ensure_real_dir(data)?;
        candidates.insert(fs::canonicalize(data)?);
    }
    for path in [
        Some(view_path),
        log.log_dir.as_deref(),
        log.replica_meta.as_deref(),
        extra,
    ]
    .into_iter()
    .flatten()
    {
        if !path_exists_no_follow(path)? {
            continue;
        }
        let canon = fs::canonicalize(path)?;
        let mut cur: Option<&Path> = Some(canon.as_path());
        for _ in 0..=4 {
            let Some(dir) = cur else {
                break;
            };
            if path_exists_no_follow(&dir.join(LOCK_NAME))? {
                candidates.insert(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    let mut held = Vec::with_capacity(candidates.len());
    for dir in candidates {
        held.push(acquire_exclusive_lock(&dir)?);
    }
    Ok(held)
}

fn acquire_exclusive_lock(dir: &Path) -> Result<DirLock, ViewToolError> {
    let lock_path = dir.join(LOCK_NAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(ViewToolError::Refused(format!(
                "{} is not a regular file",
                lock_path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(ViewToolError::Io(e)),
    }
    let std_dir = StdDir::open(dir, StdOptions::default())?;
    let (lock, _) = std_dir.lock_anywhere(LOCK_NAME).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            ViewToolError::Refused(format!(
                "directory {} is locked by a running node; stop the node first",
                dir.display()
            ))
        } else {
            ViewToolError::Io(e)
        }
    })?;
    lock.ok_or_else(|| {
        ViewToolError::Refused(format!(
            "directory {} could not be locked exclusively; stop the node first",
            dir.display()
        ))
    })
}

/// Strictly read-only handle over any supported partition log format.
enum PartitionLog {
    /// Cleanly closed single-node WAL opened over [`ReadOnlyDir`].
    WalClosed {
        summary: LogSummary,
        reader: Box<dyn LogReader>,
        format1_ranges: Vec<(Lsn, Lsn)>,
    },
    /// Unclosed or spare-less single-node WAL scanned strictly read-only.
    WalReadOnly {
        summary: LogSummary,
        dir: Arc<ReadOnlyDir>,
        segments: Vec<(u64, Lsn, String)>,
    },
    /// Replicated group log in `<first:020>.frame` batch files.
    ReplicaBatches {
        summary: LogSummary,
        reader: BatchReader,
    },
    /// Replicated group log in preallocated format-4 `.rseg` segments.
    ReplicaSegments {
        summary: LogSummary,
        anchors: BTreeMap<u64, LogAnchor>,
    },
}

impl PartitionLog {
    fn summary(&self) -> LogSummary {
        match self {
            Self::WalClosed { summary, .. }
            | Self::WalReadOnly { summary, .. }
            | Self::ReplicaBatches { summary, .. }
            | Self::ReplicaSegments { summary, .. } => summary.clone(),
        }
    }

    fn reaches(&self, next_lsn: Lsn) -> bool {
        let s = self.summary();
        if s.recovering {
            return false;
        }
        if next_lsn > s.commit_lsn {
            return s.commit_lsn.0.checked_add(1) == Some(next_lsn.0);
        }
        if next_lsn <= s.base_lsn {
            return false;
        }
        s.first_lsn.is_some_and(|first| first <= next_lsn)
    }

    fn lookup_anchor(&mut self, at: Lsn) -> Result<AnchorLookup, ViewToolError> {
        if at == Lsn::ZERO {
            return Ok(AnchorLookup::Unavailable);
        }
        match self {
            Self::WalClosed {
                summary,
                reader,
                format1_ranges,
            } => {
                if at > summary.commit_lsn || summary.first_lsn.is_none_or(|f| at < f) {
                    return Ok(AnchorLookup::Unavailable);
                }
                match reader.anchor(at) {
                    Ok(Some(anchor)) => Ok(AnchorLookup::Anchor(anchor)),
                    Ok(None) => {
                        if format1_ranges.iter().any(|&(lo, hi)| at >= lo && at <= hi) {
                            Ok(AnchorLookup::UnchainedFormat1)
                        } else {
                            Ok(AnchorLookup::Unavailable)
                        }
                    }
                    Err(LogError::OutOfRange(_)) => Ok(AnchorLookup::Unavailable),
                    Err(LogError::Corrupt { lsn, detail }) => Err(ViewToolError::Corrupt(format!(
                        "partition log corrupt at {lsn}: {detail}"
                    ))),
                    Err(LogError::Io(e)) => Err(ViewToolError::Io(e)),
                    Err(other) => Err(ViewToolError::Refused(other.to_string())),
                }
            }
            Self::WalReadOnly {
                summary,
                dir,
                segments,
            } => {
                if at > summary.commit_lsn || summary.first_lsn.is_none_or(|f| at < f) {
                    return Ok(AnchorLookup::Unavailable);
                }
                let idx = segments.partition_point(|(_, first, _)| *first <= at);
                let Some((seq, _, name)) = idx.checked_sub(1).map(|i| &segments[i]) else {
                    return Ok(AnchorLookup::Unavailable);
                };
                scan_wal_segment_for_anchor(&**dir, *seq, name, at, summary.commit_lsn)
            }
            Self::ReplicaBatches { summary, reader } => {
                if summary.recovering
                    || at <= summary.base_lsn
                    || at > summary.commit_lsn
                    || summary.first_lsn.is_none_or(|f| at < f)
                {
                    return Ok(AnchorLookup::Unavailable);
                }
                match reader.anchor(at) {
                    Ok(Some(anchor)) => {
                        let Some(last) = anchor
                            .count
                            .checked_sub(1)
                            .and_then(|d| anchor.first.0.checked_add(u64::from(d)))
                        else {
                            return Ok(AnchorLookup::Unavailable);
                        };
                        if last > summary.commit_lsn.0 || !anchor.contains(at) {
                            Ok(AnchorLookup::Unavailable)
                        } else {
                            Ok(AnchorLookup::Anchor(anchor))
                        }
                    }
                    Ok(None) | Err(LogError::OutOfRange(_)) => Ok(AnchorLookup::Unavailable),
                    Err(LogError::Corrupt { lsn, detail }) => Err(ViewToolError::Corrupt(format!(
                        "replica batch log corrupt at {lsn}: {detail}"
                    ))),
                    Err(LogError::Io(e)) => Err(ViewToolError::Io(e)),
                    Err(other) => Err(ViewToolError::Refused(other.to_string())),
                }
            }
            Self::ReplicaSegments { summary, anchors } => {
                if summary.recovering
                    || at <= summary.base_lsn
                    || at > summary.commit_lsn
                    || summary.first_lsn.is_none_or(|f| at < f)
                {
                    return Ok(AnchorLookup::Unavailable);
                }
                let Some((_, &anchor)) = anchors.range(..=at.0).next_back() else {
                    return Ok(AnchorLookup::Unavailable);
                };
                let Some(last) = anchor
                    .count
                    .checked_sub(1)
                    .and_then(|d| anchor.first.0.checked_add(u64::from(d)))
                else {
                    return Ok(AnchorLookup::Unavailable);
                };
                if last > summary.commit_lsn.0 || !anchor.contains(at) {
                    Ok(AnchorLookup::Unavailable)
                } else {
                    Ok(AnchorLookup::Anchor(anchor))
                }
            }
        }
    }
}

/// [`LogOracle`] adapter wrapping a read-only [`PartitionLog`].
struct PartitionLogOracle {
    inner: std::cell::RefCell<PartitionLog>,
}

impl PartitionLogOracle {
    fn new(log: PartitionLog) -> Self {
        Self {
            inner: std::cell::RefCell::new(log),
        }
    }
}

impl LogOracle for PartitionLogOracle {
    fn commit_position(&self) -> Result<Lsn, StoreError> {
        let log = self.inner.borrow();
        let s = log.summary();
        if s.recovering {
            return Err(StoreError::Invalid(
                "replica superblock is marked recovering; commit position is untrusted".into(),
            ));
        }
        Ok(s.commit_lsn)
    }

    fn reaches(&self, next_lsn: Lsn) -> Result<bool, StoreError> {
        Ok(self.inner.borrow().reaches(next_lsn))
    }

    fn anchor(&self, at: Lsn) -> Result<Option<LogAnchor>, StoreError> {
        match self.inner.borrow_mut().lookup_anchor(at) {
            Ok(AnchorLookup::Anchor(a)) => Ok(Some(a)),
            Ok(AnchorLookup::UnchainedFormat1 | AnchorLookup::Unavailable) => Ok(None),
            Err(ViewToolError::Corrupt(m)) => Err(StoreError::Corrupt(m)),
            Err(ViewToolError::Io(e)) => Err(StoreError::Io(e)),
            Err(ViewToolError::Refused(m) | ViewToolError::Usage(m)) => Err(StoreError::Invalid(m)),
        }
    }
}

/// Resolves `source` to a single-node WAL or replica log directory and opens it
/// strictly read-only.
fn open_partition_log(
    source: &LogSource,
    inferred_partition: Option<PartitionId>,
) -> Result<PartitionLog, ViewToolError> {
    if source.data_dir.is_some() && source.log_dir.is_some() {
        return Err(ViewToolError::Usage(
            "pass either --data <DIR> or --log <DIR>, not both".into(),
        ));
    }
    if let Some(data_dir) = &source.data_dir {
        if source.replica_meta.is_some() {
            return Err(ViewToolError::Usage(
                "--replica-meta applies only with --log <BATCHES_DIR>".into(),
            ));
        }
        ensure_real_dir(data_dir)?;
        let part = source.partition.or(inferred_partition).ok_or_else(|| {
            ViewToolError::Usage(
                "cannot infer partition id (manifest unreadable); pass --partition <N> with --data"
                    .into(),
            )
        })?;
        let part_dir = data_dir.join(format!("p{part:04}"));
        ensure_real_dir(&part_dir)?;
        return open_partition_dir(&part_dir);
    }

    let log_dir = source.log_dir.as_deref().ok_or_else(|| {
        ViewToolError::Usage("supply --data <DATA_DIR> or --log <LOG_DIR>".into())
    })?;
    ensure_real_dir(log_dir)?;

    if path_exists_no_follow(&log_dir.join(PARTITIONS_NAME))? {
        return Err(ViewToolError::Usage(format!(
            "{} looks like a node data directory; pass --data instead of --log",
            log_dir.display()
        )));
    }

    if let Some(meta_dir) = &source.replica_meta {
        ensure_real_dir(meta_dir)?;
        return open_replica_log(meta_dir, log_dir);
    }

    // Direct partition dir (`p0000/`).
    let has_sub_log = dir_entry_is_real_dir(&log_dir.join("log"))?;
    let has_sub_replica = dir_entry_is_real_dir(&log_dir.join("replica"))?;
    if has_sub_log || has_sub_replica {
        return open_partition_dir(log_dir);
    }

    // Direct replica dir (`p0000/replica/`).
    if dir_entry_is_real_dir(&log_dir.join("meta"))?
        && dir_entry_is_real_dir(&log_dir.join("batches"))?
    {
        return open_replica_log(&log_dir.join("meta"), &log_dir.join("batches"));
    }

    // Inspect contents to distinguish single-node WAL vs replica `batches/`.
    let ro = ReadOnlyDir::open(log_dir)?;
    let names = ro.list()?;
    let has_replica_files = names
        .iter()
        .any(|n| batch_of(n).is_some() || segment_of(n).is_some());
    let has_wal_files = !list_segments(&*ro)?.is_empty() || names.iter().any(|n| n == "closed");

    if has_replica_files && has_wal_files {
        return Err(ViewToolError::Refused(format!(
            "directory {} mixes single-node WAL segments and replica log files",
            log_dir.display()
        )));
    }
    if has_replica_files {
        if let Some(parent) = log_dir.parent() {
            let sibling_meta = parent.join("meta");
            if dir_entry_is_real_dir(&sibling_meta)? {
                return open_replica_log(&sibling_meta, log_dir);
            }
        }
        return Err(ViewToolError::Refused(format!(
            "replica log directory {} has no adjacent meta/ superblock directory; pass \
             --replica-meta <META_DIR> or --data <DATA_DIR> so committed position is verified",
            log_dir.display()
        )));
    }

    // Empty `batches/` inside a `replica/` directory with sibling `meta/`.
    if !has_wal_files
        && log_dir.file_name().and_then(|n| n.to_str()) == Some("batches")
        && let Some(parent) = log_dir.parent()
    {
        let sibling_meta = parent.join("meta");
        if dir_entry_is_real_dir(&sibling_meta)? {
            return open_replica_log(&sibling_meta, log_dir);
        }
    }

    open_single_node_wal(log_dir)
}

fn dir_entry_is_real_dir(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(m.file_type().is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn open_partition_dir(part_dir: &Path) -> Result<PartitionLog, ViewToolError> {
    let wal_dir = part_dir.join("log");
    let rep_dir = part_dir.join("replica");
    let has_wal = dir_entry_is_real_dir(&wal_dir)?;
    let has_rep = dir_entry_is_real_dir(&rep_dir)?
        && dir_entry_is_real_dir(&rep_dir.join("meta"))?
        && dir_entry_is_real_dir(&rep_dir.join("batches"))?;
    match (has_wal, has_rep) {
        (true, true) => {
            let wal_non_empty = !ReadOnlyDir::open(&wal_dir)?.list()?.is_empty();
            if wal_non_empty {
                Err(ViewToolError::Refused(format!(
                    "partition directory {} contains both log/ and replica/; pass --log explicitly",
                    part_dir.display()
                )))
            } else {
                open_replica_log(&rep_dir.join("meta"), &rep_dir.join("batches"))
            }
        }
        (true, false) => open_single_node_wal(&wal_dir),
        (false, true) => open_replica_log(&rep_dir.join("meta"), &rep_dir.join("batches")),
        (false, false) => Err(ViewToolError::Refused(format!(
            "partition directory {} holds neither a log/ nor a replica/ directory",
            part_dir.display()
        ))),
    }
}

/// Opens a single-node WAL directory strictly read-only.
///
/// Uses [`Wal::open`] over [`ReadOnlyDir`] (calling [`LogReader::anchor`]) when
/// the WAL was closed in order with a spare segment so open writes nothing;
/// otherwise falls back to [`verify_wal`] plus single-segment read-only scanning.
fn open_single_node_wal(log_dir: &Path) -> Result<PartitionLog, ViewToolError> {
    let ro = ReadOnlyDir::open(log_dir)?;
    let headed = list_headed_segments(&*ro, false).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => ViewToolError::Corrupt(format!(
            "partition WAL {} failed header check: {e}",
            log_dir.display()
        )),
        _ => ViewToolError::Io(e),
    })?;

    if headed.is_empty() {
        let report = verify_wal(&*ro)?;
        if !report.is_clean() {
            let detail = report.findings.first().map_or_else(
                || "unknown WAL corruption".to_string(),
                |f| f.detail.clone(),
            );
            return Err(ViewToolError::Corrupt(format!(
                "partition WAL {} is damaged: {detail}",
                log_dir.display()
            )));
        }
        let summary = LogSummary {
            kind: LogKind::SingleNodeWal,
            first_lsn: None,
            log_start: Lsn(1),
            commit_lsn: Lsn::ZERO,
            base_lsn: Lsn::ZERO,
            recovering: false,
            retains_start: true,
        };
        return Ok(PartitionLog::WalReadOnly {
            summary,
            dir: ro,
            segments: Vec::new(),
        });
    }

    let seg_size = headed
        .last()
        .map_or(WalConfig::default().segment_size, |(s, _)| s.size);
    let earliest_header_first = headed[0].0.first;

    // Try fast O(1) read-only `Wal::open` over `ReadOnlyDir` first.
    let wal_cfg = WalConfig {
        segment_size: seg_size,
        ..WalConfig::default()
    };
    match Wal::open(ro.clone(), wal_cfg) {
        Ok(wal) => {
            let reader = wal
                .reader()
                .map_err(|e| ViewToolError::from(log_to_store(e)))?;
            let first_lsn = reader.first();
            let last_lsn = reader.last();
            let log_start = first_lsn.unwrap_or(earliest_header_first);
            let commit_lsn = if last_lsn > Lsn::ZERO {
                last_lsn
            } else {
                log_start.0.saturating_sub(1).into_lsn()
            };
            let retains_start = log_start <= Lsn(1);
            let mut format1_ranges = Vec::new();
            for (i, (seg, _)) in headed.iter().enumerate() {
                if seg.format == 1 {
                    let hi = headed
                        .get(i + 1)
                        .map_or(commit_lsn, |(next, _)| Lsn(next.first.0.saturating_sub(1)));
                    if hi >= seg.first {
                        format1_ranges.push((seg.first, hi));
                    }
                }
            }
            let summary = LogSummary {
                kind: LogKind::SingleNodeWal,
                first_lsn,
                log_start,
                commit_lsn,
                base_lsn: Lsn::ZERO,
                recovering: false,
                retains_start,
            };
            Ok(PartitionLog::WalClosed {
                summary,
                reader,
                format1_ranges,
            })
        }
        Err(LogError::Io(ref e))
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ReadOnlyFilesystem
                    | io::ErrorKind::Unsupported
            ) =>
        {
            // WAL was not cleanly closed (or lacked a prepared spare segment);
            // verify and inspect strictly read-only without mutating the log.
            let report = verify_wal(&*ro)?;
            if !report.is_clean() {
                let first = &report.findings[0];
                return Err(ViewToolError::Corrupt(format!(
                    "partition WAL {} is damaged at {} offset {}: {}",
                    log_dir.display(),
                    first.file,
                    first.offset,
                    first.detail
                )));
            }
            let first_lsn = report.first_lsn;
            let log_start = first_lsn.unwrap_or(earliest_header_first);
            let commit_lsn = report
                .last_lsn
                .unwrap_or_else(|| Lsn(log_start.0.saturating_sub(1)));
            let retains_start = log_start <= Lsn(1);
            let segments = headed
                .into_iter()
                .map(|(s, name)| (s.seq, s.first, name))
                .collect();
            let summary = LogSummary {
                kind: LogKind::SingleNodeWal,
                first_lsn,
                log_start,
                commit_lsn,
                base_lsn: Lsn::ZERO,
                recovering: false,
                retains_start,
            };
            Ok(PartitionLog::WalReadOnly {
                summary,
                dir: ro,
                segments,
            })
        }
        Err(LogError::Corrupt { lsn, detail }) => Err(ViewToolError::Corrupt(format!(
            "partition WAL {} is corrupt at {lsn}: {detail}",
            log_dir.display()
        ))),
        Err(LogError::Io(e)) => Err(ViewToolError::Io(e)),
        Err(other) => Err(ViewToolError::Refused(other.to_string())),
    }
}

/// Scans one verified single-node WAL segment strictly read-only in bounded
/// 64 KiB memory to locate and verify the batch anchor covering `at`.
fn scan_wal_segment_for_anchor(
    dir: &dyn Dir,
    seq: u64,
    name: &str,
    at: Lsn,
    commit_lsn: Lsn,
) -> Result<AnchorLookup, ViewToolError> {
    let file = dir.open(name)?;
    let len = file.len()?;
    if len < WAL_SEG_HEADER as u64 {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} is shorter than 64-byte header"
        )));
    }
    let mut seg_hdr = [0u8; WAL_SEG_HEADER];
    if !read_exact_file(&*file, 0, &mut seg_hdr)? {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} ended inside segment header"
        )));
    }
    if &seg_hdr[0..7] != b"ZRWAL\0\0" {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} has invalid header magic"
        )));
    }
    let format = seg_hdr[7];
    if !matches!(format, 1 | 2 | 3 | 5) {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} has unsupported format version {format}"
        )));
    }
    if crc32c(&seg_hdr[..60]) != le_u32(&seg_hdr, 60) {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} header CRC mismatch"
        )));
    }
    let hdr_seq = le_u64(&seg_hdr, 8);
    let hdr_first = Lsn(le_u64(&seg_hdr, 16));
    let hdr_size = le_u64(&seg_hdr, 24);
    let prev_chain = le_u64(&seg_hdr, 40);
    let secret = le_u64(&seg_hdr, 48);
    let kind = seg_hdr[56];
    if hdr_seq != seq || hdr_size > len {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} header metadata inconsistent (seq {hdr_seq}, size {hdr_size}, len {len})"
        )));
    }
    if format == 5 && kind > 1 {
        return Err(ViewToolError::Corrupt(format!(
            "WAL segment {name} has unknown format-5 kind {kind}"
        )));
    }
    let is_reused = format == 5 && kind == 1;
    let reused_magic = if is_reused {
        wal_reused_magic(secret, seq)
    } else {
        [0u8; 4]
    };

    let mut offset = WAL_SEG_HEADER as u64;
    let mut expected_lsn = hdr_first;
    let mut expected_chain = if format == 1 { 0 } else { prev_chain };
    let hdr_len = if format == 1 {
        WAL_V1_FRAME_HEADER
    } else {
        WAL_FRAME_HEADER
    };
    let mut buf = vec![0u8; STREAM_BUF];

    while offset + hdr_len as u64 <= hdr_size {
        let mut h = [0u8; WAL_FRAME_HEADER];
        if !read_exact_file(&*file, offset, &mut h[..hdr_len])? {
            break;
        }
        if h[..hdr_len].iter().all(|&b| b == 0) {
            break;
        }
        if is_reused {
            if h[44..48] != reused_magic {
                break;
            }
            if wal_check_v5(secret, seq, &h[4..48]) != le_u32(&h, 0) {
                return Err(ViewToolError::Corrupt(format!(
                    "WAL segment {name} batch header seal failed at offset {offset}"
                )));
            }
        } else {
            let expected_magic = match format {
                1 => *b"ZRB1",
                2 => *b"ZRB2",
                3 | 5 => *b"ZRB3",
                _ => return Ok(AnchorLookup::Unavailable),
            };
            if h[..4] != expected_magic {
                break;
            }
            let expected_check = if format >= 3 {
                wal_check_v3(secret, &h[..hdr_len - 4])
            } else {
                crc32c(&h[..hdr_len - 4])
            };
            if expected_check != le_u32(&h, hdr_len - 4) {
                return Err(ViewToolError::Corrupt(format!(
                    "WAL segment {name} batch header checksum failed at offset {offset}"
                )));
            }
        }

        let (count, first, view, parent, body_len, body_crc, pad, marked) = if format == 1 {
            (
                le_u32(&h, 4),
                Lsn(le_u64(&h, 8)),
                0u64,
                0u64,
                le_u32(&h, 16),
                le_u32(&h, 20),
                0u32,
                false,
            )
        } else {
            let flags = le_u32(&h, 40);
            let low = flags & ((1u32 << WAL_PAD_SHIFT) - 1);
            let marked = if low == 0 {
                false
            } else if low == BATCH_FLAG_GROUP {
                true
            } else {
                return Err(ViewToolError::Corrupt(format!(
                    "WAL segment {name} unknown batch flags {low:#x} at offset {offset}"
                )));
            };
            (
                le_u32(&h, 4),
                Lsn(le_u64(&h, 8)),
                le_u64(&h, 16),
                le_u64(&h, 24),
                le_u32(&h, 32),
                le_u32(&h, 36),
                flags >> WAL_PAD_SHIFT,
                marked,
            )
        };

        if count == 0 || first != expected_lsn {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} unexpected batch header at offset {offset} (first {first}, \
                 expected {expected_lsn}, count {count})"
            )));
        }
        if format > 1 && parent != expected_chain {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} chain discontinuity at position {first}"
            )));
        }
        let body_start = offset + hdr_len as u64;
        let Some(body_end) = body_start.checked_add(u64::from(body_len)) else {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} batch length overflow at offset {offset}"
            )));
        };
        let Some(next_off) = body_end.checked_add(u64::from(pad)) else {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} batch padding overflow at offset {offset}"
            )));
        };
        if next_off > hdr_size {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} batch runs past segment end at offset {offset}"
            )));
        }
        let Some(last_lsn_raw) = first.0.checked_add(u64::from(count - 1)) else {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} batch position overflow at {first}"
            )));
        };
        let computed_crc = stream_crc32c(&*file, body_start, u64::from(body_len), &mut buf)?;
        if computed_crc != body_crc {
            return Err(ViewToolError::Corrupt(format!(
                "WAL segment {name} batch body CRC mismatch at position {first}"
            )));
        }

        let chain_hash = if format == 1 {
            0
        } else {
            let count_word = if marked { count | (1u32 << 31) } else { count };
            batch_chain_hash(parent, view, first.0, count_word, body_crc)
        };

        if at >= first && at.0 <= last_lsn_raw {
            if last_lsn_raw > commit_lsn.0 {
                return Ok(AnchorLookup::Unavailable);
            }
            if format == 1 {
                return Ok(AnchorLookup::UnchainedFormat1);
            }
            return Ok(AnchorLookup::Anchor(LogAnchor {
                first,
                count,
                chain_hash,
            }));
        }

        let Some(next_lsn) = last_lsn_raw.checked_add(1).map(Lsn) else {
            break;
        };
        expected_lsn = next_lsn;
        expected_chain = chain_hash;
        offset = next_off;
    }

    Ok(AnchorLookup::Unavailable)
}

fn wal_reused_magic(secret: u64, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&WAL_MAGIC_KEY_V5);
    let raw = siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

fn wal_check_v3(secret: u64, covered: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&WAL_SEAL_KEY);
    siphash24(&key, covered) as u32
}

fn wal_check_v5(secret: u64, seq: u64, tail: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&WAL_SEAL_KEY_V5);
    let mut msg = [0u8; 8 + WAL_FRAME_HEADER - 4];
    msg[..8].copy_from_slice(&seq.to_le_bytes());
    msg[8..].copy_from_slice(tail);
    siphash24(&key, &msg) as u32
}

fn stream_crc32c(
    file: &dyn File,
    mut offset: u64,
    mut remaining: u64,
    buf: &mut [u8],
) -> Result<u32, ViewToolError> {
    let mut crc = 0u32;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        if !read_exact_file(file, offset, &mut buf[..take])? {
            return Err(ViewToolError::Corrupt(format!(
                "unexpected end of file while reading checksummed body at offset {offset}"
            )));
        }
        crc = crc32c_append(crc, &buf[..take]);
        offset = offset.saturating_add(take as u64);
        remaining -= take as u64;
    }
    Ok(crc)
}

/// Opens a replicated group partition log (`meta/` + `batches/`) strictly read-only.
fn open_replica_log(meta_dir: &Path, batches_dir: &Path) -> Result<PartitionLog, ViewToolError> {
    let meta_ro = ReadOnlyDir::open(meta_dir)?;
    let sbr = verify_superblock(&*meta_ro)?;
    let Some((_, _, state, store_kind)) = sbr.active else {
        let detail = sbr.findings.first().map_or_else(
            || "no valid superblock copy found".to_string(),
            |f| f.detail.clone(),
        );
        return Err(ViewToolError::Corrupt(format!(
            "replica superblock in {} cannot be trusted: {detail}",
            meta_dir.display()
        )));
    };
    let batches_ro = ReadOnlyDir::open(batches_dir)?;
    let has_rseg = batches_ro.list()?.iter().any(|n| segment_of(n).is_some());
    match store_kind {
        StoreKind::Segments => open_replica_segment_log(batches_ro, state),
        StoreKind::BatchFiles if has_rseg => Err(ViewToolError::Corrupt(format!(
            "replica superblock names batch-file storage but {} contains .rseg files",
            batches_dir.display()
        ))),
        StoreKind::BatchFiles => open_replica_batch_log(batches_ro, state),
    }
}

fn open_replica_batch_log(
    batches_ro: Arc<ReadOnlyDir>,
    state: SuperblockState,
) -> Result<PartitionLog, ViewToolError> {
    let mut firsts: Vec<u64> = batches_ro
        .list()?
        .iter()
        .filter_map(|name| batch_of(name))
        .collect();
    firsts.sort_unstable();

    let min_wanted = state.base.next().0;
    let mut first_lsn: Option<Lsn> = None;
    for &first in &firsts {
        if first > state.commit_lsn.0 {
            break;
        }
        let fname = format!("{first:020}.frame");
        let file = match batches_ro.open(&fname) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(ViewToolError::Io(e)),
        };
        if first >= min_wanted {
            first_lsn = Some(Lsn(first));
            break;
        }
        // A leftover batch starting below `base + 1` counts only if it actually
        // covers `base + 1`.
        if let Ok(hdr) = inspect_batch_file(&*file, first)?
            && hdr.last().0 >= min_wanted
        {
            first_lsn = Some(Lsn(min_wanted));
            break;
        }
    }

    let log_start = first_lsn.unwrap_or_else(|| state.base.next());
    let retains_start = !state.recovering
        && state.base == Lsn::ZERO
        && (state.commit_lsn == Lsn::ZERO || first_lsn == Some(Lsn(1)));
    let summary = LogSummary {
        kind: LogKind::ReplicaBatches,
        first_lsn,
        log_start,
        commit_lsn: state.commit_lsn,
        base_lsn: state.base,
        recovering: state.recovering,
        retains_start,
    };
    Ok(PartitionLog::ReplicaBatches {
        summary,
        reader: BatchReader::new(batches_ro),
    })
}

fn open_replica_segment_log(
    batches_ro: Arc<ReadOnlyDir>,
    state: SuperblockState,
) -> Result<PartitionLog, ViewToolError> {
    let mut anchors: BTreeMap<u64, LogAnchor> = BTreeMap::new();
    let mut seqs: Vec<(u64, String)> = batches_ro
        .list()?
        .into_iter()
        .filter_map(|name| segment_of(&name).map(|seq| (seq, name)))
        .collect();
    seqs.sort_unstable();

    let mut layout: Option<(Layout, u32)> = None;
    for &(seq, ref name) in &seqs {
        let file = batches_ro.open(name)?;
        let len = file.len()?;
        if len < WAL_SEG_HEADER as u64 {
            continue;
        }
        let mut head = [0u8; WAL_SEG_HEADER];
        if !read_exact_file(&*file, 0, &mut head)? || head.iter().all(|&b| b == 0) {
            continue;
        }
        let unit = le_u32(&head, 56);
        if Layout::new(unit, LogSecret::PUBLIC).is_none() || len < u64::from(unit) {
            continue;
        }
        let mut first_unit = vec![0u8; unit as usize];
        if !read_exact_file(&*file, 0, &mut first_unit)? {
            continue;
        }
        if let Some((seg_hdr, u, secret)) = ReplicaSegment::inspect(&first_unit)
            && seg_hdr.seq == seq
            && let Some(l) = Layout::new(u, secret)
        {
            let seg_units = (seg_hdr.size / u64::from(u)) as u32;
            layout = Some((l, seg_units));
            break;
        }
    }

    if let Some((layout, seg_units)) = layout {
        for &(seq, ref name) in &seqs {
            let file = batches_ro.open(name)?;
            let len = file.len()?;
            let mut short = false;
            let scanned = scan_segment(layout, seg_units, seq, len, 0, |at, dst| {
                if !read_exact_file(&*file, at, dst)? {
                    short = true;
                    dst.fill(0);
                }
                Ok::<(), io::Error>(())
            })?;
            if short {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} ended unexpectedly while scanning"
                )));
            }
            for item in scanned.items {
                if let ItemKind::Frame {
                    header,
                    marked,
                    whole: true,
                } = item.kind
                {
                    let Some(last) = header
                        .count
                        .checked_sub(1)
                        .and_then(|d| header.first.0.checked_add(u64::from(d)))
                    else {
                        continue;
                    };
                    if last <= state.commit_lsn.0 && last > state.base.0 {
                        anchors.insert(
                            header.first.0,
                            LogAnchor {
                                first: header.first,
                                count: header.count,
                                chain_hash: batch_header_hash(&header, marked),
                            },
                        );
                    }
                }
            }
        }
    }

    // Also include any whole committed batch files parked in `batches/park/`.
    if let Some(park_dir) = batches_ro.open_subdir(PARK_DIR)? {
        let mut park_reader = BatchReader::new(park_dir.clone());
        let mut park_firsts: Vec<u64> = park_dir
            .list()?
            .iter()
            .filter_map(|name| batch_of(name))
            .collect();
        park_firsts.sort_unstable();
        for first in park_firsts {
            if first > state.commit_lsn.0 {
                break;
            }
            if let Ok(Some(anchor)) = park_reader.anchor(Lsn(first))
                && let Some(last) = anchor
                    .count
                    .checked_sub(1)
                    .and_then(|d| anchor.first.0.checked_add(u64::from(d)))
                && last <= state.commit_lsn.0
                && last > state.base.0
            {
                anchors.entry(anchor.first.0).or_insert(anchor);
            }
        }
    }

    let min_wanted = state.base.next().0;
    let first_lsn = anchors
        .keys()
        .next()
        .copied()
        .map(|f| Lsn(f.max(min_wanted)));
    let log_start = first_lsn.unwrap_or_else(|| state.base.next());
    let retains_start = !state.recovering
        && state.base == Lsn::ZERO
        && (state.commit_lsn == Lsn::ZERO || first_lsn == Some(Lsn(1)));
    let summary = LogSummary {
        kind: LogKind::ReplicaSegments,
        first_lsn,
        log_start,
        commit_lsn: state.commit_lsn,
        base_lsn: state.base,
        recovering: state.recovering,
        retains_start,
    };
    Ok(PartitionLog::ReplicaSegments { summary, anchors })
}

fn read_exact_file(file: &dyn File, mut offset: u64, dst: &mut [u8]) -> io::Result<bool> {
    let mut got = 0usize;
    while got < dst.len() {
        match file.read_at(offset, &mut dst[got..]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                got += n;
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    let mut out = [0u8; 8];
    out.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(out)
}

fn log_to_store(err: LogError) -> StoreError {
    match err {
        LogError::Corrupt { lsn, detail } => {
            StoreError::Corrupt(format!("partition log corrupt at {lsn}: {detail}"))
        }
        LogError::Io(e) => StoreError::Io(e),
        other => StoreError::Invalid(other.to_string()),
    }
}

trait IntoLsn {
    fn into_lsn(self) -> Lsn;
}

impl IntoLsn for u64 {
    fn into_lsn(self) -> Lsn {
        Lsn(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::Bytes;
    use zr_cluster::{DiskDone, DiskOp};
    use zr_core::{Records, ViewBatch, ViewStore};
    use zr_store::segments::{SegmentStore, Shape};
    use zr_wal::batch::{encode_batch, encode_marked_batch};
    use zr_wal::{LogSecret, SuperblockState};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("zr-view-tools-{tag}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn small_cfg(unit: usize, cluster: u64, projection: &str) -> DiskViewConfig {
        let u = unit as u64;
        DiskViewConfig {
            partition: 0,
            projection: projection.to_string(),
            app_version: "1".to_string(),
            cluster,
            reads_only_through_step: true,
            journal_secret: 0x1122_3344_5566_7788,
            max_batch_bytes: 16 << 10,
            journal_segment_bytes: 19 * u,
            scan_page_bytes: 256,
            table_bytes: 1 << 10,
            block_bytes: unit,
            run_bytes: 4 * u,
            filter_bits: 10,
            filter_key: *b"view-tools-test!",
            level0_runs: 2,
            level_ratio: 2,
            l0_stop: 8,
            step_bytes: unit,
            cache_bytes: 64 << 10,
            open_files: 8,
            ..DiskViewConfig::default()
        }
    }

    #[test]
    fn replica_segment_store_oracle_reads_committed_anchors_and_refuses_recovering() {
        let tmp = TempDir::new("rseg");
        let rep = tmp.0.join("replica");
        let meta_path = rep.join("meta");
        let batches_path = rep.join("batches");
        fs::create_dir_all(&meta_path).unwrap();
        fs::create_dir_all(&batches_path).unwrap();

        let meta_dir = StdDir::open(&meta_path, StdOptions::default()).unwrap();
        let batches_dir = StdDir::open(&batches_path, StdOptions::default()).unwrap();
        let unit = batches_dir.write_unit() as u32;
        let shape = Shape::new(unit, 16, LogSecret::new(0xabcd), 9).unwrap();

        SegmentStore::format(&*batches_dir, meta_dir.clone(), 9, 0).unwrap();
        let (mut store, _, _) = SegmentStore::boot(batches_dir, meta_dir, shape).unwrap();

        let mut r1 = Records::new();
        r1.push(b"one");
        r1.push(b"two");
        let mut f1 = Vec::new();
        let h1 = encode_batch(&mut f1, Lsn(1), 1, 0, &r1);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: Bytes::from(f1),
            }),
            DiskDone::Done
        );

        let mut f2 = Vec::new();
        let h2 = encode_marked_batch(&mut f2, Lsn(3), 1, h1, b"group-change");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: Bytes::from(f2),
            }),
            DiskDone::Done
        );

        // Append an uncommitted batch at LSN 4..=5 above commit_lsn = 3.
        let mut r3 = Records::new();
        r3.push(b"uncommitted-4");
        r3.push(b"uncommitted-5");
        let mut f3 = Vec::new();
        let _ = encode_batch(&mut f3, Lsn(4), 1, h2, &r3);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 4,
                frame: Bytes::from(f3),
            }),
            DiskDone::Done
        );

        let sb = SuperblockState {
            cluster_id: 9,
            partition: 0,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(3),
            commit_chain_hash: h2,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        drop(store);

        let src = LogSource {
            log_dir: Some(rep.clone()),
            ..LogSource::default()
        };
        let mut log = open_partition_log(&src, Some(0)).unwrap();
        let sum = log.summary();
        assert_eq!(sum.kind, LogKind::ReplicaSegments);
        assert_eq!(sum.first_lsn, Some(Lsn(1)));
        assert_eq!(sum.commit_lsn, Lsn(3));
        assert!(sum.retains_start);
        assert!(!sum.recovering);
        assert_eq!(
            log.lookup_anchor(Lsn(2)).unwrap(),
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(1),
                count: 2,
                chain_hash: h1,
            })
        );
        assert_eq!(
            log.lookup_anchor(Lsn(3)).unwrap(),
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(3),
                count: 1,
                chain_hash: h2,
            })
        );
        // Uncommitted batch at LSN 4 must remain hidden.
        assert_eq!(
            log.lookup_anchor(Lsn(4)).unwrap(),
            AnchorLookup::Unavailable
        );

        // Offline backup reads the exact format-4 segment anchor.
        let view_path = tmp.0.join("view");
        fs::create_dir_all(&view_path).unwrap();
        let vdir = StdDir::open(&view_path, StdOptions::default()).unwrap();
        let cfg = small_cfg(vdir.write_unit(), 9, "accounts");
        let mut view = DiskViewStore::open_runs(vdir, cfg).unwrap();
        let mut batch = ViewBatch::new();
        batch.put("k", "v");
        view.commit(&batch, Lsn(3)).unwrap();
        drop(view);

        let bk = view_backup(
            &view_path,
            &ViewBackupOptions {
                log: src.clone(),
                replica: 2,
                ..ViewBackupOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            bk.result.anchor,
            Some(LogAnchor {
                first: Lsn(3),
                count: 1,
                chain_hash: h2,
            })
        );

        // Mark superblock recovering -> backup/restore/rebuild refuse.
        let meta_dir = StdDir::open(&meta_path, StdOptions::default()).unwrap();
        zr_wal::mark_superblock_recovering(meta_dir, None).unwrap();
        let err = view_rebuild(&view_path, &ViewRebuildOptions { log: src }).unwrap_err();
        assert!(err.to_string().contains("recovering"), "{err}");
    }

    #[test]
    fn unclosed_format1_wal_reads_strictly_read_only_without_mutating() {
        let tmp = TempDir::new("wal-f1");
        let wal_path = tmp.0.join("log");
        fs::create_dir_all(&wal_path).unwrap();

        let seg_len = 4096usize;
        let mut seg = vec![0u8; seg_len];
        seg[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
        seg[8..16].copy_from_slice(&1u64.to_le_bytes());
        seg[16..24].copy_from_slice(&1u64.to_le_bytes());
        seg[24..32].copy_from_slice(&(seg_len as u64).to_le_bytes());
        seg[60..64].copy_from_slice(&crc32c(&seg[..60]).to_le_bytes());
        let payload = b"legacy";
        let mut body = Vec::new();
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(payload);
        let bh = &mut seg[64..96];
        bh[0..4].copy_from_slice(b"ZRB1");
        bh[4..8].copy_from_slice(&1u32.to_le_bytes());
        bh[8..16].copy_from_slice(&1u64.to_le_bytes());
        bh[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        bh[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
        bh[28..32].copy_from_slice(&crc32c(&bh[..28]).to_le_bytes());
        seg[96..96 + body.len()].copy_from_slice(&body);
        fs::write(wal_path.join("0000000001.seg"), &seg).unwrap();

        let src = LogSource {
            log_dir: Some(wal_path.clone()),
            ..LogSource::default()
        };
        let mut log = open_partition_log(&src, Some(0)).unwrap();
        assert_eq!(log.summary().first_lsn, Some(Lsn(1)));
        assert_eq!(log.summary().commit_lsn, Lsn(1));
        assert_eq!(
            log.lookup_anchor(Lsn(1)).unwrap(),
            AnchorLookup::UnchainedFormat1
        );
        // Zero new files created (strictly read-only).
        let entries: Vec<_> = fs::read_dir(&wal_path).unwrap().collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn unclosed_format5_wal_scans_exact_anchor_read_only() {
        let tmp = TempDir::new("wal-f5");
        let wal_path = tmp.0.join("log");
        fs::create_dir_all(&wal_path).unwrap();
        let dir = StdDir::open(&wal_path, StdOptions::default()).unwrap();
        let unit = dir.write_unit() as u64;
        let seg_size = 4 * unit;
        let mut wal = Wal::open(
            dir,
            WalConfig {
                segment_size: seg_size,
                ..WalConfig::default()
            },
        )
        .unwrap();
        let mut recs = Records::new();
        recs.push(b"alpha");
        recs.push(b"beta");
        wal.begin_append(&recs).unwrap();
        loop {
            if let Some(res) = wal.poll_append() {
                res.unwrap();
                break;
            }
            std::thread::yield_now();
        }
        let expected = wal.reader().unwrap().anchor(Lsn(2)).unwrap().unwrap();
        // Drop WITHOUT calling close() so no `closed` file is written.
        drop(wal);

        let before: BTreeMap<String, Vec<u8>> = fs::read_dir(&wal_path)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();

        let src = LogSource {
            log_dir: Some(wal_path.clone()),
            ..LogSource::default()
        };
        let mut log = open_partition_log(&src, Some(0)).unwrap();
        assert_eq!(log.summary().commit_lsn, Lsn(2));
        assert_eq!(
            log.lookup_anchor(Lsn(2)).unwrap(),
            AnchorLookup::Anchor(expected)
        );

        let after: BTreeMap<String, Vec<u8>> = fs::read_dir(&wal_path)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            before, after,
            "read-only WAL inspection must not mutate disk"
        );
    }
}
