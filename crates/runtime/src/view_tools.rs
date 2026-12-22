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
use zr_core::{Log, LogError, LogReader, Lsn, PartitionId, StoreError, ViewStore};
use zr_io::{DirLock, File, ReadOnlyDir};
use zr_store::batches::{
    BatchReader, DOUBT_MARK, batch_of, inspect_batch_file, legacy_batch_of, verify_batches,
};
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
use zr_wal::batch::{BATCH_HEADER, batch_header_hash_for};
use zr_wal::segments::{
    Anchor, ItemKind, Layout, MIN_SEGMENT_UNITS, ReplicaSegment, class_log_with, scan_segment,
};
use zr_wal::{
    BatchHeader, CopyStatus, LogSecret, StoreKind, SuperblockState, Wal, WalConfig,
    list_headed_segments, list_segments, verify_superblock, verify_wal,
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
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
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
    let view_dir: Arc<dyn Dir> = Arc::new(PreLockedDir(StdDir::open(
        view_path,
        StdOptions::default(),
    )?));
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
                AnchorLookup::Anchor(_) => {}
                AnchorLookup::UnchainedFormat1 => {
                    return Err(ViewToolError::Refused(format!(
                        "cannot clear damage mark: local backup {} carries a chain hash at \
                         position {}, but the partition log segment there is unchained format 1 \
                         (damage mark kept)",
                        backup_dir_name(bk.generation),
                        bk.position
                    )));
                }
                AnchorLookup::Unavailable => {
                    return Err(ViewToolError::Refused(format!(
                        "cannot clear damage mark: local backup {} anchor at position {} cannot \
                         be confirmed in the partition log (damage mark kept)",
                        backup_dir_name(bk.generation),
                        bk.position
                    )));
                }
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
        if let Some(data) = &opts.log.data_dir {
            ensure_distinct_paths(data, dst)?;
        }
        if let Some(log_dir) = &opts.log.log_dir {
            ensure_distinct_paths(log_dir, dst)?;
        }
        if let Some(meta) = &opts.log.replica_meta {
            ensure_distinct_paths(meta, dst)?;
        }
        prepare_empty_copy_target(dst)?;
    }

    let _locks = acquire_related_locks(view_path, &opts.log, None)?;
    let view_dir: Arc<dyn Dir> = Arc::new(PreLockedDir(StdDir::open(
        view_path,
        StdOptions::default(),
    )?));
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

    // Open the view first to learn the post-journal effective checkpoint so we
    // can validate `checkpoint <= commit_lsn` and pre-resolve the log anchor
    // BEFORE `backup_offline` creates a new backup or prunes any prior anchored
    // backup.
    let effective_pos = {
        let store = DiskViewStore::open_runs(view_dir.clone(), config.clone())?;
        if let Some(mark) = store.damage() {
            return Err(ViewToolError::Corrupt(mark));
        }
        store.checkpoint()
    };

    let (resolved_anchor, anchor_note) = match log.as_mut() {
        None => (
            None,
            Some(format!(
                "backup carries no chain hash at position {effective_pos} (--no-log was given; \
                 repairs only replica {} and is refused for peer restore)",
                opts.replica
            )),
        ),
        Some(_) if effective_pos == Lsn::ZERO => (
            None,
            Some(format!(
                "backup carries no chain hash at position 0 (empty view; repairs only replica {} \
                 and is refused for peer restore)",
                opts.replica
            )),
        ),
        Some(log_ref) => {
            let summary = log_ref.summary();
            if effective_pos > summary.commit_lsn {
                return Err(ViewToolError::Refused(format!(
                    "view checkpoint {effective_pos} is ahead of the partition log's committed \
                     position {}",
                    summary.commit_lsn
                )));
            }
            match log_ref.lookup_anchor(effective_pos)? {
                AnchorLookup::Anchor(anchor) => (Some(anchor), None),
                AnchorLookup::UnchainedFormat1 => (
                    None,
                    Some(format!(
                        "backup carries no chain hash at position {effective_pos} (format-1 WAL \
                         segment has no chain hash; repairs only replica {} and is refused for \
                         peer restore)",
                        opts.replica
                    )),
                ),
                AnchorLookup::Unavailable => (
                    None,
                    Some(format!(
                        "backup carries no chain hash at position {effective_pos} (batch is no \
                         longer in the local log starting at {}; repairs only replica {} and is \
                         refused for peer restore)",
                        summary.log_start, opts.replica
                    )),
                ),
            }
        }
    };

    let mut pos_mismatch: Option<Lsn> = None;
    let result = DiskViewStore::backup_offline(view_dir.clone(), &config, opts.replica, |pos| {
        if pos == effective_pos {
            resolved_anchor
        } else {
            pos_mismatch = Some(pos);
            None
        }
    })?;

    if let Some(pos) = pos_mismatch {
        return Err(ViewToolError::Refused(format!(
            "view checkpoint changed unexpectedly during offline backup (expected \
             {effective_pos}, observed {pos})"
        )));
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

    let extra_lock = match &opts.source {
        RestoreSource::OwnBackup(_) => None,
        RestoreSource::OffDeviceCopy(from) | RestoreSource::PeerCopy(from) => Some(from.as_path()),
    };
    let _locks = acquire_related_locks(view_path, &opts.log, extra_lock)?;
    let view_dir: Arc<dyn Dir> = Arc::new(PreLockedDir(StdDir::open(
        view_path,
        StdOptions::default(),
    )?));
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
    let view_dir: Arc<dyn Dir> = Arc::new(PreLockedDir(StdDir::open(
        view_path,
        StdOptions::default(),
    )?));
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
    if let Some(meta) = &opts.log.replica_meta {
        ensure_distinct_paths(view_path, meta)?;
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

    // Remove manifests highest-first and sync the view directory BEFORE
    // deleting journal/ and backup-*/ subdirectories so an interrupted rebuild
    // never leaves a live manifest pointing at missing journal or backup files.
    // Keep DAMAGE.tmp and DAMAGE until the very end so an interrupted rebuild
    // leaves any existing mark intact.
    let mut files_removed = 0u64;
    let mut dirs_removed = 0u64;

    if !plan.manifests_desc.is_empty() {
        for file_name in &plan.manifests_desc {
            remove_file_if_present(&view_path.join(file_name))?;
            files_removed = files_removed.saturating_add(1);
        }
        sync_os_dir(view_path)?;
    }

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

    for file_name in &plan.other_files {
        remove_file_if_present(&view_path.join(file_name))?;
        files_removed = files_removed.saturating_add(1);
    }
    if dirs_removed > 0 || !plan.other_files.is_empty() {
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
    let path_d = evaluate_path_d(view_path, log_summary.as_ref(), log_error.as_deref());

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
fn evaluate_path_d(
    view_path: &Path,
    log_summary: Option<&LogSummary>,
    log_err: Option<&str>,
) -> PathStatus {
    let mut reasons = Vec::new();
    if let Err(err) = plan_view_dir_empty(view_path) {
        reasons.push(err.to_string());
    }
    match log_summary {
        None => {
            let reason = match log_err {
                Some(err) => format!("partition log unreadable ({err})"),
                None => "no partition log supplied (pass --data or --log to check)".to_string(),
            };
            reasons.push(reason);
        }
        Some(summary) if summary.recovering => {
            reasons.push(
                "replica superblock is marked recovering; restart and catch up first".to_string(),
            );
        }
        Some(summary) if !summary.retains_start => {
            reasons.push(format!(
                "the log has released its start (earliest retained position is {})",
                summary.log_start
            ));
        }
        Some(summary) if reasons.is_empty() => {
            return PathStatus {
                code: "d",
                label: "rebuild from start of log",
                open: true,
                reasons: vec![format!(
                    "log retains position 1 (commit position {})",
                    summary.commit_lsn
                )],
            };
        }
        Some(_) => {}
    }
    PathStatus {
        code: "d",
        label: "rebuild from start of log",
        open: false,
        reasons,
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
        if name == LOCK_NAME {
            continue;
        } else if name == DAMAGE_NAME {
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

    manifests.sort_by_key(|a| std::cmp::Reverse(a.0));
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

/// Ensures `dst` does not traverse a symlink at itself or its deepest existing
/// ancestor, and is either absent or an empty real directory.
fn prepare_empty_copy_target(dst: &Path) -> Result<(), ViewToolError> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ViewToolError::Refused(format!(
                    "backup copy target {} is not a real directory (symbolic links are refused)",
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
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut cur = dst.parent();
            while let Some(p) = cur {
                if p.as_os_str().is_empty() {
                    break;
                }
                match fs::symlink_metadata(p) {
                    Ok(meta) if meta.file_type().is_dir() => break,
                    Ok(_) => {
                        return Err(ViewToolError::Refused(format!(
                            "backup copy target ancestor {} is not a real directory (symbolic \
                             links are refused)",
                            p.display()
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        cur = p.parent();
                    }
                    Err(err) => return Err(ViewToolError::Io(err)),
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => Err(ViewToolError::Refused(format!(
            "backup copy target {} has a non-directory ancestor",
            dst.display()
        ))),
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

fn create_dir_all_tracking(dst: &Path, created: &mut Vec<PathBuf>) -> Result<(), ViewToolError> {
    let mut missing = Vec::new();
    let mut cur = dst.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => break,
            Ok(_) => {
                return Err(ViewToolError::Refused(format!(
                    "{} is not a real directory (symbolic links are refused)",
                    cur.display()
                )));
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
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
                return Err(ViewToolError::Refused(format!(
                    "{} has a non-directory ancestor",
                    cur.display()
                )));
            }
            Err(e) => return Err(ViewToolError::Io(e)),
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

/// Resolves existing prefixes canonically and normalizes lexical `.` and `..`
/// components across any non-existent tail so non-existent targets (including
/// paths like `missing/../view`) are still caught when overlapping an existing
/// directory.
fn resolve_with_tail(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.as_os_str().is_empty() {
        std::env::current_dir()?
    } else if path.is_relative() {
        std::env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };
    let mut resolved = PathBuf::new();
    let mut missing = false;
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(p) => resolved.push(p.as_os_str()),
            std::path::Component::RootDir => resolved.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                resolved.pop();
                if missing && let Ok(c) = fs::canonicalize(&resolved) {
                    resolved = c;
                    missing = false;
                }
            }
            std::path::Component::Normal(seg) => {
                resolved.push(seg);
                if !missing {
                    match fs::canonicalize(&resolved) {
                        Ok(c) => resolved = c,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            missing = true;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
    Ok(resolved)
}

fn ensure_distinct_paths(a: &Path, b: &Path) -> Result<(), ViewToolError> {
    let map_err = |p: &Path, e: io::Error| {
        if e.kind() == io::ErrorKind::NotADirectory {
            ViewToolError::Refused(format!("{} has a non-directory ancestor", p.display()))
        } else {
            ViewToolError::Io(e)
        }
    };
    let ca = resolve_with_tail(a).map_err(|e| map_err(a, e))?;
    let cb = resolve_with_tail(b).map_err(|e| map_err(b, e))?;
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

/// Wraps a directory whose `lock` file is already held by the caller via
/// [`acquire_related_locks`], preventing self-contention when delegating to
/// `DiskViewStore` entry points while keeping the OS `flock` and in-process
/// `HELD` guard active continuously.
struct PreLockedDir(Arc<StdDir>);

impl Dir for PreLockedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.0.link_into(name, subdir, to)
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.0.rename_from_subdir(subdir, from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn begin_sync(&self) -> Box<dyn zr_io::Pending> {
        self.0.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.0.open_subdir(name)
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.0.remove_empty_subdir(name)
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.0.list_subdirs()
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
        self.0.begin_prepare(name, len)
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn zr_io::Pending> {
        self.0.begin_rename(from, to)
    }

    fn shares_full_flushes(&self) -> bool {
        self.0.shares_full_flushes()
    }

    fn free_bytes(&self) -> Option<u64> {
        self.0.free_bytes()
    }

    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        self.0.direct()
    }

    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        self.0.writes_in_flight(k)
    }

    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Ok(None)
    }

    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((None, None))
    }

    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.0.read_ranges(ranges)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.0.read_direct_ranges(ranges)
    }
}

/// Acquires exclusive `lock` files on `view_path` unconditionally, on
/// `data_dir` (if given), and on any existing enclosing node `lock` discovered
/// around `view_path`, `log_dir`, or `extra`, in sorted canonical order to
/// avoid lock-order inversion.
fn acquire_related_locks(
    view_path: &Path,
    log: &LogSource,
    extra: Option<&Path>,
) -> Result<Vec<DirLock>, ViewToolError> {
    let mut candidates = BTreeSet::new();
    if path_exists_no_follow(view_path)? {
        candidates.insert(fs::canonicalize(view_path)?);
    }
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

        let (count, first, view, parent, body_len, body_crc, pad) = if format == 1 {
            (
                le_u32(&h, 4),
                Lsn(le_u64(&h, 8)),
                0u64,
                0u64,
                le_u32(&h, 16),
                le_u32(&h, 20),
                0u32,
            )
        } else {
            let flags = le_u32(&h, 40);
            let low = flags & ((1u32 << WAL_PAD_SHIFT) - 1);
            let bad_flags = if format == 5 {
                (low & !0xff) != 0 || (low & 0x0f) > ((low >> 4) & 0x0f)
            } else {
                low != 0
            };
            if bad_flags {
                return Err(ViewToolError::Corrupt(format!(
                    "WAL segment {name} unknown batch flags {low:#x} at offset {offset}"
                )));
            }
            (
                le_u32(&h, 4),
                Lsn(le_u64(&h, 8)),
                le_u64(&h, 16),
                le_u64(&h, 24),
                le_u32(&h, 32),
                le_u32(&h, 36),
                flags >> WAL_PAD_SHIFT,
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
            batch_chain_hash(parent, view, first.0, count, body_crc)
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

fn superblock_relied_fields(state: &SuperblockState) -> SuperblockState {
    SuperblockState {
        commit_lsn: Lsn::ZERO,
        commit_chain_hash: 0,
        ..*state
    }
}

fn is_replica_part_file(name: &str) -> bool {
    name.strip_suffix(".part")
        .is_some_and(|digits| digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn file_is_all_zero(file: &dyn File, len: u64, buf: &mut [u8]) -> Result<bool, ViewToolError> {
    let mut offset = 0u64;
    while offset < len {
        let take = usize::try_from((len - offset).min(buf.len() as u64)).unwrap_or(buf.len());
        if !read_exact_file(file, offset, &mut buf[..take])? {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment ended unexpectedly at offset {offset}"
            )));
        }
        if buf[..take].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        offset = offset.saturating_add(take as u64);
    }
    Ok(true)
}

/// Opens a replicated group partition log (`meta/` + `batches/`) strictly read-only.
fn open_replica_log(meta_dir: &Path, batches_dir: &Path) -> Result<PartitionLog, ViewToolError> {
    let meta_ro = ReadOnlyDir::open(meta_dir)?;
    let sbr = verify_superblock(&*meta_ro)?;
    for copy in &sbr.copies {
        match copy {
            CopyStatus::OldFormat(v) => {
                return Err(ViewToolError::Corrupt(format!(
                    "replica superblock in {} uses unsupported legacy format {v}",
                    meta_dir.display()
                )));
            }
            CopyStatus::LaterVersion(v) => {
                return Err(ViewToolError::Corrupt(format!(
                    "replica superblock in {} uses newer unsupported format {v}",
                    meta_dir.display()
                )));
            }
            CopyStatus::Unsupported(why) => {
                return Err(ViewToolError::Corrupt(format!(
                    "replica superblock in {} holds unsupported fields: {why}",
                    meta_dir.display()
                )));
            }
            CopyStatus::Whole { .. } | CopyStatus::Damaged { .. } | CopyStatus::Missing => {}
        }
    }
    let Some((_, generation, state, store_kind)) = sbr.active else {
        let detail = sbr.findings.first().map_or_else(
            || "no valid superblock copy found".to_string(),
            |f| f.detail.clone(),
        );
        return Err(ViewToolError::Corrupt(format!(
            "replica superblock in {} cannot be trusted: {detail}",
            meta_dir.display()
        )));
    };
    if generation == 0 {
        return Err(ViewToolError::Corrupt(format!(
            "replica superblock in {} is at generation 0 (untrusted)",
            meta_dir.display()
        )));
    }
    if !sbr.mark_present {
        let copies_diverge = match (&sbr.copies[0], &sbr.copies[1]) {
            (
                CopyStatus::Whole {
                    state: s0,
                    store: k0,
                    area_len: a0,
                    ..
                },
                CopyStatus::Whole {
                    state: s1,
                    store: k1,
                    area_len: a1,
                    ..
                },
            ) => {
                superblock_relied_fields(s0) != superblock_relied_fields(s1) || k0 != k1 || a0 != a1
            }
            _ => false,
        };
        let finding_diverges = sbr
            .findings
            .iter()
            .any(|f| f.detail.contains("disagree on relied-on fields"));
        if copies_diverge || finding_diverges {
            return Err(ViewToolError::Corrupt(format!(
                "replica superblock copies in {} disagree on relied-on fields without an active \
                 write mark",
                meta_dir.display()
            )));
        }
    }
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
    if state.recovering {
        let summary = LogSummary {
            kind: LogKind::ReplicaBatches,
            first_lsn: None,
            log_start: state.base.next(),
            commit_lsn: state.commit_lsn,
            base_lsn: state.base,
            recovering: true,
            retains_start: false,
        };
        return Ok(PartitionLog::ReplicaBatches {
            summary,
            reader: BatchReader::new_with_max_batch_bytes(
                batches_ro,
                zr_archive::MAX_RECORD_BYTES + BATCH_HEADER,
            ),
        });
    }

    let report = verify_batches(&*batches_ro, Some(&state))?;
    if let Some(finding) = report.findings.first() {
        return Err(ViewToolError::Corrupt(format!(
            "replica batch log failed verification ({}: {})",
            finding.file, finding.detail
        )));
    }

    let first_lsn = report.first_lsn.filter(|&f| f <= state.commit_lsn);
    let log_start = first_lsn.unwrap_or_else(|| state.base.next());
    let retains_start =
        state.base == Lsn::ZERO && (state.commit_lsn == Lsn::ZERO || first_lsn == Some(Lsn(1)));
    let summary = LogSummary {
        kind: LogKind::ReplicaBatches,
        first_lsn,
        log_start,
        commit_lsn: state.commit_lsn,
        base_lsn: state.base,
        recovering: false,
        retains_start,
    };
    Ok(PartitionLog::ReplicaBatches {
        summary,
        reader: BatchReader::new_with_max_batch_bytes(
            batches_ro,
            zr_archive::MAX_RECORD_BYTES + BATCH_HEADER,
        ),
    })
}

#[derive(Clone, Copy)]
struct ReplicaSegmentLayout {
    layout: Layout,
    seg_units: u32,
    seg_bytes: u64,
    cluster_id: u64,
}

fn discover_replica_segment_layout(
    batches_ro: &dyn Dir,
    seqs: &[(u64, String)],
    expected_cluster_id: u64,
) -> Result<Option<ReplicaSegmentLayout>, ViewToolError> {
    for &(seq, ref name) in seqs {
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
        if let Some((seg_hdr, u, secret)) = ReplicaSegment::inspect(&first_unit) {
            if seg_hdr.seq != seq {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} header sequence {} does not match filename sequence \
                     {seq}",
                    seg_hdr.seq
                )));
            }
            let Some(layout) = Layout::new(u, secret) else {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} has unsupported unit size {u}"
                )));
            };
            if !seg_hdr.size.is_multiple_of(u64::from(u)) {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} size {} is not a multiple of unit size {u}",
                    seg_hdr.size
                )));
            }
            let seg_units = u32::try_from(seg_hdr.size / u64::from(u)).map_err(|_| {
                ViewToolError::Corrupt(format!(
                    "replica segment {name} size {} overflows segment unit count",
                    seg_hdr.size
                ))
            })?;
            if seg_units < MIN_SEGMENT_UNITS {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} unit count {seg_units} is below minimum \
                     {MIN_SEGMENT_UNITS}"
                )));
            }
            if seg_hdr.cluster_id != expected_cluster_id {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} belongs to cluster {}, expected superblock cluster \
                     {expected_cluster_id}",
                    seg_hdr.cluster_id
                )));
            }
            return Ok(Some(ReplicaSegmentLayout {
                layout,
                seg_units,
                seg_bytes: seg_hdr.size,
                cluster_id: seg_hdr.cluster_id,
            }));
        }
    }
    Ok(None)
}

struct ReplicaParkDir {
    dir: Arc<dyn Dir>,
    firsts: Vec<u64>,
}

fn inspect_replica_park_dir(batches_ro: &dyn Dir) -> Result<Option<ReplicaParkDir>, ViewToolError> {
    let Some(park_dir) = batches_ro.open_subdir(PARK_DIR)? else {
        return Ok(None);
    };
    let mut entries = park_dir.list()?;
    entries.sort_unstable();
    let mut firsts = Vec::new();
    let mut has_doubt_mark = false;
    for name in &entries {
        if legacy_batch_of(name).is_some() {
            return Err(ViewToolError::Corrupt(format!(
                "replica park directory contains unsupported legacy batch file {name}"
            )));
        }
        if is_replica_part_file(name) {
            return Err(ViewToolError::Corrupt(format!(
                "replica park directory contains leftover temporary staging file {name}"
            )));
        }
        if name == DOUBT_MARK {
            has_doubt_mark = true;
        } else if let Some(first) = batch_of(name) {
            firsts.push(first);
        }
    }
    if has_doubt_mark {
        let report = verify_batches(&*park_dir, None)?;
        if let Some(finding) = report.findings.iter().find(|f| f.file == DOUBT_MARK) {
            return Err(ViewToolError::Corrupt(format!(
                "replica park directory {DOUBT_MARK}: {}",
                finding.detail
            )));
        }
    }
    firsts.sort_unstable();
    Ok(Some(ReplicaParkDir {
        dir: park_dir,
        firsts,
    }))
}

fn open_replica_segment_log(
    batches_ro: Arc<ReadOnlyDir>,
    state: SuperblockState,
) -> Result<PartitionLog, ViewToolError> {
    if state.recovering {
        let summary = LogSummary {
            kind: LogKind::ReplicaSegments,
            first_lsn: None,
            log_start: state.base.next(),
            commit_lsn: state.commit_lsn,
            base_lsn: state.base,
            recovering: true,
            retains_start: false,
        };
        return Ok(PartitionLog::ReplicaSegments {
            summary,
            anchors: BTreeMap::new(),
        });
    }
    if state.commit_lsn < state.base {
        return Err(ViewToolError::Corrupt(format!(
            "replica superblock commit position {} is below base {}",
            state.commit_lsn, state.base
        )));
    }

    let listed = batches_ro.list()?;
    for name in &listed {
        if legacy_batch_of(name).is_some() {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment directory contains unsupported legacy batch file {name}"
            )));
        }
    }
    let mut seqs: Vec<(u64, String)> = listed
        .into_iter()
        .filter_map(|name| segment_of(&name).map(|seq| (seq, name)))
        .collect();
    seqs.sort_unstable();

    let park_info = inspect_replica_park_dir(&*batches_ro)?;
    let park_has_files = park_info.as_ref().is_some_and(|p| !p.firsts.is_empty());
    let seg_layout = discover_replica_segment_layout(&*batches_ro, &seqs, state.cluster_id)?;

    let (classed_batches, classed_last, classed_open) = if let Some(sl) = seg_layout {
        let unit = sl.layout.unit();
        let mut scans = Vec::with_capacity(seqs.len());
        for &(seq, ref name) in &seqs {
            let file = batches_ro.open(name)?;
            let len = file.len()?;
            if len > sl.seg_bytes {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} is {len} bytes, longer than expected {}",
                    sl.seg_bytes
                )));
            }
            let mut short = false;
            let scan = scan_segment(sl.layout, sl.seg_units, seq, len, 0, |at, dst| {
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
            match scan.header {
                Some(h) if h.size != sl.seg_bytes || h.cluster_id != sl.cluster_id => {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica segment {name} has mismatched size {} or cluster id {} \
                         (expected size {}, cluster {})",
                        h.size, h.cluster_id, sl.seg_bytes, sl.cluster_id
                    )));
                }
                None if !scan.blank && len >= unit as u64 => {
                    let mut head = vec![0u8; unit];
                    if read_exact_file(&*file, 0, &mut head)?
                        && ReplicaSegment::foreign(&head, sl.layout)
                    {
                        return Err(ViewToolError::Corrupt(format!(
                            "replica segment {name} belongs to another replica log"
                        )));
                    }
                }
                _ => {}
            }
            scans.push(scan);
        }

        // Empty files before the first non-empty segment are released files
        // awaiting unlink.
        let empty = scans.iter().take_while(|s| s.units == 0).count();
        scans.drain(..empty);

        let anchor = Anchor {
            base: state.base.0,
            base_hash: Some(state.base_chain_hash),
            commit: Some((state.commit_lsn.0, state.commit_chain_hash)),
        };
        let mut classed = class_log_with(sl.layout, sl.seg_units, &scans, &anchor)
            .map_err(|u| ViewToolError::Corrupt(u.to_string()))?;

        // Mirror `SegmentStore` phantom-tail guard when `base` advanced past a
        // headed parked batch that hid an open headerless segment tail.
        if let Some(ref park) = park_info
            && park_has_files
            && state.base.0 > 0
            && classed.open
            && let Some(last) = classed.batches.last_mut()
            && last.header.is_none()
            && last.first == state.base.0.saturating_add(1)
        {
            let raw = class_log_with(sl.layout, sl.seg_units, &scans, &Anchor::default())
                .map_err(|u| ViewToolError::Corrupt(u.to_string()))?;
            if raw.open
                && let Some(raw_last) = raw.batches.last()
                && raw_last.header.is_none()
                && raw_last.seg == last.seg
                && raw_last.at == last.at
                && raw_last.first <= state.base.0
            {
                let fixed = scans[..=last.seg].iter().enumerate().any(|(si, scan)| {
                    scan.header.is_some()
                        || scan.items.iter().any(|it| {
                            (si < last.seg || it.at < last.at)
                                && (matches!(&it.kind, ItemKind::Mark(m) if !m.open)
                                    || matches!(it.kind, ItemKind::Frame { .. }))
                        })
                });
                if fixed {
                    let pname = format!("{:020}.frame", raw_last.first);
                    match park.dir.open(&pname) {
                        Ok(pfile) if pfile.len()? > 0 => {
                            if let Ok(hdr) = inspect_batch_file(&*pfile, raw_last.first)? {
                                last.first = raw_last.first;
                                classed.open = false;
                                classed.last = Some(hdr.last().0.min(state.base.0));
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(ViewToolError::Io(e)),
                    }
                }
            }
        }

        if !classed.shown {
            return Err(ViewToolError::Corrupt(
                "replica segment log units do not confirm the last kept batch against the \
                 superblock"
                    .into(),
            ));
        }
        if !classed.beyond.is_empty() {
            return Err(ViewToolError::Corrupt(
                "replica segment log contains unexamined segments beyond an open tail".into(),
            ));
        }

        (classed.batches, classed.last, classed.open)
    } else {
        let mut buf = vec![0u8; STREAM_BUF];
        for (_, name) in &seqs {
            let file = batches_ro.open(name)?;
            let len = file.len()?;
            if !file_is_all_zero(&*file, len, &mut buf)? {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment {name} contains non-zero bytes without a valid format-4 \
                     header"
                )));
            }
        }
        (Vec::new(), None, false)
    };

    let base = state.base.0;
    for kept in &classed_batches {
        if kept.first <= base
            && let Some(hdr) = kept.header
            && hdr.count > 0
            && hdr.first.0.saturating_add(u64::from(hdr.count - 1)) > base
        {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch at position {} straddles superblock base {base}",
                kept.first
            )));
        }
    }

    let seg_closed = match (classed_last, classed_open) {
        (Some(last), false) => last,
        (Some(last), true) => last.saturating_sub(1),
        (None, _) => 0,
    };
    let seg_open_at = classed_last.filter(|_| classed_open);
    let tail_faulty = classed_batches
        .iter()
        .rev()
        .find(|kept| kept.first > base)
        .filter(|kept| !kept.intact)
        .map(|kept| kept.first);
    let held = base.max(seg_closed);
    let seg_firsts: BTreeSet<u64> = classed_batches
        .iter()
        .filter(|kept| kept.first > base)
        .map(|kept| kept.first)
        .collect();

    // Inspect parked `.frame` files strictly read-only, propagating every error
    // and applying `SegmentStore` precedence (an intact parked batch hides an
    // open headerless or faulty tail batch at the same `first`, while copies at
    // or below `held` yield to the segments).
    let mut hidden: Option<u64> = None;
    let mut parked_kept: Vec<(u64, BatchHeader, u64)> = Vec::new();
    if let Some(ReplicaParkDir {
        dir: park_dir,
        firsts: park_firsts,
    }) = park_info
    {
        let mut park_reader = BatchReader::new_with_max_batch_bytes(
            park_dir.clone(),
            zr_archive::MAX_RECORD_BYTES + BATCH_HEADER,
        );
        for first in park_firsts {
            let pname = format!("{first:020}.frame");
            let file = park_dir.open(&pname)?;
            if file.len()? == 0 {
                continue;
            }
            let hdr = match inspect_batch_file(&*file, first)? {
                Ok(h) => h,
                Err((off, detail)) => {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica parked batch {pname} corrupt at offset {off}: {detail}"
                    )));
                }
            };
            let Some(end) = hdr
                .count
                .checked_sub(1)
                .and_then(|d| hdr.first.0.checked_add(u64::from(d)))
            else {
                return Err(ViewToolError::Corrupt(format!(
                    "replica parked batch {pname} position overflows"
                )));
            };
            if hdr.first.0 != first {
                return Err(ViewToolError::Corrupt(format!(
                    "replica parked batch {pname} starts at {}, expected {first}",
                    hdr.first
                )));
            }
            let anchor = match park_reader.anchor(Lsn(first)) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica parked batch {pname} yielded no log anchor"
                    )));
                }
                Err(LogError::Io(e)) => return Err(ViewToolError::Io(e)),
                Err(LogError::Corrupt { lsn, detail }) => {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica parked batch {pname} corrupt at {lsn}: {detail}"
                    )));
                }
                Err(other) => {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica parked batch {pname} unreadable: {other}"
                    )));
                }
            };
            if anchor.first != hdr.first || anchor.count != hdr.count {
                return Err(ViewToolError::Corrupt(format!(
                    "replica parked batch {pname} anchor header mismatch"
                )));
            }
            let is_copy = if first <= base {
                if end > base {
                    return Err(ViewToolError::Corrupt(format!(
                        "replica parked batch {pname} straddles superblock base {base}"
                    )));
                }
                true
            } else if seg_open_at == Some(first) || tail_faulty == Some(first) {
                hidden = Some(first);
                false
            } else if end <= held {
                true
            } else if first <= held {
                if !seg_firsts.contains(&first) {
                    return Err(ViewToolError::Corrupt(
                        "a parked batch starts inside a batch the segments hold and ends past them"
                            .into(),
                    ));
                }
                true
            } else {
                false
            };
            if !is_copy {
                parked_kept.push((first, hdr, anchor.chain_hash));
            }
        }
    }

    let mut reported: BTreeMap<u64, (BatchHeader, u64)> = BTreeMap::new();
    for kept in classed_batches
        .into_iter()
        .filter(|kept| kept.first > base && Some(kept.first) != hidden)
    {
        if !kept.intact {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch at position {} failed integrity checks",
                kept.first
            )));
        }
        let Some(hdr) = kept.header else {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch at position {} is missing its header",
                kept.first
            )));
        };
        if hdr.count == 0 || hdr.first.0 != kept.first {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch header at position {} is invalid",
                kept.first
            )));
        }
        let hash = batch_header_hash_for(&hdr, kept.mark);
        if reported.insert(kept.first, (hdr, hash)).is_some() {
            return Err(ViewToolError::Corrupt(format!(
                "duplicate kept replica segment batch at position {}",
                kept.first
            )));
        }
    }
    for (first, hdr, hash) in parked_kept {
        if reported.insert(first, (hdr, hash)).is_some() {
            return Err(ViewToolError::Corrupt(format!(
                "conflicting parked batch at position {first}"
            )));
        }
    }

    // Build committed anchor table verifying contiguous position and parent
    // chain continuity from `(base, base_chain_hash)` through
    // `(commit_lsn, commit_chain_hash)`.
    let mut anchors: BTreeMap<u64, LogAnchor> = BTreeMap::new();
    let mut expected_next = base.checked_add(1);
    let mut expected_parent = state.base_chain_hash;
    let mut commit_matched = state.commit_lsn == state.base;
    for (first, (hdr, hash)) in reported {
        if first > state.commit_lsn.0 {
            break;
        }
        if expected_next != Some(first) {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment log gap before committed batch at position {first} \
                 (expected {})",
                expected_next.map_or_else(|| "overflow".to_string(), |n| n.to_string())
            )));
        }
        if hdr.parent != expected_parent {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment log chain discontinuity at position {first} \
                 (expected parent {expected_parent:016x}, found {:016x})",
                hdr.parent
            )));
        }
        let Some(last) = hdr
            .count
            .checked_sub(1)
            .and_then(|d| hdr.first.0.checked_add(u64::from(d)))
        else {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch at position {first} overflows position space"
            )));
        };
        if last > state.commit_lsn.0 {
            return Err(ViewToolError::Corrupt(format!(
                "replica segment batch {first}..={last} crosses superblock commit position {}",
                state.commit_lsn
            )));
        }
        if last == state.commit_lsn.0 {
            if hash != state.commit_chain_hash {
                return Err(ViewToolError::Corrupt(format!(
                    "replica segment chain hash at commit position {} is {hash:016x}, \
                     superblock says {:016x}",
                    state.commit_lsn, state.commit_chain_hash
                )));
            }
            commit_matched = true;
        }
        anchors.insert(
            first,
            LogAnchor {
                first: hdr.first,
                count: hdr.count,
                chain_hash: hash,
            },
        );
        expected_next = last.checked_add(1);
        expected_parent = hash;
    }
    if !commit_matched {
        return Err(ViewToolError::Corrupt(format!(
            "replica segment log does not reach superblock commit position {}",
            state.commit_lsn
        )));
    }

    let first_lsn = anchors.keys().next().copied().map(Lsn);
    let log_start = first_lsn.unwrap_or_else(|| state.base.next());
    let retains_start =
        state.base == Lsn::ZERO && (state.commit_lsn == Lsn::ZERO || first_lsn == Some(Lsn(1)));
    let summary = LogSummary {
        kind: LogKind::ReplicaSegments,
        first_lsn,
        log_start,
        commit_lsn: state.commit_lsn,
        base_lsn: state.base,
        recovering: false,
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
    use zr_core::{Records, ViewBatch};
    use zr_store::batches::BatchStore;
    use zr_store::segments::{SegmentStore, Shape, segment_file};
    use zr_wal::batch::{encode_batch, encode_marked_batch};
    use zr_wal::segments::encode_replica_frame;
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
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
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
        let seg_crc = crc32c(&seg[..60]);
        seg[60..64].copy_from_slice(&seg_crc.to_le_bytes());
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
        let bh_crc = crc32c(&bh[..28]);
        bh[28..32].copy_from_slice(&bh_crc.to_le_bytes());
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

    fn append_wal_sync(wal: &mut Wal, items: &[&[u8]]) {
        let mut recs = Records::new();
        for item in items {
            recs.push(item);
        }
        wal.begin_append(&recs).unwrap();
        loop {
            if let Some(res) = wal.poll_append() {
                res.unwrap();
                break;
            }
            std::thread::yield_now();
        }
    }

    #[test]
    fn replica_segment_store_oracle_drops_superseded_fork_frame_and_validates_park() {
        let tmp = TempDir::new("rseg-fork");
        let rep = tmp.0.join("replica");
        let meta_path = rep.join("meta");
        let batches_path = rep.join("batches");
        fs::create_dir_all(&meta_path).unwrap();
        fs::create_dir_all(&batches_path).unwrap();

        let meta_dir = StdDir::open(&meta_path, StdOptions::default()).unwrap();
        let batches_dir = StdDir::open(&batches_path, StdOptions::default()).unwrap();
        let unit = batches_dir.write_unit() as u32;
        let seg_units = 24u32;
        let secret = LogSecret::new(0xabcd);
        let layout = Layout::new(unit, secret).unwrap();
        let seg_bytes = u64::from(seg_units) * u64::from(unit);
        let shape = Shape::new(unit, seg_units, secret, 9).unwrap();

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

        let mut r_win = Records::new();
        r_win.push(b"winning-3-payload");
        let mut f_win = Vec::new();
        let h_win = encode_batch(&mut f_win, Lsn(3), 2, h1, &r_win);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: Bytes::from(f_win.clone()),
            }),
            DiskDone::Done
        );

        let sb = SuperblockState {
            cluster_id: 9,
            partition: 0,
            view: 2,
            voted_view: 2,
            commit_lsn: Lsn(3),
            commit_chain_hash: h_win,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        drop(store);

        let seg1_path = batches_path.join(segment_file(1));
        let seg2_path = batches_path.join(segment_file(2));
        let clean_seg1 = fs::read(&seg1_path).unwrap();
        let scan1 = scan_segment(
            layout,
            seg_units,
            1,
            clean_seg1.len() as u64,
            0,
            |at, dst| {
                let start = at as usize;
                dst.copy_from_slice(&clean_seg1[start..start + dst.len()]);
                Ok::<(), io::Error>(())
            },
        )
        .unwrap();
        let sealed_end = scan1
            .items
            .iter()
            .rev()
            .find(|it| matches!(it.kind, ItemKind::Frame { .. } | ItemKind::Mark(_)))
            .map(|it| it.at + it.units)
            .expect("segment 1 must hold sealed items");

        // Build rolled-back view-1 fork frames with conflicting hashes and batch split.
        let mut r_stale_2 = Records::new();
        r_stale_2.push(b"stale-fork-at-2");
        let mut raw_stale_2 = Vec::new();
        let h_stale_2 = encode_batch(&mut raw_stale_2, Lsn(2), 1, 0x1234, &r_stale_2);
        let mut framed_stale_2 = Vec::new();
        encode_replica_frame(&mut framed_stale_2, layout, &raw_stale_2).unwrap();

        let mut r_stale_3 = Records::new();
        r_stale_3.push(b"stale-fork-at-3");
        let mut raw_stale_3 = Vec::new();
        let h_stale_3 = encode_batch(&mut raw_stale_3, Lsn(3), 1, h1, &r_stale_3);
        assert_ne!(h_stale_3, h_win);
        let mut framed_stale_3 = Vec::new();
        encode_replica_frame(&mut framed_stale_3, layout, &raw_stale_3).unwrap();

        let src = LogSource {
            log_dir: Some(rep.clone()),
            ..LogSource::default()
        };

        // Case A: crash-interrupted cut shortened segment 1 before unlinking segment 2,
        // leaving rolled-back fork frames at LSN 2 and LSN 3 inside segment 2.
        let mut seg2 = Vec::with_capacity(seg_bytes as usize);
        ReplicaSegment {
            seq: 2,
            first: Lsn(2),
            size: seg_bytes,
            cluster_id: 9,
            prev_chain_hash: 0,
        }
        .encode(layout, &mut seg2);
        seg2.extend_from_slice(&framed_stale_2);
        seg2.extend_from_slice(&framed_stale_3);
        seg2.resize(seg_bytes as usize, 0);
        fs::write(&seg2_path, &seg2).unwrap();
        fs::write(&seg1_path, &clean_seg1[..(sealed_end * unit) as usize]).unwrap();

        let mut log = open_partition_log(&src, Some(0)).unwrap();
        let a2 = log.lookup_anchor(Lsn(2)).unwrap();
        let a3 = log.lookup_anchor(Lsn(3)).unwrap();
        assert_eq!(
            a2,
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(1),
                count: 2,
                chain_hash: h1,
            })
        );
        assert_ne!(
            a2,
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(2),
                count: 1,
                chain_hash: h_stale_2,
            })
        );
        assert_eq!(
            a3,
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(3),
                count: 1,
                chain_hash: h_win,
            })
        );

        // Case B: stray rolled-back fork frame sitting past the zero `U` unit in a
        // full-length segment 1 must fail closed (`classed.shown == false`).
        fs::remove_file(&seg2_path).unwrap();
        let mut stray_seg1 = clean_seg1.clone();
        let stray_off = ((sealed_end + 1) * unit) as usize;
        stray_seg1[stray_off..stray_off + framed_stale_3.len()].copy_from_slice(&framed_stale_3);
        fs::write(&seg1_path, &stray_seg1).unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));

        // Case C: oversized segment and mismatched cluster id fail closed.
        let mut oversized = clean_seg1.clone();
        oversized.resize(clean_seg1.len() + unit as usize, 0);
        fs::write(&seg1_path, &oversized).unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));

        let mut wrong_cluster = clean_seg1.clone();
        let mut bad_hdr = Vec::new();
        ReplicaSegment {
            seq: 1,
            first: Lsn(1),
            size: seg_bytes,
            cluster_id: 77,
            prev_chain_hash: 0,
        }
        .encode(layout, &mut bad_hdr);
        wrong_cluster[..unit as usize].copy_from_slice(&bad_hdr);
        fs::write(&seg1_path, &wrong_cluster).unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));

        // Case D: intact parked `.frame` hides a damaged tail segment batch
        // (`segments.rs` precedence), while a corrupt parked `.frame` or an
        // unparked faulty tail fails closed.
        let scratch_batches = tmp.0.join("scratch-batches");
        let scratch_meta = tmp.0.join("scratch-meta");
        fs::create_dir_all(&scratch_batches).unwrap();
        fs::create_dir_all(&scratch_meta).unwrap();
        let sb_dir = StdDir::open(&scratch_batches, StdOptions::default()).unwrap();
        let sm_dir = StdDir::open(&scratch_meta, StdOptions::default()).unwrap();
        BatchStore::format(&*sb_dir, sm_dir.clone(), 9, 0).unwrap();
        let (mut bstore, _, _) = BatchStore::boot(sb_dir, sm_dir).unwrap();
        assert_eq!(
            bstore.run(DiskOp::Append {
                first: 3,
                frame: Bytes::from(f_win),
            }),
            DiskDone::Done
        );
        drop(bstore);

        let mut damaged_seg1 = clean_seg1.clone();
        let needle = b"winning-3-payload";
        let pos = damaged_seg1
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("find winning-3 payload in segment 1");
        damaged_seg1[pos] ^= 0xff;
        fs::write(&seg1_path, &damaged_seg1).unwrap();

        // Faulty tail with no park copy fails closed.
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));

        // Intact park copy at LSN 3 hides the faulty tail and serves `h_win`.
        let park_path = batches_path.join(PARK_DIR);
        fs::create_dir_all(&park_path).unwrap();
        let parked_frame = park_path.join("00000000000000000003.frame");
        let good_park_bytes = fs::read(scratch_batches.join("00000000000000000003.frame")).unwrap();
        fs::write(&parked_frame, &good_park_bytes).unwrap();

        let mut log_park = open_partition_log(&src, Some(0)).unwrap();
        assert_eq!(
            log_park.lookup_anchor(Lsn(3)).unwrap(),
            AnchorLookup::Anchor(LogAnchor {
                first: Lsn(3),
                count: 1,
                chain_hash: h_win,
            })
        );

        // Corrupt park file is propagated as `Corrupt` (even when seg1 is clean).
        fs::write(&seg1_path, &clean_seg1).unwrap();
        let mut bad_park = good_park_bytes;
        let last_idx = bad_park.len() - 1;
        bad_park[last_idx] ^= 0x55;
        fs::write(&parked_frame, &bad_park).unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));
    }

    #[test]
    fn view_backup_preserves_prior_anchored_backup_when_checkpoint_ahead_or_anchor_fails() {
        let tmp = TempDir::new("backup-preserve");
        let wal_path = tmp.0.join("log");
        let view_path = tmp.0.join("view");
        fs::create_dir_all(&wal_path).unwrap();
        fs::create_dir_all(&view_path).unwrap();

        let wdir = StdDir::open(&wal_path, StdOptions::default()).unwrap();
        let unit = wdir.write_unit();
        let seg_size = 4 * unit as u64;
        let mut wal = Wal::open(
            wdir,
            WalConfig {
                segment_size: seg_size,
                ..WalConfig::default()
            },
        )
        .unwrap();
        append_wal_sync(&mut wal, &[b"alpha", b"beta"]);
        let expected_a2 = wal.reader().unwrap().anchor(Lsn(2)).unwrap().unwrap();
        wal.close().unwrap();
        drop(wal);

        let vdir = StdDir::open(&view_path, StdOptions::default()).unwrap();
        let mut cfg = small_cfg(unit, 0, "accounts");
        cfg.table_bytes = 64 << 10;
        let mut view = DiskViewStore::open_runs(vdir, cfg.clone()).unwrap();
        let mut b2 = ViewBatch::new();
        b2.put("k1", "v1");
        view.commit(&b2, Lsn(2)).unwrap();
        drop(view);

        let src = LogSource {
            log_dir: Some(wal_path.clone()),
            ..LogSource::default()
        };
        let first_bk = view_backup(
            &view_path,
            &ViewBackupOptions {
                log: src.clone(),
                replica: 1,
                ..ViewBackupOptions::default()
            },
        )
        .unwrap();
        assert_eq!(first_bk.result.position, Lsn(2));
        assert_eq!(first_bk.result.anchor, Some(expected_a2));

        // Commit LSN 3 into the view journal ONLY (manifest stays at position 2),
        // ahead of the WAL's commit position 2.
        let vdir = StdDir::open(&view_path, StdOptions::default()).unwrap();
        let mut view = DiskViewStore::open_runs(vdir, cfg).unwrap();
        let mut b3 = ViewBatch::new();
        b3.put("k2", "v2");
        view.commit(&b3, Lsn(3)).unwrap();
        drop(view);

        let ro_view = ReadOnlyDir::open(&view_path).unwrap();
        let (_, mf) = read_highest_manifest_opt(&*ro_view).unwrap().unwrap();
        assert_eq!(mf.header.position, Lsn(2), "LSN 3 should stay in journal");

        let ahead_err = view_backup(
            &view_path,
            &ViewBackupOptions {
                log: src.clone(),
                replica: 1,
                ..ViewBackupOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(ahead_err, ViewToolError::Refused(ref m) if m.contains("ahead")),
            "{ahead_err:?}"
        );
        let kept_after_ahead = list_complete_backups(&*ro_view).unwrap();
        assert_eq!(kept_after_ahead.len(), 1);
        assert_eq!(kept_after_ahead[0].generation, first_bk.result.generation);
        assert_eq!(kept_after_ahead[0].anchor, Some(expected_a2));

        // Now advance the WAL to LSN 3, close cleanly so `Wal::open(ReadOnlyDir)`
        // skips body scanning, and corrupt the body of batch 3 so
        // `lookup_anchor(Lsn(3))` fails with `Corrupt`.
        let wdir = StdDir::open(&wal_path, StdOptions::default()).unwrap();
        let mut wal = Wal::open(
            wdir,
            WalConfig {
                segment_size: seg_size,
                ..WalConfig::default()
            },
        )
        .unwrap();
        let marker = b"gamma-unique-anchor-fail";
        append_wal_sync(&mut wal, &[marker]);
        wal.close().unwrap();
        drop(wal);

        let mut flipped = false;
        for entry in fs::read_dir(&wal_path).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("seg") {
                let mut bytes = fs::read(&p).unwrap();
                if let Some(idx) = bytes.windows(marker.len()).position(|w| w == marker) {
                    bytes[idx] ^= 0xff;
                    fs::write(&p, &bytes).unwrap();
                    flipped = true;
                    break;
                }
            }
        }
        assert!(flipped, "must locate batch 3 payload in closed WAL segment");

        let corrupt_err = view_backup(
            &view_path,
            &ViewBackupOptions {
                log: src,
                replica: 1,
                ..ViewBackupOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(corrupt_err, ViewToolError::Corrupt(_)),
            "{corrupt_err:?}"
        );
        let kept_after_corrupt = list_complete_backups(&*ro_view).unwrap();
        assert_eq!(kept_after_corrupt.len(), 1);
        assert_eq!(kept_after_corrupt[0].generation, first_bk.result.generation);
        assert_eq!(kept_after_corrupt[0].anchor, Some(expected_a2));
    }

    #[test]
    fn replica_batch_log_refuses_staging_and_doubt_mark_and_superblock_split() {
        let tmp = TempDir::new("rbatch-check");
        let rep = tmp.0.join("replica");
        let meta_path = rep.join("meta");
        let batches_path = rep.join("batches");
        fs::create_dir_all(&meta_path).unwrap();
        fs::create_dir_all(&batches_path).unwrap();

        let bdir = StdDir::open(&batches_path, StdOptions::default()).unwrap();
        let mdir = StdDir::open(&meta_path, StdOptions::default()).unwrap();
        BatchStore::format(&*bdir, mdir.clone(), 7, 0).unwrap();
        let (mut store, _, _) = BatchStore::boot(bdir, mdir).unwrap();

        let mut recs = Records::new();
        recs.push(b"first");
        let mut frame = Vec::new();
        let h1 = encode_batch(&mut frame, Lsn(1), 1, 0, &recs);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: Bytes::from(frame),
            }),
            DiskDone::Done
        );
        let sb1 = SuperblockState {
            cluster_id: 7,
            partition: 0,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        };
        assert_eq!(store.run(DiskOp::Superblock(sb1)), DiskDone::Done);
        let old_twin = fs::read(meta_path.join("superblock.1")).unwrap();

        let sb2 = SuperblockState {
            view: 2,
            voted_view: 2,
            ..sb1
        };
        assert_eq!(store.run(DiskOp::Superblock(sb2)), DiskDone::Done);
        drop(store);

        let src = LogSource {
            log_dir: Some(rep.clone()),
            ..LogSource::default()
        };
        assert!(open_partition_log(&src, Some(0)).is_ok());

        // Leftover `.part` staging file refused.
        let part = batches_path.join("00000000000000000002.part");
        fs::write(&part, b"partial").unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));
        fs::remove_file(&part).unwrap();

        // Corrupt `doubt.mark` refused.
        let mark = batches_path.join(DOUBT_MARK);
        fs::write(&mark, b"corrupt-doubt-mark").unwrap();
        assert!(matches!(
            open_partition_log(&src, Some(0)),
            Err(ViewToolError::Corrupt(_))
        ));
        fs::remove_file(&mark).unwrap();

        // Diverging superblock relied-on fields (`view` 2 vs 1) without write mark refused.
        fs::write(meta_path.join("superblock.1"), &old_twin).unwrap();
        let split_err = open_partition_log(&src, Some(0))
            .err()
            .expect("split superblock must be refused");
        assert!(
            matches!(split_err, ViewToolError::Corrupt(ref m) if m.contains("disagree")),
            "{split_err:?}"
        );
    }

    #[test]
    fn single_node_wal_rejects_nonzero_low_flags_and_resolve_with_tail_normalizes_dotdot() {
        let tmp = TempDir::new("wal-flags-path");
        let wal_path = tmp.0.join("log");
        fs::create_dir_all(&wal_path).unwrap();

        // Craft a CRC-valid format-2 single-node WAL segment carrying low flag bit 0.
        let seg_len = 4096usize;
        let mut seg = vec![0u8; seg_len];
        seg[0..8].copy_from_slice(b"ZRWAL\0\0\x02");
        seg[8..16].copy_from_slice(&1u64.to_le_bytes());
        seg[16..24].copy_from_slice(&1u64.to_le_bytes());
        seg[24..32].copy_from_slice(&(seg_len as u64).to_le_bytes());
        let seg_crc = crc32c(&seg[..60]);
        seg[60..64].copy_from_slice(&seg_crc.to_le_bytes());
        let payload = b"flag-test";
        let mut body = Vec::new();
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(payload);
        let bh = &mut seg[64..112];
        bh[0..4].copy_from_slice(b"ZRB2");
        bh[4..8].copy_from_slice(&1u32.to_le_bytes());
        bh[8..16].copy_from_slice(&1u64.to_le_bytes());
        bh[32..36].copy_from_slice(&(body.len() as u32).to_le_bytes());
        bh[36..40].copy_from_slice(&crc32c(&body).to_le_bytes());
        bh[40..44].copy_from_slice(&1u32.to_le_bytes()); // disallowed low flag bit 0
        let bh_crc = crc32c(&bh[..44]);
        bh[44..48].copy_from_slice(&bh_crc.to_le_bytes());
        seg[112..112 + body.len()].copy_from_slice(&body);
        fs::write(wal_path.join("0000000001.seg"), &seg).unwrap();

        let ro = ReadOnlyDir::open(&wal_path).unwrap();
        let err =
            scan_wal_segment_for_anchor(&*ro, 1, "0000000001.seg", Lsn(1), Lsn(1)).unwrap_err();
        assert!(
            matches!(err, ViewToolError::Corrupt(ref m) if m.contains("unknown batch flags")),
            "{err:?}"
        );

        // Format 3 still rejects non-zero low flags; format 5 accepts valid
        // `(c, k)` (`c <= k`, bits 8..16 zero) and rejects `c > k` or high bits.
        let secret = 0x1234_5678_9abc_def0u64;
        let write_keyed = |fname: &str, fmt: u8, low_flags: u32| {
            let mut s = vec![0u8; seg_len];
            s[0..7].copy_from_slice(b"ZRWAL\0\0");
            s[7] = fmt;
            s[8..16].copy_from_slice(&1u64.to_le_bytes());
            s[16..24].copy_from_slice(&1u64.to_le_bytes());
            s[24..32].copy_from_slice(&(seg_len as u64).to_le_bytes());
            s[48..56].copy_from_slice(&secret.to_le_bytes());
            let sc = crc32c(&s[..60]);
            s[60..64].copy_from_slice(&sc.to_le_bytes());
            let bh = &mut s[64..112];
            bh[0..4].copy_from_slice(b"ZRB3");
            bh[4..8].copy_from_slice(&1u32.to_le_bytes());
            bh[8..16].copy_from_slice(&1u64.to_le_bytes());
            bh[32..36].copy_from_slice(&(body.len() as u32).to_le_bytes());
            bh[36..40].copy_from_slice(&crc32c(&body).to_le_bytes());
            bh[40..44].copy_from_slice(&low_flags.to_le_bytes());
            let seal = wal_check_v3(secret, &bh[..44]);
            bh[44..48].copy_from_slice(&seal.to_le_bytes());
            s[112..112 + body.len()].copy_from_slice(&body);
            fs::write(wal_path.join(fname), &s).unwrap();
        };
        write_keyed("f3-bad.seg", 3, 0x30);
        let err = scan_wal_segment_for_anchor(&*ro, 1, "f3-bad.seg", Lsn(1), Lsn(1)).unwrap_err();
        assert!(
            matches!(err, ViewToolError::Corrupt(ref m) if m.contains("unknown batch flags")),
            "{err:?}"
        );
        write_keyed("f5-ok.seg", 5, 0x32); // c=2, k=3
        assert!(scan_wal_segment_for_anchor(&*ro, 1, "f5-ok.seg", Lsn(1), Lsn(1)).is_ok());
        write_keyed("f5-c-gt-k.seg", 5, 0x34); // c=4 > k=3
        let err =
            scan_wal_segment_for_anchor(&*ro, 1, "f5-c-gt-k.seg", Lsn(1), Lsn(1)).unwrap_err();
        assert!(
            matches!(err, ViewToolError::Corrupt(ref m) if m.contains("unknown batch flags")),
            "{err:?}"
        );
        write_keyed("f5-hi-bit.seg", 5, 0x0100); // reserved bit 8 set
        let err =
            scan_wal_segment_for_anchor(&*ro, 1, "f5-hi-bit.seg", Lsn(1), Lsn(1)).unwrap_err();
        assert!(
            matches!(err, ViewToolError::Corrupt(ref m) if m.contains("unknown batch flags")),
            "{err:?}"
        );

        // Lexical `..` across a non-existent segment must still resolve to `view`.
        let view_dir = tmp.0.join("view");
        fs::create_dir_all(&view_dir).unwrap();
        let alias = tmp.0.join("nonexistent").join("..").join("view");
        assert!(matches!(
            ensure_distinct_paths(&view_dir, &alias),
            Err(ViewToolError::Refused(_))
        ));

        #[cfg(unix)]
        {
            let real_dir = tmp.0.join("real-target");
            fs::create_dir_all(&real_dir).unwrap();
            let link_dir = tmp.0.join("link-target");
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            let nested = link_dir.join("new-sub");
            assert!(matches!(
                prepare_empty_copy_target(&nested),
                Err(ViewToolError::Refused(_))
            ));
            let mut created = Vec::new();
            assert!(matches!(
                create_dir_all_tracking(&nested, &mut created),
                Err(ViewToolError::Refused(_))
            ));
            assert!(created.is_empty());
        }
    }
}
