//! Offline repair and restore paths for a stopped disk-backed view:
//!
//! * **Path (a)** ([`restore_from_backup`]): restore from the view's own
//!   hard-linked backup `backup-<generation>/`. Refused if any named run is
//!   damaged (shared inode), identity differs, anchor disagrees, or the local
//!   log no longer reaches `P + 1`.
//! * **Path (b)** ([`restore_from_copy`]): restore from a copy of a backup
//!   kept off the device, applying the same checks.
//! * **Path (b')** ([`put_run`]): replace a single damaged sorted-run file from
//!   an off-device copy whose run number and header CRC match the local
//!   manifest, verify that run and then the entire view, keeping the view's
//!   own checkpoint with no partition log needed.
//! * **Path (c)** ([`restore_from_peer`]): restore from a backup taken on
//!   another replica of the same partition's replica group after verifying all
//!   peer conditions — including the receiver's chain-hash anchor at `P` and
//!   mutual `reads_only_through_step` declarations — **before** mutating any
//!   file in the view directory.
//!
//! Paths (a), (b), and (c) execute the same five crash-safe, idempotent steps:
//!
//! 1. Copy the backup's run files into the view directory via `.run.tmp`,
//!    sync, rename, and sync the directory, beside the damage mark.
//! 2. Replace `journal/` with a fresh prepared segment in a strictly higher
//!    journal epoch so an earlier epoch's mark can never skip new records.
//! 3. Write and sync a new manifest `MANIFEST-<new_gen>` naming the restored
//!    runs and `(new_epoch, 0)`, then sweep superseded manifests and orphan
//!    runs highest-first and sync the directory.
//! 4. Run a full uncached integrity check over the restored view (manifest,
//!    every block of every run, and the new journal).
//! 5. Only once step 4 passes clean, remove both `DAMAGE.tmp` and `DAMAGE` and
//!    sync the view directory.
//!
//! Re-running a restore stopped partway through accepts its own earlier steps
//! and advances to a fresh manifest generation and journal epoch.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

use zr_core::{Lsn, StoreError};
use zr_io::{Clock, Dir, SystemClock};

use super::block::check_max_entry_for_unit;

use super::back::{Identity, LogAnchor};
use super::backup::{
    BACKUP_INDEX_TMP, BackupRecord, CopyRunError, backup_dir_name, copy_run_file,
    max_indexed_backup_gen_best_effort,
};
use super::check::{self, BackupCheckOutcome, CheckReport};
use super::config::DiskViewConfig;
use super::journal::{self, JournalSettings};
use super::manifest::{
    MANIFEST_HEADER_BYTES, MANIFEST_TMP, MAX_MANIFEST_BYTES, Manifest, ManifestIdentity,
    is_zero_manifest_name, journal_secret_bytes, manifest_file_name, parse_manifest_name,
    parse_manifest_unsynced_name, read_manifest_header, write_manifest_durable,
};
use super::mark::{self, MARKS_CLEARED_TMP};
use super::run::{
    RunError, RunReader, parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name,
    unit_for_dir,
};
use super::runs::is_zero_run_name;
use crate::util::{le_u64, read_full, remove_if_present, zeroed};

/// Declaration bit indicating the projection reads its view only through the
/// step-scoped read argument (`DiskViewConfig::reads_only_through_step`).
const READS_ONLY_THROUGH_STEP_BIT: u8 = 1;

/// Operator guidance named in peer-restore refusals when a peer backup's
/// checkpoint `P` is ahead of the receiver's local committed position.
pub const PEER_AHEAD_GUIDANCE: &str = "take the peer's backup online first through \
    DiskViewHandle while this receiver runs caught up with its damaged view out of service, \
    then stop this receiver and restore";

/// Queries against the receiver's local partition log evaluated before any
/// restore mutates the view directory.
pub trait LogOracle {
    /// Highest committed record position in the local partition log (`Lsn(0)` if empty).
    fn commit_position(&self) -> Result<Lsn, StoreError>;

    /// Returns `true` when the local partition log can replay starting from
    /// `next_lsn` (`P + 1`).
    fn reaches(&self, next_lsn: Lsn) -> Result<bool, StoreError>;

    /// Returns the batch anchor containing `at` in the local partition log, or
    /// `None` when that batch has been released or carries no chain hash.
    fn anchor(&self, at: Lsn) -> Result<Option<LogAnchor>, StoreError>;
}

/// Static [`LogOracle`] constructed from known retained bounds and anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticLogOracle {
    /// Earliest record position still retained by the local log, or `None` if
    /// no records are currently retained.
    pub first_lsn: Option<Lsn>,
    /// Highest committed record position on this replica (`Lsn(0)` if none).
    pub commit_lsn: Lsn,
    /// Known batch anchors keyed by queried checkpoint position `P`.
    pub anchors: BTreeMap<Lsn, LogAnchor>,
}

impl StaticLogOracle {
    /// Builds a [`StaticLogOracle`] with retained lower bound `first_lsn` and
    /// commit position `commit_lsn`.
    pub fn new(first_lsn: Option<Lsn>, commit_lsn: Lsn) -> Self {
        Self {
            first_lsn,
            commit_lsn,
            anchors: BTreeMap::new(),
        }
    }

    /// Registers `anchor` as the local batch anchor holding position `at`.
    pub fn with_anchor(mut self, at: Lsn, anchor: LogAnchor) -> Self {
        self.anchors.insert(at, anchor);
        self
    }
}

impl LogOracle for StaticLogOracle {
    fn commit_position(&self) -> Result<Lsn, StoreError> {
        Ok(self.commit_lsn)
    }

    fn reaches(&self, next_lsn: Lsn) -> Result<bool, StoreError> {
        if next_lsn > self.commit_lsn {
            // A backup already at `commit_lsn` requires no retained replay records.
            return Ok(self.commit_lsn.0.checked_add(1) == Some(next_lsn.0));
        }
        Ok(self.first_lsn.is_some_and(|first| first <= next_lsn))
    }

    fn anchor(&self, at: Lsn) -> Result<Option<LogAnchor>, StoreError> {
        Ok(self.anchors.get(&at).copied())
    }
}

/// Which offline repair path produced a [`RestoreReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorePath {
    /// Path (a): restored from `backup-<generation>/` inside the view directory.
    OwnBackup,
    /// Path (b): restored from an off-device copy of a backup of this replica.
    OffDeviceCopy,
    /// Path (b'): restored one damaged run file from an off-device copy.
    SingleRun,
    /// Path (c): restored from a peer replica's backup in the same group.
    PeerBackup,
}

impl fmt::Display for RestorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnBackup => f.write_str("own hard-linked backup (a)"),
            Self::OffDeviceCopy => f.write_str("off-device backup copy (b)"),
            Self::SingleRun => f.write_str("single run replacement (b')"),
            Self::PeerBackup => f.write_str("peer replica backup (c)"),
        }
    }
}

/// Summary returned when an offline restore or single-run repair finishes clean
/// and removes the damage mark.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreReport {
    /// Repair path that ran.
    pub path: RestorePath,
    /// Manifest generation read from the backup (or kept in path (b')).
    pub source_generation: u64,
    /// Active manifest generation in the repaired view directory.
    pub restored_generation: u64,
    /// View checkpoint after repair (`P` for full restores; unchanged for path (b')).
    pub position: Lsn,
    /// Active journal epoch after repair (strictly bumped for paths (a), (b), (c)).
    pub new_epoch: u64,
    /// Number of sorted-run files written into the view directory.
    pub runs_restored: u64,
    /// `true` when an existing corrupt `MARKS_CLEARED` counter file had to be
    /// replaced with a fresh valid zero-count record so the repaired view passes
    /// verification and opens cleanly without re-marking itself.
    pub marks_cleared_reset: bool,
    /// Passing full uncached verification report from step 4.
    pub check: CheckReport,
}

impl fmt::Display for RestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reset = if self.marks_cleared_reset {
            "; corrupt MARKS_CLEARED reset to 0"
        } else {
            ""
        };
        write!(
            f,
            "restored via {}: manifest gen {} (from {}), position {}, journal epoch {}, {} runs \
             restored{reset} ({})",
            self.path,
            self.restored_generation,
            self.source_generation,
            self.position,
            self.new_epoch,
            self.runs_restored,
            self.check,
        )
    }
}

/// Formats a clear anchor mismatch error naming the chain hash and all differing fields.
fn format_anchor_mismatch(pos: Lsn, backup: LogAnchor, local: LogAnchor) -> String {
    let mut diffs = Vec::new();
    if backup.first != local.first {
        diffs.push(format!("first {} != {}", backup.first, local.first));
    }
    if backup.count != local.count {
        diffs.push(format!("count {} != {}", backup.count, local.count));
    }
    if backup.chain_hash != local.chain_hash {
        diffs.push(format!(
            "chain_hash {:016x} != {:016x}",
            backup.chain_hash, local.chain_hash
        ));
    }
    format!(
        "the chain hash at position {pos} differs from this replica's log ({}; backup anchor \
         first={} count={} hash={:016x}, local anchor first={} count={} hash={:016x})",
        diffs.join(", "),
        backup.first,
        backup.count,
        backup.chain_hash,
        local.first,
        local.count,
        local.chain_hash,
    )
}

fn config_identity(config: &DiskViewConfig) -> ManifestIdentity {
    let id = Identity {
        partition: config.partition,
        name: config.projection.clone(),
        app_version: config.app_version.clone(),
        cluster: config.cluster,
        declared: u8::from(config.reads_only_through_step),
    };
    ManifestIdentity::from_identity(&id)
}

fn validate_device_and_journal(
    dir_unit: usize,
    backup_manifest: &Manifest,
    config: &DiskViewConfig,
) -> Result<(), StoreError> {
    let unit_bytes = backup_manifest.header.unit_bytes as usize;
    if dir_unit > unit_bytes {
        return Err(StoreError::Invalid(format!(
            "device write unit {dir_unit} exceeds backup manifest unit size {unit_bytes}"
        )));
    }
    check_max_entry_for_unit(config.max_key_bytes, config.max_value_bytes, unit_bytes)?;
    if config.run_bytes < u64::from(backup_manifest.header.block_bytes) {
        return Err(StoreError::Invalid(format!(
            "run_bytes {} is smaller than backup manifest block_bytes {}",
            config.run_bytes, backup_manifest.header.block_bytes
        )));
    }
    if config.step_bytes < unit_bytes {
        return Err(StoreError::Invalid(format!(
            "step_bytes {} is smaller than backup manifest unit_bytes {unit_bytes}",
            config.step_bytes
        )));
    }
    let jsettings = JournalSettings {
        secret: config.journal_secret,
        epoch: 1,
        segment_bytes: config.journal_segment_bytes,
        max_batch_bytes: config.max_batch_bytes,
    };
    journal::check_settings_with_unit(unit_bytes, &jsettings)
}

fn next_lsn_after(pos: Lsn) -> Result<Lsn, StoreError> {
    pos.0
        .checked_add(1)
        .map(Lsn)
        .ok_or_else(|| StoreError::Invalid("backup position overflows Lsn".into()))
}

/// The journal secret of the view in `view_dir`, for a restore whose
/// configuration sets none (D603): the one its newest manifest records,
/// or, where none can be read, the one `backup`, a backup of the view's
/// own, records.
fn own_secret(view_dir: &dyn Dir, backup: &Manifest) -> Result<u64, StoreError> {
    match read_highest_manifest(view_dir) {
        Ok(Some((_, manifest))) => Ok(le_u64(&manifest.header.journal_secret, 0)),
        Err(StoreError::Io(e)) => Err(StoreError::Io(e)),
        Ok(None) | Err(_) => Ok(le_u64(&backup.header.journal_secret, 0)),
    }
}

fn read_highest_manifest(dir: &dyn Dir) -> Result<Option<(u64, Manifest)>, StoreError> {
    let names = dir.list()?;
    let mut manifests = Vec::new();
    let mut zero_manifest = false;
    for name in &names {
        if is_zero_manifest_name(name) {
            zero_manifest = true;
        } else if let Some(g) = parse_manifest_name(name) {
            manifests.push(g);
        }
    }
    manifests.sort_unstable();
    let Some(&highest) = manifests.last() else {
        if zero_manifest {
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
    let mut raw = zeroed(len_usize)?;
    if !read_full(&*file, 0, &mut raw)? {
        return Err(StoreError::Corrupt(format!(
            "unexpected end of manifest {mname}"
        )));
    }
    let m = Manifest::decode(&raw, Some(highest))
        .map_err(|err| StoreError::Corrupt(format!("manifest {mname} failed its check: {err}")))?;
    if m.header.journal_secret[8..16] != [0u8; 8] {
        return Err(StoreError::Corrupt(
            "nonzero high bytes in manifest journal secret".into(),
        ));
    }
    Ok(Some((highest, m)))
}

struct LocalRestoreParams<'a> {
    path: RestorePath,
    expected_generation: Option<u64>,
    config: &'a DiskViewConfig,
    local_replica: u64,
    log: &'a dyn LogOracle,
    clock: &'a dyn Clock,
}

fn restore_local(
    view_dir: &dyn Dir,
    source_dir: &dyn Dir,
    params: LocalRestoreParams<'_>,
) -> Result<RestoreReport, StoreError> {
    params.config.check()?;
    let dir_unit = unit_for_dir(view_dir)?;

    // Pre-check 1: full uncached check of manifest, BACKUP record, and every run block.
    let (record, backup_manifest) =
        match check::check_backup_full(source_dir, params.expected_generation)? {
            BackupCheckOutcome::Clean {
                record, manifest, ..
            } => (record, *manifest),
            BackupCheckOutcome::Damaged(bad) => {
                let reason = bad
                    .first_finding
                    .map_or_else(|| "unknown backup damage".to_string(), |f| f.to_string());
                return Err(StoreError::Corrupt(format!(
                    "backup check failed before restore: {reason}"
                )));
            }
        };

    // A configuration that sets no journal secret restores under the
    // view's own (D603).
    let resolved;
    let params = if params.config.journal_secret == 0 {
        let mut config = params.config.clone();
        config.journal_secret = own_secret(view_dir, &backup_manifest)?;
        resolved = config;
        LocalRestoreParams {
            config: &resolved,
            ..params
        }
    } else {
        params
    };

    // Pre-check 2: unit size, block size, and journal sizing fit the local device.
    validate_device_and_journal(dir_unit, &backup_manifest, params.config)?;

    // Pre-check 3: view identity, filter key, and journal secret match.
    let requested_id = config_identity(params.config);
    if !backup_manifest.identity.matches(&requested_id) {
        return Err(StoreError::Invalid(format!(
            "backup identity {:?} does not match view identity {:?}",
            backup_manifest.identity, requested_id
        )));
    }
    if backup_manifest.header.filter_key != params.config.filter_key {
        return Err(StoreError::Invalid(
            "backup filter key does not match this view's filter key".into(),
        ));
    }
    if backup_manifest.header.journal_secret != journal_secret_bytes(params.config.journal_secret) {
        return Err(StoreError::Invalid(
            "backup journal secret does not match this view's journal secret".into(),
        ));
    }

    // Pre-check 4: replica ownership, commit bound, anchor verification, and log reach.
    let pos = record.position;
    if record.replica != params.local_replica {
        return match record.anchor {
            None => Err(StoreError::Invalid(format!(
                "the backup carries no chain hash at position {pos} and was taken on replica {}, \
                 not local replica {}",
                record.replica, params.local_replica
            ))),
            Some(_) => Err(StoreError::Invalid(format!(
                "the backup was taken on replica {}, not local replica {}; use peer restore for a \
                 backup from another replica",
                record.replica, params.local_replica
            ))),
        };
    }
    let commit_lsn = params.log.commit_position()?;
    if pos > commit_lsn {
        return Err(StoreError::Invalid(format!(
            "backup position {pos} is above this replica's committed position {commit_lsn}"
        )));
    }
    if let Some(bk_anchor) = record.anchor {
        match params.log.anchor(pos)? {
            None => {
                return Err(StoreError::Invalid(format!(
                    "this replica's log does not hold the batch at position {pos} to verify the \
                     backup's chain hash"
                )));
            }
            Some(local_anchor) if local_anchor != bk_anchor => {
                return Err(StoreError::Invalid(format_anchor_mismatch(
                    pos,
                    bk_anchor,
                    local_anchor,
                )));
            }
            Some(_) => {}
        }
    }
    let next_lsn = next_lsn_after(pos)?;
    if !params.log.reaches(next_lsn)? {
        return Err(StoreError::Invalid(format!(
            "the local log no longer reaches position {next_lsn} required to replay past backup \
             position {pos}"
        )));
    }

    let restored_identity = backup_manifest.identity.clone();
    apply_five_step_restore(
        view_dir,
        source_dir,
        &backup_manifest,
        restored_identity,
        ApplyParams {
            path: params.path,
            config: params.config,
            clock: params.clock,
        },
    )
}

struct ApplyParams<'a> {
    path: RestorePath,
    config: &'a DiskViewConfig,
    clock: &'a dyn Clock,
}

/// Executes the five crash-safe, idempotent restore steps over `view_dir` once
/// every read-only pre-check has passed.
fn apply_five_step_restore(
    view_dir: &dyn Dir,
    source_dir: &dyn Dir,
    backup_manifest: &Manifest,
    restored_identity: ManifestIdentity,
    params: ApplyParams<'_>,
) -> Result<RestoreReport, StoreError> {
    let existing_names = view_dir.list()?;
    let mut local_gens = Vec::new();
    let mut max_local_run = 0u64;
    for name in &existing_names {
        if let Some(g) = parse_manifest_name(name) {
            local_gens.push(g);
        } else if let Some(r) = parse_run_name(name) {
            max_local_run = max_local_run.max(r);
        } else if let Some(r) = parse_run_tmp_name(name) {
            max_local_run = max_local_run.max(r);
        }
    }
    local_gens.sort_unstable();
    let max_local_gen = local_gens.last().copied().unwrap_or(0);
    let mut local_hdr_epoch = 0u64;
    let mut local_hdr_next_run = 1u64;
    for &g in local_gens.iter().rev() {
        match read_manifest_header(view_dir, g) {
            Ok(h) => {
                local_hdr_epoch = local_hdr_epoch.max(h.journal_epoch);
                local_hdr_next_run = local_hdr_next_run.max(h.next_run);
            }
            Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(StoreError::Io(e)) => return Err(StoreError::Io(e)),
            Err(_) => {}
        }
    }
    let max_indexed_gen = max_indexed_backup_gen_best_effort(view_dir)?;
    let max_journal_epoch = journal::max_epoch_in_journal(view_dir)?;

    let new_gen = max_local_gen
        .max(backup_manifest.header.generation)
        .max(max_indexed_gen)
        .checked_add(1)
        .ok_or_else(|| StoreError::Full("manifest generations are exhausted".into()))?;
    let new_epoch = local_hdr_epoch
        .max(max_journal_epoch)
        .max(backup_manifest.header.journal_epoch)
        .checked_add(1)
        .ok_or_else(|| StoreError::Full("journal epochs are exhausted".into()))?;
    let after_local_runs = max_local_run
        .checked_add(1)
        .ok_or_else(|| StoreError::Full("run numbers are exhausted".into()))?;
    let new_next_run = backup_manifest
        .header
        .next_run
        .max(local_hdr_next_run)
        .max(after_local_runs)
        .max(1);

    let unit_bytes = backup_manifest.header.unit_bytes as usize;
    let unit_u64 = u64::from(backup_manifest.header.unit_bytes);
    let pos = backup_manifest.header.position;

    // Ensure a durable damage mark sits beside every partial mutation so a
    // crash at any step leaves the view marked rather than half-restored.
    // Sync the directory even if a mark already exists in case it was unsynced.
    if !mark::has_mark(view_dir)? {
        mark::write_restore_guard(view_dir, pos, params.clock.wall())?;
    } else {
        view_dir.sync()?;
    }

    // Step 1: Put the backup's run files into the view directory, beside the mark.
    let mut copy_buf = Vec::new();
    let mut keep_runs = BTreeSet::new();
    for entry in &backup_manifest.runs {
        let num = entry.meta.header.run;
        keep_runs.insert(num);
        let expected_len = u64::from(entry.meta.header.units)
            .checked_mul(unit_u64)
            .ok_or_else(|| StoreError::Corrupt(format!("run {num} length overflows u64")))?;
        copy_run_file(
            source_dir,
            view_dir,
            num,
            expected_len,
            unit_u64,
            &mut copy_buf,
        )
        .map_err(|err| match err {
            CopyRunError::Missing => StoreError::Corrupt(format!(
                "backup run file {} vanished during restore",
                run_file_name(num)
            )),
            CopyRunError::BadLen => StoreError::Corrupt(format!(
                "backup run file {} length changed during restore",
                run_file_name(num)
            )),
            CopyRunError::ShortRead { unit } => StoreError::Corrupt(format!(
                "backup run file {} ended early at unit {unit} during restore",
                run_file_name(num)
            )),
            CopyRunError::Io(e) => StoreError::Io(e),
        })?;
    }
    view_dir.sync()?;

    // Step 2: Start a brand-new local journal in `new_epoch`.
    let jsettings = JournalSettings {
        secret: params.config.journal_secret,
        epoch: new_epoch,
        segment_bytes: params.config.journal_segment_bytes,
        max_batch_bytes: params.config.max_batch_bytes,
    };
    journal::reset_for_restore(view_dir, unit_bytes, &jsettings)?;

    // Step 3: Write and sync a new manifest naming the restored runs and (new_epoch, 0),
    // then sweep superseded manifests and unreferenced runs highest-first.
    let mut new_manifest = backup_manifest.clone();
    new_manifest.header.generation = new_gen;
    new_manifest.header.position = pos;
    new_manifest.header.journal_epoch = new_epoch;
    new_manifest.header.journal_seq = 0;
    new_manifest.header.next_run = new_next_run;
    new_manifest.header.journal_secret = journal_secret_bytes(params.config.journal_secret);
    new_manifest.identity = restored_identity;
    new_manifest.canonical_sort_runs();
    let encoded = new_manifest.encode()?;

    write_manifest_durable(view_dir, new_gen, &encoded)?;

    sweep_restored_dir(view_dir, new_gen, &keep_runs)?;

    // Preserve a valid or absent MARKS_CLEARED counter; replace a corrupt one
    // atomically so step 4 and the next open never re-mark a freshly restored view.
    let marks_cleared_reset = mark::reset_corrupt_marks_cleared(view_dir, unit_bytes)?;

    // Step 4: Run the full uncached check over the restored view (manifest, every
    // run block, the new journal, and MARKS_CLEARED) before touching marks.
    let check_report = check::check_view_dir_inner(view_dir, params.clock, false)?;
    if let Some(finding) = &check_report.first_finding {
        return Err(StoreError::Corrupt(format!(
            "post-restore check failed (damage mark kept): {finding}"
        )));
    }
    if check_report.manifest_generation != new_gen
        || check_report.manifest_position != pos
        || check_report.journal_epoch != new_epoch
    {
        return Err(StoreError::Corrupt(format!(
            "post-restore check verified unexpected state (gen {}, pos {}, epoch {}; expected gen \
             {new_gen}, pos {pos}, epoch {new_epoch}); damage mark kept",
            check_report.manifest_generation,
            check_report.manifest_position,
            check_report.journal_epoch
        )));
    }

    // Step 5: Remove both DAMAGE.tmp and DAMAGE and sync the directory.
    mark::remove_marks(view_dir)?;

    Ok(RestoreReport {
        path: params.path,
        source_generation: backup_manifest.header.generation,
        restored_generation: new_gen,
        position: pos,
        new_epoch,
        runs_restored: new_manifest.runs.len() as u64,
        marks_cleared_reset,
        check: check_report,
    })
}

/// Removes superseded manifests, unreferenced `.run` files, `.run.tmp` files,
/// `MANIFEST.tmp`, `BACKUPS.tmp`, `MARKS_CLEARED.tmp`, and zero-numbered names
/// highest-first, preserving `DAMAGE`, `DAMAGE.tmp`, `BACKUPS`,
/// `MARKS_CLEARED`, and all `backup-*/` subdirectories.
fn sweep_restored_dir(
    view_dir: &dyn Dir,
    current_gen: u64,
    keep_runs: &BTreeSet<u64>,
) -> io::Result<()> {
    let mut old_manifests = Vec::new();
    let mut orphan_runs = Vec::new();
    let mut orphan_tmps = Vec::new();
    let mut zero_names = Vec::new();
    let mut stray_tmps = Vec::new();

    for name in view_dir.list()? {
        if name == MANIFEST_TMP
            || name == BACKUP_INDEX_TMP
            || name == MARKS_CLEARED_TMP
            || parse_manifest_unsynced_name(&name).is_some()
        {
            stray_tmps.push(name);
        } else if is_zero_manifest_name(&name) || is_zero_run_name(&name) {
            zero_names.push(name);
        } else if let Some(g) = parse_manifest_name(&name)
            && g != current_gen
        {
            old_manifests.push(g);
        } else if let Some(r) = parse_run_name(&name)
            && !keep_runs.contains(&r)
        {
            orphan_runs.push(r);
        } else if let Some(r) = parse_run_tmp_name(&name) {
            orphan_tmps.push(r);
        }
    }
    old_manifests.sort_unstable();
    orphan_runs.sort_unstable();
    orphan_tmps.sort_unstable();
    zero_names.sort();
    stray_tmps.sort();

    let mut removed = false;
    for name in stray_tmps {
        remove_if_present(view_dir, &name)?;
        removed = true;
    }
    for g in old_manifests.into_iter().rev() {
        remove_if_present(view_dir, &manifest_file_name(g))?;
        removed = true;
    }
    for r in orphan_runs.into_iter().rev() {
        remove_if_present(view_dir, &run_file_name(r))?;
        removed = true;
    }
    for r in orphan_tmps.into_iter().rev() {
        remove_if_present(view_dir, &run_tmp_name(r))?;
        removed = true;
    }
    for name in zero_names {
        remove_if_present(view_dir, &name)?;
        removed = true;
    }
    if removed {
        view_dir.sync()?;
    }
    Ok(())
}

/// **Path (a):** restores a stopped view from its own hard-linked backup
/// `backup-<generation>/` inside `view_dir`.
///
/// Refused without modifying `view_dir` when the backup directory is absent,
/// any block in a named run is damaged (including a shared hard-linked run),
/// `BACKUP` is missing or corrupt, identity/keys/unit fail, anchor differs, or
/// the local log no longer reaches `P + 1`.
pub fn restore_from_backup(
    view_dir: &dyn Dir,
    generation: u64,
    config: &DiskViewConfig,
    local_replica: u64,
    log: &dyn LogOracle,
) -> Result<RestoreReport, StoreError> {
    let clock = SystemClock::new();
    restore_from_backup_with_clock(view_dir, generation, config, local_replica, log, &clock)
}

/// Path (a) with an explicit `clock` for deterministic tests.
pub fn restore_from_backup_with_clock(
    view_dir: &dyn Dir,
    generation: u64,
    config: &DiskViewConfig,
    local_replica: u64,
    log: &dyn LogOracle,
    clock: &dyn Clock,
) -> Result<RestoreReport, StoreError> {
    if generation == 0 {
        return Err(StoreError::Invalid(
            "backup generation must be nonzero".into(),
        ));
    }
    let bk_name = backup_dir_name(generation);
    let Some(bk_dir) = view_dir.open_subdir(&bk_name)? else {
        return Err(StoreError::Invalid(format!(
            "backup directory {bk_name} does not exist in this view directory"
        )));
    };
    restore_local(
        view_dir,
        &*bk_dir,
        LocalRestoreParams {
            path: RestorePath::OwnBackup,
            expected_generation: Some(generation),
            config,
            local_replica,
            log,
            clock,
        },
    )
}

/// **Path (b):** restores a stopped view from an off-device copy of one of its
/// own backups located in `from_dir`.
///
/// Refused without modifying `view_dir` on any check failure.
pub fn restore_from_copy(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    config: &DiskViewConfig,
    local_replica: u64,
    log: &dyn LogOracle,
) -> Result<RestoreReport, StoreError> {
    let clock = SystemClock::new();
    restore_from_copy_with_clock(view_dir, from_dir, config, local_replica, log, &clock)
}

/// Path (b) with an explicit `clock` for deterministic tests.
pub fn restore_from_copy_with_clock(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    config: &DiskViewConfig,
    local_replica: u64,
    log: &dyn LogOracle,
    clock: &dyn Clock,
) -> Result<RestoreReport, StoreError> {
    restore_local(
        view_dir,
        from_dir,
        LocalRestoreParams {
            path: RestorePath::OffDeviceCopy,
            expected_generation: None,
            config,
            local_replica,
            log,
            clock,
        },
    )
}

/// **Path (b'):** replaces one sorted-run file `run_number` in `view_dir` from
/// an off-device copy in `from_dir`, keeping the view's own checkpoint,
/// manifest generation, and journal with no partition log required.
///
/// Verifies `run_number` is named by the view's highest manifest, checks the
/// replacement file's run number, exact length, header unit CRC-32C, key
/// bounds, and every block outside the cache before mutating `view_dir`,
/// atomically installs the copy, then runs a full uncached check of the entire
/// view before removing both `DAMAGE.tmp` and `DAMAGE`.
pub fn put_run(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    run_number: u64,
) -> Result<RestoreReport, StoreError> {
    let clock = SystemClock::new();
    put_run_with_clock(view_dir, from_dir, run_number, &clock)
}

/// Path (b') with an explicit `clock` for deterministic tests.
pub fn put_run_with_clock(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    run_number: u64,
    clock: &dyn Clock,
) -> Result<RestoreReport, StoreError> {
    if run_number == 0 {
        return Err(StoreError::Invalid("run number must be nonzero".into()));
    }
    let dir_unit = unit_for_dir(view_dir)?;
    let Some((gen_num, local_manifest)) = read_highest_manifest(view_dir)? else {
        return Err(StoreError::Invalid(
            "view directory holds no manifest; cannot replace a single run".into(),
        ));
    };
    let unit_bytes = local_manifest.header.unit_bytes as usize;
    if dir_unit > unit_bytes {
        return Err(StoreError::Invalid(format!(
            "device write unit {dir_unit} exceeds manifest unit size {unit_bytes}"
        )));
    }
    let Some(expected) = local_manifest
        .runs
        .iter()
        .find(|r| r.meta.header.run == run_number)
    else {
        return Err(StoreError::Invalid(format!(
            "manifest {} does not name run {run_number}",
            manifest_file_name(gen_num)
        )));
    };

    // Pre-check replacement run in `from_dir` (exact number, length, header CRC, every block).
    let rname = run_file_name(run_number);
    let reader = match RunReader::open_expected(from_dir, &expected.meta, unit_bytes) {
        Ok(r) => r,
        Err(RunError::Corrupt(d)) => {
            return Err(StoreError::Corrupt(format!(
                "replacement run {rname} does not match manifest record: {d}"
            )));
        }
        Err(RunError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::Invalid(format!(
                "replacement run file {rname} is missing from source directory"
            )));
        }
        Err(RunError::Io(e)) => return Err(StoreError::Io(e)),
        Err(RunError::Invalid(msg)) => return Err(StoreError::Invalid(msg)),
    };
    match reader.check_counted(&local_manifest.header.filter_key) {
        Ok(_) => {}
        Err(RunError::Corrupt(d)) => {
            return Err(StoreError::Corrupt(format!(
                "replacement run {rname} failed block check: {d}"
            )));
        }
        Err(RunError::Io(e)) => return Err(StoreError::Io(e)),
        Err(RunError::Invalid(msg)) => return Err(StoreError::Invalid(msg)),
    }
    drop(reader);

    let unit_u64 = u64::from(local_manifest.header.unit_bytes);
    let expected_len = u64::from(expected.meta.header.units)
        .checked_mul(unit_u64)
        .ok_or_else(|| StoreError::Corrupt(format!("run {run_number} length overflows u64")))?;

    if !mark::has_mark(view_dir)? {
        mark::write_restore_guard(view_dir, local_manifest.header.position, clock.wall())?;
    } else {
        view_dir.sync()?;
    }

    let mut copy_buf = Vec::new();
    copy_run_file(
        from_dir,
        view_dir,
        run_number,
        expected_len,
        unit_u64,
        &mut copy_buf,
    )
    .map_err(|err| match err {
        CopyRunError::Missing => {
            StoreError::Corrupt(format!("replacement run {rname} vanished during copy"))
        }
        CopyRunError::BadLen => StoreError::Corrupt(format!(
            "replacement run {rname} length changed during copy"
        )),
        CopyRunError::ShortRead { unit } => StoreError::Corrupt(format!(
            "replacement run {rname} ended early at unit {unit} during copy"
        )),
        CopyRunError::Io(e) => StoreError::Io(e),
    })?;
    view_dir.sync()?;

    // Preserve a valid or absent MARKS_CLEARED counter; reset a corrupt one so
    // the repaired view passes verification and opens cleanly without re-marking.
    let marks_cleared_reset = mark::reset_corrupt_marks_cleared(view_dir, unit_bytes)?;

    // Verify the ENTIRE view (manifest, every run including the replaced one,
    // journal, and MARKS_CLEARED).
    let check_report = check::check_view_dir_inner(view_dir, clock, false)?;
    if let Some(finding) = &check_report.first_finding {
        return Err(StoreError::Corrupt(format!(
            "whole-view check failed after replacing run {run_number} (damage mark kept): \
             {finding}"
        )));
    }

    // Remove both DAMAGE.tmp and DAMAGE only after the whole view checked clean.
    mark::remove_marks(view_dir)?;

    Ok(RestoreReport {
        path: RestorePath::SingleRun,
        source_generation: gen_num,
        restored_generation: gen_num,
        position: check_report.checkpoint,
        new_epoch: local_manifest.header.journal_epoch,
        runs_restored: 1,
        marks_cleared_reset,
        check: check_report,
    })
}

/// **Path (c):** restores a stopped view from a backup taken on another replica
/// of the same partition's replica group.
///
/// Validates **all** peer restore conditions — anchor presence, `P <= commit`
/// (with the required online-peer-first order named on refusal), exact anchor
/// equality against the receiver's local log, local log reach of `P + 1`,
/// readable receiver manifest, non-zero matching cluster id, matching partition,
/// matching projection name, non-empty matching `app_version`, mutual
/// `reads_only_through_step` declaration, format version, filter key, unit and
/// block sizing, and a full uncached check of every run block in `from_dir` —
/// **before** mutating a single byte of `view_dir`. The peer's journal is never
/// copied; a fresh local journal starts in a strictly higher epoch under the
/// local view's `journal_secret`.
pub fn restore_from_peer(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    config: &DiskViewConfig,
    log: &dyn LogOracle,
) -> Result<RestoreReport, StoreError> {
    let clock = SystemClock::new();
    restore_from_peer_with_clock(view_dir, from_dir, config, log, &clock)
}

/// Path (c) with an explicit `clock` for deterministic tests.
pub fn restore_from_peer_with_clock(
    view_dir: &dyn Dir,
    from_dir: &dyn Dir,
    config: &DiskViewConfig,
    log: &dyn LogOracle,
    clock: &dyn Clock,
) -> Result<RestoreReport, StoreError> {
    config.check()?;
    let dir_unit = unit_for_dir(view_dir)?;

    // Read the peer backup's manifest and BACKUP record first (read-only).
    let Some((bk_gen, backup_manifest)) = read_highest_manifest(from_dir)? else {
        return Err(StoreError::Corrupt(
            "peer backup directory holds no manifest".into(),
        ));
    };
    let record =
        BackupRecord::read_from(from_dir, Some(backup_manifest.header.unit_bytes as usize))?;
    if let Err(reason) = record.matches_header(&backup_manifest.header) {
        return Err(StoreError::Corrupt(reason.into()));
    }
    let pos = record.position;

    // Condition 8 (part 1): peer backup MUST carry a log anchor at P.
    let Some(bk_anchor) = record.anchor else {
        return Err(StoreError::Invalid(format!(
            "the backup carries no chain hash at position {pos}; a backup without an anchor \
             repairs only the replica it was taken on and is refused for peer restore"
        )));
    };

    // Condition 4 (and peer-ahead ordering guidance): P must be committed locally.
    let commit_lsn = log.commit_position()?;
    if pos > commit_lsn {
        return Err(StoreError::Invalid(format!(
            "peer backup position {pos} is ahead of this replica's committed position \
             {commit_lsn}; to restore from a peer, {PEER_AHEAD_GUIDANCE}"
        )));
    }

    // Condition 8 (part 2): receiver's own log anchor at P must match before any change.
    match log.anchor(pos)? {
        None => {
            return Err(StoreError::Invalid(format!(
                "this replica's log does not hold the batch at position {pos} to verify the peer \
                 backup's chain hash"
            )));
        }
        Some(local_anchor) if local_anchor != bk_anchor => {
            return Err(StoreError::Invalid(format_anchor_mismatch(
                pos,
                bk_anchor,
                local_anchor,
            )));
        }
        Some(_) => {}
    }

    // Condition 5: local log must reach P + 1.
    let next_lsn = next_lsn_after(pos)?;
    if !log.reaches(next_lsn)? {
        return Err(StoreError::Invalid(format!(
            "the local log no longer reaches position {next_lsn} required to replay past peer \
             backup position {pos}"
        )));
    }

    // Read the receiver view's own manifest to verify its recorded identity and declaration.
    let local_manifest = match read_highest_manifest(view_dir) {
        Ok(Some((_, m))) => m,
        Ok(None) => {
            return Err(StoreError::Invalid(
                "cannot verify receiver's reads_only_through_step declaration because the view's \
                 manifest cannot be read (no manifest present)"
                    .into(),
            ));
        }
        Err(StoreError::Io(e)) => return Err(StoreError::Io(e)),
        Err(e) => {
            return Err(StoreError::Invalid(format!(
                "cannot verify receiver's reads_only_through_step declaration because the view's \
                 manifest cannot be read ({e})"
            )));
        }
    };
    // A configuration that sets no journal secret restores under the one
    // the view's manifest records (D603).
    let resolved;
    let config = if config.journal_secret == 0 {
        let mut own = config.clone();
        own.journal_secret = le_u64(&local_manifest.header.journal_secret, 0);
        resolved = own;
        &resolved
    } else {
        config
    };
    if local_manifest.header.journal_secret != journal_secret_bytes(config.journal_secret) {
        return Err(StoreError::Invalid(
            "configured journal_secret does not match the local view's manifest".into(),
        ));
    }

    let bk_id = &backup_manifest.identity;
    let loc_id = &local_manifest.identity;

    // Condition 1: nonzero matching cluster id and matching partition.
    if bk_id.cluster == 0 || loc_id.cluster == 0 || config.cluster == 0 {
        return Err(StoreError::Invalid(
            "peer restore refused: cluster id must be nonzero on both the backup and the view"
                .into(),
        ));
    }
    if bk_id.cluster != loc_id.cluster || bk_id.cluster != config.cluster {
        return Err(StoreError::Invalid(format!(
            "peer restore refused: cluster id differs (backup {}, view {}, config {})",
            bk_id.cluster, loc_id.cluster, config.cluster
        )));
    }
    if bk_id.partition != loc_id.partition || bk_id.partition != config.partition {
        return Err(StoreError::Invalid(format!(
            "peer restore refused: partition differs (backup {}, view {}, config {})",
            bk_id.partition, loc_id.partition, config.partition
        )));
    }

    // Condition 2: matching projection name and non-empty matching application version.
    if bk_id.name != loc_id.name || bk_id.name != config.projection {
        return Err(StoreError::Invalid(format!(
            "peer restore refused: projection name differs (backup {:?}, view {:?}, config {:?})",
            bk_id.name, loc_id.name, config.projection
        )));
    }
    if bk_id.app_version.is_empty()
        || loc_id.app_version.is_empty()
        || config.app_version.is_empty()
    {
        return Err(StoreError::Invalid(
            "peer restore refused: app_version must be non-empty on both the backup and the view"
                .into(),
        ));
    }
    if bk_id.app_version != loc_id.app_version || bk_id.app_version != config.app_version {
        return Err(StoreError::Invalid(format!(
            "peer restore refused: app_version differs (backup {:?}, view {:?}, config {:?})",
            bk_id.app_version, loc_id.app_version, config.app_version
        )));
    }

    // Condition 3: both peer backup and receiver view must declare reads_only_through_step.
    if (bk_id.declared & READS_ONLY_THROUGH_STEP_BIT) == 0 {
        return Err(StoreError::Invalid(
            "the peer backup does not declare reads_only_through_step".into(),
        ));
    }
    if (loc_id.declared & READS_ONLY_THROUGH_STEP_BIT) == 0 || !config.reads_only_through_step {
        return Err(StoreError::Invalid(
            "the view does not declare reads_only_through_step".into(),
        ));
    }

    // Condition 6: filter key, unit size, block size, and journal sizing fit locally.
    if backup_manifest.header.filter_key != local_manifest.header.filter_key
        || backup_manifest.header.filter_key != config.filter_key
    {
        return Err(StoreError::Invalid(
            "peer restore refused: filter_key differs between backup and view".into(),
        ));
    }
    validate_device_and_journal(dir_unit, &backup_manifest, config)?;

    // Verify every block of every run inside the peer backup before mutating
    // `view_dir`, and confirm the manifest/BACKUP read here matches the header
    // checked above (rejecting concurrent mutation of `from_dir`).
    match check::check_backup_full(from_dir, Some(bk_gen))? {
        BackupCheckOutcome::Damaged(bad) => {
            let reason = bad
                .first_finding
                .map_or_else(|| "unknown backup damage".to_string(), |f| f.to_string());
            return Err(StoreError::Corrupt(format!(
                "peer backup check failed before restore: {reason}"
            )));
        }
        BackupCheckOutcome::Clean {
            record: verified_rec,
            manifest: verified_mf,
            ..
        } => {
            if verified_mf.header.header_crc != backup_manifest.header.header_crc
                || verified_mf.header.body_crc != backup_manifest.header.body_crc
                || verified_rec != record
            {
                return Err(StoreError::Corrupt(
                    "peer backup manifest or BACKUP record changed during verification".into(),
                ));
            }
        }
    }

    // Condition 7: never copy the peer's journal; apply the five steps with the
    // receiver's own identity (keeping its declaration) and local journal secret.
    apply_five_step_restore(
        view_dir,
        from_dir,
        &backup_manifest,
        local_manifest.identity,
        ApplyParams {
            path: RestorePath::PeerBackup,
            config,
            clock,
        },
    )
}
