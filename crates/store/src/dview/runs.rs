//! Sorted-run backend standing behind the disk-backed view store seam.
//!
//! [`RunBack`] manages immutable sorted run files (`.run`) named atomically by
//! sequential manifest files (`MANIFEST-<generation>`). Flushes stream a frozen
//! [`Table`] through [`RunWriter`] into level 0, write `MANIFEST.tmp`, sync it,
//! rename it to `MANIFEST-<g+1>`, sync the directory, swap the active
//! [`RunVersion`], and sweep older manifests and unreferenced files.
//!
//! Opening follows O1–O4 (with O0 handled by the front before calling
//! [`Back::open`]): list the directory, validate the highest-generation
//! manifest with no fallback to older ones, verify every named run is present
//! in the listing without opening any run file, sync the directory *before*
//! removing anything, advance the monotonic run-number floor past every `.run`
//! and `.run.tmp` file seen, then remove unnamed files highest number first and
//! sync the directory again. Runs or a journal with no manifest are reported as
//! damage rather than treated as an empty view.
//!
//! When level 0 reaches `level0_runs` files, or when any lower level
//! (`1..MAX_LEVELS - 1`) exceeds its geometric target size (`level0_runs *
//! run_bytes * level_ratio^(level - 1)`), [`Back::step`] executes one merge
//! job at a time under the caller's byte budget (read plus written bytes).
//! Non-overlapping runs are promoted by updating the manifest alone (keeping
//! their delete marks and skipping level-0 runs that overlap any older level-0
//! run); overlapping runs are stream-merged into strictly disjoint output runs
//! and delete marks are dropped only when no deeper level holds any run. When
//! level 0 reaches `l0_stop` runs, [`Back::ready`] returns `false` so the next
//! commit that would freeze a table waits in [`Back::wait`].

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "simulator"))]
use std::fmt;
use std::io;
use std::mem;
use std::ops::Bound;
use std::sync::{Arc, Weak};
#[cfg(any(test, feature = "simulator"))]
use std::sync::{Condvar, Mutex, MutexGuard};

#[cfg(any(test, feature = "simulator"))]
use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::DiskViewConfig;
#[cfg(any(test, feature = "simulator"))]
use super::DiskViewStore;
use super::back::{
    Back, BackError, BackStats, BackVersion, BackupInfo, Damage, FoundBy, Identity, JournalMark,
    LogAnchor, Owed,
};
#[cfg(any(test, feature = "simulator"))]
use super::back::{ChangeIter, Entry};
use super::backup;
use super::block::check_max_entry_for_unit;
use super::cache::RunCaches;
use super::levels::{LevelPicker, LevelPolicy, MergePlan};
use super::manifest::{
    MANIFEST_TMP, MAX_LEVELS, Manifest, ManifestIdentity, ManifestRun, is_zero_manifest_name,
    journal_secret_bytes, manifest_file_name, manifest_unsynced_name, parse_manifest_name,
    parse_manifest_unsynced_name, read_manifest, write_manifest_durable,
};
use super::merge::{
    CompletedMerge, MergeError, MergeProgress, PendingMerge, remove_runs_best_effort,
};
use super::pace::StepBudget;
#[cfg(any(test, feature = "simulator"))]
use super::run::RunCheckCounts;
use super::run::{
    FinishError, FinishStep, RunConfig, RunMeta, RunWriter, parse_run_name, parse_run_tmp_name,
    run_file_name, run_tmp_name, unit_for_dir,
};
#[cfg(any(test, feature = "simulator"))]
use super::table::Change;
use super::table::Table;
#[cfg(any(test, feature = "simulator"))]
use super::under_test::BackUnderTest;
use super::version::{LazyRun, RunVersion};
use crate::util::{no_room as io_no_room, parse_number, remove_if_present};

/// Default level-0 hard stop count (`l0_stop`).
pub const DEFAULT_L0_STOP: usize = 12;

/// Subdirectory name used by the view store's journal.
const JOURNAL_DIR: &str = "journal";

/// Settings needed to open [`RunBack`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct RunBackSettings {
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub block_bytes: usize,
    pub run_bytes: u64,
    pub filter_bits: u32,
    pub filter_key: [u8; 16],
    pub journal_secret: u64,
    pub l0_stop: usize,
    pub level0_runs: usize,
    pub level_ratio: u32,
    pub step_cap_bytes: u64,
    pub write_buffer_bytes: usize,
    pub cache_bytes: u64,
    pub cache_meta_share: u8,
    pub open_files: usize,
}

impl RunBackSettings {
    pub(crate) fn from_config(config: &DiskViewConfig) -> Self {
        Self {
            max_key_bytes: config.max_key_bytes,
            max_value_bytes: config.max_value_bytes,
            block_bytes: config.block_bytes,
            run_bytes: config.run_bytes,
            filter_bits: config.filter_bits,
            filter_key: config.filter_key,
            journal_secret: config.journal_secret,
            l0_stop: config.l0_stop,
            level0_runs: config.level0_runs,
            level_ratio: config.level_ratio,
            step_cap_bytes: config.step_cap_bytes,
            write_buffer_bytes: config.step_bytes,
            cache_bytes: config.cache_bytes,
            cache_meta_share: config.cache_meta_share,
            open_files: config.open_files,
        }
    }

    fn level_policy(&self) -> LevelPolicy {
        LevelPolicy {
            level0_runs: self.level0_runs,
            level_ratio: self.level_ratio,
            run_bytes: self.run_bytes,
        }
    }

    pub(crate) fn validate_for_dir(&self, dir: &dyn Dir) -> Result<usize, StoreError> {
        if self.max_key_bytes > usize::from(u16::MAX) {
            return Err(StoreError::Invalid(format!(
                "max_key_bytes of {} exceeds maximum of {}",
                self.max_key_bytes,
                u16::MAX
            )));
        }
        if self.l0_stop == 0 {
            return Err(StoreError::Invalid(
                "l0_stop of 0 leaves no room for a level-0 run".into(),
            ));
        }
        if self.level0_runs == 0 {
            return Err(StoreError::Invalid(
                "level0_runs of 0 must be at least 1".into(),
            ));
        }
        if self.level_ratio < 2 {
            return Err(StoreError::Invalid(format!(
                "level_ratio of {} must be at least 2",
                self.level_ratio
            )));
        }
        if self.cache_meta_share > 100 {
            return Err(StoreError::Invalid(format!(
                "cache_meta_share of {} must be between 0 and 100",
                self.cache_meta_share
            )));
        }
        let dir_unit = unit_for_dir(dir)?;
        let rc = RunConfig {
            unit_bytes: dir_unit,
            block_bytes: self.block_bytes,
            run_bytes: self.run_bytes,
            filter_bits: self.filter_bits,
            filter_key: self.filter_key,
            write_buffer_bytes: self.write_buffer_bytes,
        };
        rc.validate()?;
        Ok(dir_unit)
    }
}

fn is_no_room(e: &StoreError) -> bool {
    match e {
        StoreError::Full(_) => true,
        StoreError::Io(io) => io_no_room(io),
        _ => false,
    }
}

fn open_damage(file: u64, last: Lsn) -> Damage {
    Damage {
        found_by: FoundBy::Open,
        file,
        unit: 0,
        first: Lsn(0),
        last,
        expected: 0,
        found: 0,
    }
}

pub(crate) fn is_zero_run_name(name: &str) -> bool {
    name == "00000000000000000000.run" || name == "00000000000000000000.run.tmp"
}

pub(crate) fn is_map_view_file(name: &str) -> bool {
    if name == "view.open" || name == crate::view::UNSYNCED_MARK_NAME {
        return true;
    }
    let Some(rest) = name.strip_prefix("view-") else {
        return false;
    };
    let rest = rest.strip_suffix(".tmp").unwrap_or(rest);
    let digits = rest
        .strip_suffix(".base")
        .or_else(|| rest.strip_suffix(".journal"));
    digits.and_then(parse_number).is_some()
}

fn alloc_next_run(next_run: &mut u64) -> Result<u64, StoreError> {
    let num = *next_run;
    *next_run = num
        .checked_add(1)
        .ok_or_else(|| StoreError::Full("run numbers are exhausted".into()))?;
    Ok(num)
}

enum FlushError {
    Write(StoreError),
    Finish { run: u64, err: FinishError },
}

/// Active flush converting one frozen [`Table`] into level-0 sorted runs.
struct PendingFlush {
    changes: Arc<Table>,
    first_lsn: Lsn,
    upto: Lsn,
    mark: JournalMark,
    /// Last key already pushed into `writer` (or into a finished run).
    cursor: Option<Vec<u8>>,
    /// True once every entry in `changes` has been pushed into a writer.
    exhausted: bool,
    writer: Option<RunWriter>,
    writer_finishing: bool,
    written_runs: Vec<RunMeta>,
    bytes_done: u64,
    total_bytes: u64,
}

impl PendingFlush {
    fn new(changes: Arc<Table>, first_lsn: Lsn, upto: Lsn, mark: JournalMark) -> Self {
        let total_bytes = changes.bytes().max(1);
        Self {
            changes,
            first_lsn,
            upto,
            mark,
            cursor: None,
            exhausted: false,
            writer: None,
            writer_finishing: false,
            written_runs: Vec::new(),
            bytes_done: 0,
            total_bytes,
        }
    }

    fn owed_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.bytes_done).max(1)
    }

    fn active_tmp_run(&self) -> Option<u64> {
        self.writer.as_ref().map(RunWriter::run)
    }

    fn output_run_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.written_runs.iter().map(|m| m.header.run)
    }

    fn cleanup_files(self, dir: &dyn Dir, failed_finish_run: Option<u64>) {
        if let Some(writer) = self.writer {
            let num = writer.run();
            let _ = writer.abort();
            let _ = remove_if_present(dir, &run_file_name(num));
        }
        if let Some(num) = failed_finish_run {
            let _ = remove_if_present(dir, &run_tmp_name(num));
            let _ = remove_if_present(dir, &run_file_name(num));
        }
        remove_runs_best_effort(dir, &self.written_runs);
    }

    fn reset_copy(&self) -> Self {
        Self::new(
            Arc::clone(&self.changes),
            self.first_lsn,
            self.upto,
            self.mark,
        )
    }
}

/// Disk-backed sorted-run implementation of [`Back`].
pub(crate) struct RunBack {
    dir: Arc<dyn Dir>,
    settings: RunBackSettings,
    identity: ManifestIdentity,
    manifest: Manifest,
    caches: Arc<RunCaches>,
    version: Arc<RunVersion>,
    next_run: u64,
    flush: Option<PendingFlush>,
    /// Single active incremental rewriting merge job, if any.
    merge: Option<PendingMerge>,
    picker: LevelPicker,
    /// Superseded non-empty versions that may still be held by active readers.
    old_versions: Vec<Weak<RunVersion>>,
    /// Run numbers dropped by newer manifests and awaiting unlink once unpinned.
    pending_unlinks: BTreeSet<u64>,
    stopped: bool,
    created_fresh: bool,
    installs: u64,
    merges: u64,
    moves: u64,
    work_read_bytes: u64,
    work_written_bytes: u64,
}

impl Drop for RunBack {
    fn drop(&mut self) {
        self.caches.clear_files();
    }
}

impl RunBack {
    fn run_config(&self) -> RunConfig {
        RunConfig {
            unit_bytes: self.manifest.header.unit_bytes as usize,
            block_bytes: self.manifest.header.block_bytes as usize,
            run_bytes: self.settings.run_bytes,
            filter_bits: self.settings.filter_bits,
            filter_key: self.manifest.header.filter_key,
            write_buffer_bytes: self.settings.write_buffer_bytes,
        }
    }

    fn compute_owed(&self) -> u64 {
        let mut owed = 0u64;
        if let Some(flush) = &self.flush {
            owed = owed.saturating_add(flush.owed_bytes());
        }
        if let Some(merge) = &self.merge {
            owed = owed.saturating_add(merge.owed_bytes());
        } else {
            let unit = u64::from(self.manifest.header.unit_bytes);
            owed = owed.saturating_add(self.picker.estimate_owed(self.version.levels(), unit));
        }
        owed
    }

    fn refuse_stopped(&self) -> Result<(), BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        Ok(())
    }

    fn l0_count(&self) -> usize {
        self.version.l0_count()
    }

    /// Writes `MANIFEST.tmp`, syncs it, renames to `MANIFEST-<gen>`, syncs the
    /// directory, swaps `self.version`, and sweeps older manifests and orphan files.
    fn commit_manifest(
        &mut self,
        mut new_manifest: Manifest,
        created_runs: &[RunMeta],
    ) -> Result<(), BackError> {
        let encoded = match new_manifest.encode() {
            Ok(bytes) => bytes,
            Err(e) => {
                remove_runs_best_effort(&*self.dir, created_runs);
                if !is_no_room(&e) {
                    self.stopped = true;
                }
                return Err(BackError::Store(e));
            }
        };
        let existed = match self.dir.exists(MANIFEST_TMP) {
            Ok(b) => b,
            Err(e) => {
                remove_runs_best_effort(&*self.dir, created_runs);
                let se = StoreError::Io(e);
                if !is_no_room(&se) {
                    self.stopped = true;
                }
                return Err(BackError::Store(se));
            }
        };
        if existed && let Err(e) = remove_if_present(&*self.dir, MANIFEST_TMP) {
            remove_runs_best_effort(&*self.dir, created_runs);
            let se = StoreError::Io(e);
            if !is_no_room(&se) {
                self.stopped = true;
            }
            return Err(BackError::Store(se));
        }
        let mut file = match self.dir.create(MANIFEST_TMP) {
            Ok(f) => f,
            Err(e) => {
                remove_runs_best_effort(&*self.dir, created_runs);
                let se = StoreError::Io(e);
                if !is_no_room(&se) {
                    self.stopped = true;
                }
                return Err(BackError::Store(se));
            }
        };
        if let Err(e) = file.write_at(0, &encoded) {
            drop(file);
            let _ = remove_if_present(&*self.dir, MANIFEST_TMP);
            remove_runs_best_effort(&*self.dir, created_runs);
            let se = StoreError::Io(e);
            if !is_no_room(&se) {
                self.stopped = true;
            }
            return Err(BackError::Store(se));
        }
        if let Err(e) = file.sync() {
            drop(file);
            let _ = remove_if_present(&*self.dir, MANIFEST_TMP);
            remove_runs_best_effort(&*self.dir, created_runs);
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        drop(file);

        let mark_name = manifest_unsynced_name(new_manifest.header.generation);
        let mark_exists = match self.dir.exists(&mark_name) {
            Ok(b) => b,
            Err(e) => {
                let _ = remove_if_present(&*self.dir, MANIFEST_TMP);
                remove_runs_best_effort(&*self.dir, created_runs);
                let se = StoreError::Io(e);
                if !is_no_room(&se) {
                    self.stopped = true;
                }
                return Err(BackError::Store(se));
            }
        };
        if !mark_exists {
            match self.dir.create(&mark_name) {
                Ok(mark_file) => drop(mark_file),
                Err(e) => {
                    let _ = remove_if_present(&*self.dir, MANIFEST_TMP);
                    remove_runs_best_effort(&*self.dir, created_runs);
                    let se = StoreError::Io(e);
                    if !is_no_room(&se) {
                        self.stopped = true;
                    }
                    return Err(BackError::Store(se));
                }
            }
        }

        let final_name = manifest_file_name(new_manifest.header.generation);
        // From rename onward, the new manifest may survive a crash: never remove
        // `created_runs`, `mark_name`, or the previous manifest on failure.
        if let Err(e) = self.dir.rename(MANIFEST_TMP, &final_name) {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        if let Err(e) = self.dir.sync() {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        // The new manifest's name is durable; remove its doubt mark and sync so
        // a crash does not bring the mark back.
        if let Err(e) = remove_if_present(&*self.dir, &mark_name) {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        if let Err(e) = self.dir.sync() {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }

        let new_run_set: BTreeSet<u64> = new_manifest
            .runs
            .iter()
            .map(|r| r.meta.header.run)
            .collect();
        for run in &self.manifest.runs {
            let id = run.meta.header.run;
            if !new_run_set.contains(&id) {
                self.pending_unlinks.insert(id);
            }
        }

        let new_version =
            RunVersion::from_manifest(&self.dir, &new_manifest, &self.caches, Some(&self.version));
        let old_version = mem::replace(&mut self.version, new_version);
        if !old_version.is_empty() {
            self.old_versions.push(Arc::downgrade(&old_version));
        }
        drop(old_version);
        self.manifest = new_manifest;

        self.sweep_after_manifest()
    }

    /// Sweeps `MANIFEST.tmp`, older manifests, orphan `.run.tmp` files, any
    /// zero-numbered manifest/run files, and any `.run` file neither named by
    /// the current manifest, pinned by a live superseded [`RunVersion`], nor
    /// belonging to an active paused flush or merge job.
    fn sweep_after_manifest(&mut self) -> Result<(), BackError> {
        let names = match self.dir.list() {
            Ok(n) => n,
            Err(e) => {
                self.stopped = true;
                return Err(BackError::Store(StoreError::Io(e)));
            }
        };
        let mut keep = self.live_run_set();
        let (in_progress_final, in_progress_tmp) = self.in_progress_files();
        keep.extend(in_progress_final);
        let current_gen = self.manifest.header.generation;
        let mut old_manifests = Vec::new();
        let mut stale_marks = Vec::new();
        let mut orphan_runs = Vec::new();
        let mut orphan_tmps = Vec::new();
        let mut zero_names = Vec::new();
        let mut has_manifest_tmp = false;
        for name in names {
            if name == MANIFEST_TMP {
                has_manifest_tmp = true;
            } else if is_zero_manifest_name(&name) || is_zero_run_name(&name) {
                zero_names.push(name);
            } else if let Some(g) = parse_manifest_name(&name)
                && g != current_gen
            {
                old_manifests.push(g);
            } else if let Some(g) = parse_manifest_unsynced_name(&name)
                && g != current_gen
            {
                stale_marks.push(g);
            } else if let Some(r) = parse_run_name(&name)
                && !keep.contains(&r)
            {
                orphan_runs.push(r);
            } else if let Some(r) = parse_run_tmp_name(&name)
                && !in_progress_tmp.contains(&r)
            {
                orphan_tmps.push(r);
            }
        }
        old_manifests.sort_unstable();
        stale_marks.sort_unstable();
        orphan_runs.sort_unstable();
        orphan_tmps.sort_unstable();
        zero_names.sort();

        let mut removed = false;
        if has_manifest_tmp {
            self.remove_or_stop(MANIFEST_TMP)?;
            removed = true;
        }
        for g in old_manifests.into_iter().rev() {
            self.remove_or_stop(&manifest_file_name(g))?;
            removed = true;
        }
        for g in stale_marks.into_iter().rev() {
            self.remove_or_stop(&manifest_unsynced_name(g))?;
            removed = true;
        }
        for r in orphan_runs.into_iter().rev() {
            self.caches.evict_run(r);
            self.remove_or_stop(&run_file_name(r))?;
            self.pending_unlinks.remove(&r);
            removed = true;
        }
        // Any remaining unpinned ID was already absent from `dir.list()`.
        let caches = &self.caches;
        self.pending_unlinks.retain(|r| {
            if keep.contains(r) {
                true
            } else {
                caches.evict_run(*r);
                false
            }
        });
        for r in orphan_tmps.into_iter().rev() {
            self.remove_or_stop(&run_tmp_name(r))?;
            removed = true;
        }
        for name in zero_names {
            self.remove_or_stop(&name)?;
            removed = true;
        }
        if removed && let Err(e) = self.dir.sync() {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        Ok(())
    }

    fn remove_or_stop(&mut self, name: &str) -> Result<(), BackError> {
        if let Err(e) = remove_if_present(&*self.dir, name) {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        Ok(())
    }

    /// Set of run numbers that must stay on disk right now: current manifest
    /// runs plus every run held by any still-alive superseded [`RunVersion`].
    ///
    /// Upgrades each weak pointer and prunes dead entries in the same pass so
    /// a version dropped concurrently cannot be both kept in `keep` and
    /// forgotten before its runs are unlinked.
    fn live_run_set(&mut self) -> BTreeSet<u64> {
        let mut keep: BTreeSet<u64> = self
            .manifest
            .runs
            .iter()
            .map(|r| r.meta.header.run)
            .collect();
        self.old_versions.retain(|weak| {
            if let Some(version) = weak.upgrade() {
                keep.extend(version.run_ids());
                true
            } else {
                false
            }
        });
        keep
    }

    /// Returns `(final_runs, tmp_runs)` currently owned by any active paused
    /// flush or merge job so an interleaved manifest sweep never deletes them.
    fn in_progress_files(&self) -> (BTreeSet<u64>, BTreeSet<u64>) {
        let mut final_runs = BTreeSet::new();
        let mut tmp_runs = BTreeSet::new();
        if let Some(flush) = &self.flush {
            final_runs.extend(flush.output_run_ids());
            if let Some(num) = flush.active_tmp_run() {
                tmp_runs.insert(num);
            }
        }
        if let Some(merge) = &self.merge {
            final_runs.extend(merge.output_run_ids());
            if let Some(num) = merge.active_tmp_run() {
                tmp_runs.insert(num);
            }
        }
        (final_runs, tmp_runs)
    }

    /// Advances the active flush under `budget`, returning `Ok(true)` once its
    /// manifest is durable and `Ok(false)` if paused awaiting more budget.
    fn step_flush(&mut self, budget: &mut StepBudget) -> Result<bool, BackError> {
        let Some(mut flush) = self.flush.take() else {
            return Ok(false);
        };
        if budget.budget() == 0 {
            self.flush = Some(flush);
            return Ok(false);
        }
        let changes = Arc::clone(&flush.changes);
        let run_cfg = self.run_config();
        let unit = run_cfg.unit_bytes as u64;
        let write_buf_target = run_cfg.write_buffer_bytes as u64;

        let res: Result<bool, FlushError> = (|| {
            loop {
                if flush.writer_finishing {
                    let Some(mut w) = flush.writer.take() else {
                        flush.writer_finishing = false;
                        continue;
                    };
                    match w.step_finish(budget.remaining(), budget.allow_oversized()) {
                        Ok(FinishStep::Paused(written)) => {
                            budget.add_written(written);
                            flush.bytes_done = flush.bytes_done.saturating_add(written);
                            self.work_written_bytes =
                                self.work_written_bytes.saturating_add(written);
                            flush.writer = Some(w);
                            return Ok(true);
                        }
                        Ok(FinishStep::Done { meta, written }) => {
                            budget.add_written(written);
                            flush.bytes_done = flush.bytes_done.saturating_add(written);
                            self.work_written_bytes =
                                self.work_written_bytes.saturating_add(written);
                            flush.written_runs.push(meta);
                            flush.writer_finishing = false;
                            continue;
                        }
                        Err(err) => {
                            let run = w.run();
                            drop(w);
                            return Err(FlushError::Finish { run, err });
                        }
                    }
                }

                if let Some(w) = flush.writer.as_mut() {
                    let pending = w.pending_write_bytes();
                    if pending > 0 && (pending >= write_buf_target || pending > budget.remaining())
                    {
                        if budget.remaining() < unit {
                            if !budget.allow_oversized() {
                                return Ok(true);
                            }
                            let written = w.flush_chunked(unit).map_err(FlushError::Write)?;
                            budget.add_written(written);
                            flush.bytes_done = flush.bytes_done.saturating_add(written);
                            self.work_written_bytes =
                                self.work_written_bytes.saturating_add(written);
                            return Ok(true);
                        }
                        let limit = pending.min(budget.remaining());
                        let written = w.flush_chunked(limit).map_err(FlushError::Write)?;
                        budget.add_written(written);
                        flush.bytes_done = flush.bytes_done.saturating_add(written);
                        self.work_written_bytes = self.work_written_bytes.saturating_add(written);
                        if w.pending_write_bytes() > 0 {
                            return Ok(true);
                        }
                    }
                }

                if flush.exhausted {
                    if let Some(w) = flush.writer.as_mut() {
                        if let Err(err) = w.start_finish() {
                            let run = w.run();
                            return Err(FlushError::Finish { run, err });
                        }
                        flush.writer_finishing = true;
                        continue;
                    }
                    return Ok(false);
                }

                // Do not create an empty `.run.tmp` until at least one unit fits in budget.
                if flush.writer.is_none() && changes.bytes() > 0 && !budget.can_afford(unit) {
                    return Ok(true);
                }

                let from = match flush.cursor.as_deref() {
                    Some(k) => Bound::Excluded(k),
                    None => Bound::Unbounded,
                };
                let mut last_pushed: Option<&[u8]> = None;
                let mut broke_early = false;
                for (key, change) in changes.range(from) {
                    let val_ref = change.value();
                    let val_len = val_ref.map(<[u8]>::len);
                    if let Some(w) = flush.writer.as_mut()
                        && !w.has_room_for(key.len(), val_len)
                    {
                        if let Err(err) = w.start_finish() {
                            let run = w.run();
                            return Err(FlushError::Finish { run, err });
                        }
                        flush.writer_finishing = true;
                        broke_early = true;
                        break;
                    }
                    if flush.writer.is_none() {
                        let run_num =
                            alloc_next_run(&mut self.next_run).map_err(FlushError::Write)?;
                        let w = RunWriter::create(
                            Arc::clone(&self.dir),
                            run_num,
                            flush.first_lsn,
                            flush.upto,
                            run_cfg,
                        )
                        .map_err(FlushError::Write)?;
                        flush.writer = Some(w);
                    }
                    if let Some(w) = flush.writer.as_mut() {
                        w.push_deferred(key, val_ref).map_err(FlushError::Write)?;
                        last_pushed = Some(key);
                        let pending = w.pending_write_bytes();
                        if pending >= write_buf_target || pending > budget.remaining() {
                            broke_early = true;
                            break;
                        }
                    }
                }
                if broke_early {
                    if let Some(k) = last_pushed {
                        flush.cursor = Some(k.to_vec());
                    }
                } else {
                    flush.exhausted = true;
                }
            }
        })();

        let paused = match res {
            Ok(paused) => paused,
            Err(FlushError::Write(err)) => {
                let retry = (!self.stopped && is_no_room(&err)).then(|| flush.reset_copy());
                flush.cleanup_files(&*self.dir, None);
                if let Some(fresh) = retry {
                    self.flush = Some(fresh);
                } else {
                    self.stopped = true;
                }
                return Err(BackError::Store(err));
            }
            Err(FlushError::Finish { run, err }) => {
                if err.sync_or_rename || !is_no_room(&err.error) {
                    self.stopped = true;
                }
                let retry = (!self.stopped && is_no_room(&err.error)).then(|| flush.reset_copy());
                flush.cleanup_files(&*self.dir, Some(run));
                if let Some(fresh) = retry {
                    self.flush = Some(fresh);
                }
                return Err(BackError::Store(err.error));
            }
        };

        if paused {
            self.flush = Some(flush);
            return Ok(false);
        }

        // All entries are written and synced; publish them atomically via the manifest.
        let generation = match self.manifest.header.generation.checked_add(1) {
            Some(g) => g,
            None => {
                let retry = flush.reset_copy();
                flush.cleanup_files(&*self.dir, None);
                self.flush = Some(retry);
                return Err(StoreError::Full("manifest generations are exhausted".into()).into());
            }
        };
        let mut new_manifest = self.manifest.clone();
        new_manifest.header.generation = generation;
        new_manifest.header.position = flush.upto;
        new_manifest.header.journal_epoch = flush.mark.epoch;
        new_manifest.header.journal_seq = flush.mark.seq;
        new_manifest.header.next_run = self.next_run;
        new_manifest.identity = self.identity.clone();
        for meta in &flush.written_runs {
            new_manifest.runs.push(ManifestRun {
                level: 0,
                meta: meta.clone(),
            });
        }
        new_manifest.canonical_sort_runs();

        match self.commit_manifest(new_manifest, &flush.written_runs) {
            Ok(()) => {
                self.installs += 1;
                Ok(true)
            }
            Err(BackError::Store(e)) if is_no_room(&e) && !self.stopped => {
                self.flush = Some(flush.reset_copy());
                Err(BackError::Store(e))
            }
            Err(e) => Err(e),
        }
    }

    /// Promotes a single non-overlapping run from `source` to `target` by
    /// writing a new manifest with zero bytes rewritten and delete marks kept.
    fn commit_move(
        &mut self,
        source: u8,
        target: u8,
        run: &LazyRun,
        cursor_key: Option<Vec<u8>>,
    ) -> Result<(), BackError> {
        let generation = self
            .manifest
            .header
            .generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Full("manifest generations are exhausted".into()))?;
        let mut new_manifest = self.manifest.clone();
        new_manifest.header.generation = generation;
        new_manifest.header.next_run = self.next_run;
        new_manifest.identity = self.identity.clone();
        let target_id = run.run();
        let Some(entry) = new_manifest
            .runs
            .iter_mut()
            .find(|r| r.meta.header.run == target_id && r.level == source)
        else {
            self.stopped = true;
            return Err(StoreError::Invalid(format!(
                "run {target_id} at level {source} vanished before manifest move"
            ))
            .into());
        };
        entry.level = target;
        new_manifest.canonical_sort_runs();
        // Pass an empty `created_runs` slice so an existing durable run file is
        // never unlinked if writing `MANIFEST.tmp` fails on a full disk.
        self.commit_manifest(new_manifest, &[])?;
        self.moves += 1;
        self.picker.advance_cursor(source, cursor_key);
        Ok(())
    }

    /// Publishes a completed rewriting merge against the current manifest,
    /// keeping any newer level-0 runs flushed while this merge was paused.
    fn commit_completed_merge(&mut self, completed: CompletedMerge) -> Result<(), BackError> {
        let generation = match self.manifest.header.generation.checked_add(1) {
            Some(g) => g,
            None => {
                remove_runs_best_effort(&*self.dir, &completed.outputs);
                return Err(StoreError::Full("manifest generations are exhausted".into()).into());
            }
        };
        let mut new_manifest = self.manifest.clone();
        new_manifest.header.generation = generation;
        new_manifest.header.next_run = self.next_run;
        new_manifest.identity = self.identity.clone();
        new_manifest
            .runs
            .retain(|r| !completed.input_ids.contains(&r.meta.header.run));
        for meta in &completed.outputs {
            new_manifest.runs.push(ManifestRun {
                level: completed.target,
                meta: meta.clone(),
            });
        }
        new_manifest.canonical_sort_runs();
        self.commit_manifest(new_manifest, &completed.outputs)?;
        self.merges += 1;
        self.picker
            .advance_cursor(completed.source, completed.cursor_key);
        Ok(())
    }

    /// Advances the single active rewriting merge under `budget`, returning
    /// `Ok(true)` once its manifest is durable and `Ok(false)` if paused.
    fn step_merge(&mut self, budget: &mut StepBudget) -> Result<bool, BackError> {
        let Some(mut merge) = self.merge.take() else {
            return Ok(false);
        };
        let before_read = budget.read();
        let before_written = budget.written();
        let dir = &self.dir;
        let next_run = &mut self.next_run;
        let mut alloc = || alloc_next_run(next_run);
        let outcome = merge.step(dir, budget, &mut alloc);
        self.work_read_bytes = self
            .work_read_bytes
            .saturating_add(budget.read().saturating_sub(before_read));
        self.work_written_bytes = self
            .work_written_bytes
            .saturating_add(budget.written().saturating_sub(before_written));

        match outcome {
            Ok(MergeProgress::Paused) => {
                self.merge = Some(merge);
                Ok(false)
            }
            Ok(MergeProgress::ReadyToCommit(completed)) => {
                drop(merge);
                self.commit_completed_merge(completed)?;
                Ok(true)
            }
            Err(MergeError::Read(err)) => {
                merge.cleanup_files(&*self.dir, None);
                if matches!(err, BackError::Store(StoreError::Invalid(_))) {
                    self.stopped = true;
                }
                Err(err)
            }
            Err(MergeError::Write(err)) => {
                merge.cleanup_files(&*self.dir, None);
                if !is_no_room(&err) {
                    self.stopped = true;
                }
                Err(BackError::Store(err))
            }
            Err(MergeError::Finish { run, err }) => {
                if err.sync_or_rename || !is_no_room(&err.error) {
                    self.stopped = true;
                }
                merge.cleanup_files(&*self.dir, Some(run));
                Err(BackError::Store(err.error))
            }
        }
    }

    /// Flushes only the pending table to completion (used by test fault hooks
    /// simulating a failed sync whose table reached the disk).
    #[cfg(any(test, feature = "simulator"))]
    fn finish_flush_only(&mut self) -> Result<(), BackError> {
        let mut ctx = StepBudget::uncapped();
        while self.flush.is_some() {
            let _ = self.step_flush(&mut ctx)?;
        }
        Ok(())
    }
}

impl Back for RunBack {
    type Settings = RunBackSettings;

    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &RunBackSettings,
    ) -> Result<Self, BackError> {
        let dir_unit = settings.validate_for_dir(&*dir)?;
        let requested_id = ManifestIdentity::from_identity(identity);
        // Validate identity length before creating any file.
        requested_id.encoded_len()?;

        // O1: list directory.
        let names = dir.list()?;
        let mut manifests = Vec::new();
        let mut unsynced_manifests = BTreeSet::new();
        let mut zero_manifest = false;
        let mut has_manifest_tmp = false;
        let mut runs = BTreeSet::new();
        let mut run_tmps = Vec::new();
        let mut zero_run = false;
        let mut zero_names = Vec::new();
        let mut has_map_view = false;

        for name in &names {
            if name == MANIFEST_TMP {
                has_manifest_tmp = true;
            } else if is_zero_manifest_name(name) {
                zero_manifest = true;
                zero_names.push(name.clone());
            } else if let Some(g) = parse_manifest_name(name) {
                manifests.push(g);
            } else if let Some(g) = parse_manifest_unsynced_name(name) {
                unsynced_manifests.insert(g);
            } else if is_zero_run_name(name) {
                zero_run = true;
                zero_names.push(name.clone());
            } else if let Some(r) = parse_run_name(name) {
                runs.insert(r);
            } else if let Some(r) = parse_run_tmp_name(name) {
                run_tmps.push(r);
            } else if is_map_view_file(name) {
                has_map_view = true;
            }
        }

        // O2: read the highest-generation manifest only; never fall back to an older one.
        manifests.sort_unstable();
        let Some(&highest) = manifests.last() else {
            if has_map_view
                && runs.is_empty()
                && run_tmps.is_empty()
                && !zero_manifest
                && !zero_run
                && unsynced_manifests.is_empty()
            {
                return Err(StoreError::Invalid(
                    "directory holds a map view (FileViewStore), not a disk-backed view".into(),
                )
                .into());
            }
            if zero_manifest {
                return Err(BackError::Damage(open_damage(0, Lsn(0))));
            }
            if !runs.is_empty() || !run_tmps.is_empty() || zero_run {
                let file = runs
                    .iter()
                    .next_back()
                    .copied()
                    .or_else(|| run_tmps.iter().copied().max())
                    .unwrap_or(0);
                return Err(BackError::Damage(open_damage(file, Lsn(0))));
            }
            // Refuse directories that cannot probe `journal/` without creating it so
            // `MANIFEST-1` is never written alongside an undetected journal.
            if dir.open_subdir(JOURNAL_DIR)?.is_some() {
                // A journal with no manifest is damage, never an empty view.
                return Err(BackError::Damage(open_damage(0, Lsn(0))));
            }
            check_max_entry_for_unit(settings.max_key_bytes, settings.max_value_bytes, dir_unit)?;

            let mut manifest = Manifest::initial(
                dir_unit as u32,
                settings.block_bytes as u32,
                settings.filter_key,
                journal_secret_bytes(settings.journal_secret),
                requested_id.clone(),
            );
            let encoded = manifest.encode()?;
            if has_manifest_tmp {
                dir.sync()?;
                remove_if_present(&*dir, MANIFEST_TMP)?;
            }
            write_manifest_durable(&*dir, 1, &encoded)?;
            unsynced_manifests.remove(&1);
            if !unsynced_manifests.is_empty() {
                for g in unsynced_manifests.into_iter().rev() {
                    remove_if_present(&*dir, &manifest_unsynced_name(g))?;
                }
                dir.sync()?;
            }
            let caches = Arc::new(RunCaches::new(
                settings.cache_bytes,
                settings.cache_meta_share,
                settings.open_files,
            ));
            let version = RunVersion::from_manifest(&dir, &manifest, &caches, None);
            return Ok(Self {
                dir,
                settings: *settings,
                identity: requested_id,
                manifest,
                caches,
                version,
                next_run: 1,
                flush: None,
                merge: None,
                picker: LevelPicker::new(settings.level_policy(), settings.l0_stop),
                old_versions: Vec::new(),
                pending_unlinks: BTreeSet::new(),
                stopped: false,
                created_fresh: true,
                installs: 0,
                merges: 0,
                moves: 0,
                work_read_bytes: 0,
                work_written_bytes: 0,
            });
        };
        let manifest = read_manifest(&*dir, highest, FoundBy::Open)?;

        let manifest_unit = manifest.header.unit_bytes as usize;
        if dir_unit > manifest_unit {
            return Err(StoreError::Invalid(format!(
                "device write unit {dir_unit} exceeds manifest unit size {manifest_unit}"
            ))
            .into());
        }
        check_max_entry_for_unit(
            settings.max_key_bytes,
            settings.max_value_bytes,
            manifest_unit,
        )?;
        if !manifest.identity.matches(&requested_id) {
            return Err(StoreError::Invalid(format!(
                "the store was made as {:?} and is opened as {:?}",
                manifest.identity, requested_id
            ))
            .into());
        }
        if manifest.header.journal_secret != journal_secret_bytes(settings.journal_secret) {
            return Err(StoreError::Invalid(
                "the store was made with another journal secret".into(),
            )
            .into());
        }
        if manifest.header.filter_key != settings.filter_key {
            return Err(
                StoreError::Invalid("the store was made with another filter key".into()).into(),
            );
        }
        if settings.run_bytes < u64::from(manifest.header.block_bytes) {
            return Err(StoreError::Invalid(format!(
                "run_bytes {} is smaller than manifest block_bytes {}",
                settings.run_bytes, manifest.header.block_bytes
            ))
            .into());
        }
        if settings.write_buffer_bytes < manifest_unit {
            return Err(StoreError::Invalid(format!(
                "step_bytes {} is smaller than manifest unit_bytes {manifest_unit}",
                settings.write_buffer_bytes
            ))
            .into());
        }
        if manifest.header.journal_seq > 0 && dir.open_subdir(JOURNAL_DIR)?.is_none() {
            return Err(BackError::Damage(open_damage(
                highest,
                manifest.header.position,
            )));
        }

        // O3: check every named run exists in the listing without opening any run file.
        let mut named_runs = BTreeSet::new();
        for entry in &manifest.runs {
            let num = entry.meta.header.run;
            if !runs.contains(&num) {
                return Err(BackError::Damage(Damage {
                    found_by: FoundBy::Open,
                    file: num,
                    unit: 0,
                    first: entry.meta.header.first_lsn,
                    last: entry.meta.header.last_lsn,
                    expected: 0,
                    found: 0,
                }));
            }
            named_runs.insert(num);
        }

        // O4: make the newest manifest's name durable BEFORE removing anything.
        // If its `.unsynced` doubt mark is still present, an earlier directory
        // sync may have failed and left the entry only in cache, where a plain
        // `dir.sync()` would not persist it: re-write and rename from a fresh
        // temporary file, sync the directory, and clear the mark first.
        if unsynced_manifests.contains(&highest) {
            let mut reseal = manifest.clone();
            let encoded = reseal.encode()?;
            write_manifest_durable(&*dir, highest, &encoded)?;
            unsynced_manifests.remove(&highest);
            has_manifest_tmp = false;
        } else {
            dir.sync()?;
        }
        let mut next_run = manifest.header.next_run.max(1);
        for num in runs.iter().copied().chain(run_tmps.iter().copied()) {
            let after = num
                .checked_add(1)
                .ok_or_else(|| StoreError::Full("run numbers are exhausted".into()))?;
            if after > next_run {
                next_run = after;
            }
        }

        let mut orphan_runs: Vec<u64> = runs
            .into_iter()
            .filter(|r| !named_runs.contains(r))
            .collect();
        orphan_runs.sort_unstable();
        run_tmps.sort_unstable();
        zero_names.sort();

        let mut removed = false;
        if has_manifest_tmp {
            remove_if_present(&*dir, MANIFEST_TMP)?;
            removed = true;
        }
        for &g in manifests.iter().rev() {
            if g != highest {
                remove_if_present(&*dir, &manifest_file_name(g))?;
                removed = true;
            }
        }
        for g in unsynced_manifests.into_iter().rev() {
            remove_if_present(&*dir, &manifest_unsynced_name(g))?;
            removed = true;
        }
        for r in orphan_runs.into_iter().rev() {
            remove_if_present(&*dir, &run_file_name(r))?;
            removed = true;
        }
        for r in run_tmps.into_iter().rev() {
            remove_if_present(&*dir, &run_tmp_name(r))?;
            removed = true;
        }
        for name in zero_names {
            remove_if_present(&*dir, &name)?;
            removed = true;
        }
        if removed {
            dir.sync()?;
        }

        let mut stored_identity = manifest.identity.clone();
        stored_identity.declared = requested_id.declared;
        let caches = Arc::new(RunCaches::new(
            settings.cache_bytes,
            settings.cache_meta_share,
            settings.open_files,
        ));
        let version = RunVersion::from_manifest(&dir, &manifest, &caches, None);
        Ok(Self {
            dir,
            settings: *settings,
            identity: stored_identity,
            manifest,
            caches,
            version,
            next_run,
            flush: None,
            merge: None,
            picker: LevelPicker::new(settings.level_policy(), settings.l0_stop),
            old_versions: Vec::new(),
            pending_unlinks: BTreeSet::new(),
            stopped: false,
            created_fresh: false,
            installs: 0,
            merges: 0,
            moves: 0,
            work_read_bytes: 0,
            work_written_bytes: 0,
        })
    }

    fn position(&self) -> (Lsn, JournalMark) {
        (
            self.manifest.header.position,
            self.manifest.header.journal_mark(),
        )
    }

    fn install(
        &mut self,
        changes: Arc<Table>,
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<(), BackError> {
        self.refuse_stopped()?;
        if self.flush.is_some() {
            return Err(StoreError::Invalid(
                "the sorted-run store was handed a set of changes while it owes the one before"
                    .into(),
            )
            .into());
        }
        if self.l0_count() >= self.settings.l0_stop {
            return Err(StoreError::Invalid(format!(
                "level 0 holds {} runs, at the stop bound of {}",
                self.l0_count(),
                self.settings.l0_stop
            ))
            .into());
        }
        let cur_mark = self.manifest.header.journal_mark();
        if mark.epoch != cur_mark.epoch {
            return Err(StoreError::Invalid(format!(
                "the sorted-run store was handed changes of epoch {} and is in epoch {}",
                mark.epoch, cur_mark.epoch
            ))
            .into());
        }
        if upto < self.manifest.header.position || mark.seq < cur_mark.seq {
            return Err(StoreError::Invalid(
                "the sorted-run store was handed a position behind its durable manifest".into(),
            )
            .into());
        }
        self.flush = Some(PendingFlush::new(
            changes,
            self.manifest.header.position,
            upto,
            mark,
        ));
        Ok(())
    }

    fn step(&mut self, budget: u64) -> Result<Owed, BackError> {
        self.refuse_stopped()?;
        self.reap()?;
        let mut ctx = StepBudget::new(budget, self.settings.step_cap_bytes);

        if ctx.budget() > 0 {
            loop {
                if self.flush.is_some() {
                    if !self.step_flush(&mut ctx)? {
                        break;
                    }
                    continue;
                }
                if self.merge.is_some() {
                    if !self.step_merge(&mut ctx)? {
                        break;
                    }
                    continue;
                }
                let Some(plan) = self.picker.pick(self.version.levels(), false) else {
                    break;
                };
                match plan {
                    MergePlan::Move {
                        source,
                        target,
                        run,
                        cursor_key,
                    } => {
                        if ctx.spent() > 0 && ctx.remaining() == 0 {
                            break;
                        }
                        self.commit_move(source, target, &run, cursor_key)?;
                        // At most one manifest-only promotion per non-blocking step.
                        break;
                    }
                    MergePlan::Rewrite {
                        source,
                        upper,
                        lower,
                        drop_deletes,
                        cursor_key,
                    } => {
                        if ctx.remaining() == 0 && !ctx.allow_oversized() {
                            break;
                        }
                        self.merge = Some(PendingMerge::new(
                            source,
                            upper,
                            lower,
                            drop_deletes,
                            cursor_key,
                            self.run_config(),
                        ));
                    }
                }
            }
        }

        Ok(Owed {
            bytes: self.compute_owed(),
            spent: ctx.spent(),
        })
    }

    fn ready(&self) -> bool {
        !self.stopped
            && self.flush.is_none()
            && self.l0_count() < self.settings.l0_stop
            && !self
                .picker
                .has_lower_over_hard(self.version.levels(), self.settings.l0_stop)
    }

    fn wait(&mut self) -> Result<(), BackError> {
        self.refuse_stopped()?;
        self.reap()?;
        let mut ctx = StepBudget::uncapped();
        while self.flush.is_some() {
            let _ = self.step_flush(&mut ctx)?;
        }
        while self.merge.is_some() {
            let _ = self.step_merge(&mut ctx)?;
        }
        while self.l0_count() >= self.settings.l0_stop
            || self
                .picker
                .has_lower_over_hard(self.version.levels(), self.settings.l0_stop)
        {
            if self.merge.is_some() {
                // Keep strictly one merge job at a time: finish the active one first.
                while self.merge.is_some() {
                    let _ = self.step_merge(&mut ctx)?;
                }
                continue;
            }
            let plan = self
                .picker
                .pick_over_hard(self.version.levels(), self.settings.l0_stop)
                .or_else(|| self.picker.pick(self.version.levels(), true));
            let Some(plan) = plan else {
                break;
            };
            match plan {
                MergePlan::Move {
                    source,
                    target,
                    run,
                    cursor_key,
                } => {
                    self.commit_move(source, target, &run, cursor_key)?;
                }
                MergePlan::Rewrite {
                    source,
                    upper,
                    lower,
                    drop_deletes,
                    cursor_key,
                } => {
                    self.merge = Some(PendingMerge::new(
                        source,
                        upper,
                        lower,
                        drop_deletes,
                        cursor_key,
                        self.run_config(),
                    ));
                    while self.merge.is_some() {
                        let _ = self.step_merge(&mut ctx)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn version(&self) -> Arc<dyn BackVersion> {
        Arc::clone(&self.version) as Arc<dyn BackVersion>
    }

    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError> {
        backup::copy_backup_dir(&*self.dir, to, &self.manifest, 0, anchor)
    }

    fn backup_linked(
        &self,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        backup::link_backup(&*self.dir, &self.manifest, replica, anchor)
    }

    fn backup_copy(
        &self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        backup::copy_backup_dir(&*self.dir, to, &self.manifest, replica, anchor)
    }

    fn manifest_generation(&self) -> Option<u64> {
        Some(self.manifest.header.generation)
    }

    fn stats(&self) -> BackStats {
        let unit = u64::from(self.manifest.header.unit_bytes);
        let mut entries = 0u64;
        let mut bytes = 0u64;
        let mut level_runs = [0u64; MAX_LEVELS as usize];
        let mut level_bytes = [0u64; MAX_LEVELS as usize];
        for run in &self.manifest.runs {
            let run_bytes = u64::from(run.meta.header.units).saturating_mul(unit);
            entries = entries.saturating_add(run.meta.header.entries);
            bytes = bytes.saturating_add(run_bytes);
            let lvl = usize::from(run.level);
            if lvl < level_runs.len() {
                level_runs[lvl] = level_runs[lvl].saturating_add(1);
                level_bytes[lvl] = level_bytes[lvl].saturating_add(run_bytes);
            }
        }
        let cs = self.caches.stats();
        BackStats {
            entries,
            bytes,
            installs: self.installs,
            level_runs,
            level_bytes,
            merges: self.merges,
            moves: self.moves,
            work_read_bytes: self.work_read_bytes,
            work_written_bytes: self.work_written_bytes,
            owed_bytes: self.compute_owed(),
            cache_bytes: cs.cache_bytes,
            cache_meta_bytes: cs.cache_meta_bytes,
            cache_data_bytes: cs.cache_data_bytes,
            peak_cache_bytes: cs.peak_cache_bytes,
            cache_hits: cs.cache_hits,
            cache_misses: cs.cache_misses,
            cache_meta_evictions: cs.cache_meta_evictions,
            cache_data_evictions: cs.cache_data_evictions,
            cache_bypasses: cs.cache_bypasses,
            filter_rejects: cs.filter_rejects,
            multi_read_lookups: cs.multi_read_lookups,
            open_files: cs.open_files,
            open_file_evictions: cs.open_file_evictions,
        }
    }

    fn reap(&mut self) -> Result<(), BackError> {
        if self.stopped {
            return Ok(());
        }
        if self.pending_unlinks.is_empty() {
            self.old_versions.retain(|w| w.strong_count() > 0);
            return Ok(());
        }
        let keep = self.live_run_set();
        let to_remove: Vec<u64> = self
            .pending_unlinks
            .iter()
            .copied()
            .filter(|r| !keep.contains(r))
            .collect();
        let mut removed = false;
        for run in to_remove.into_iter().rev() {
            self.caches.evict_run(run);
            self.remove_or_stop(&run_file_name(run))?;
            self.pending_unlinks.remove(&run);
            removed = true;
        }
        if removed && let Err(e) = self.dir.sync() {
            self.stopped = true;
            return Err(BackError::Store(StoreError::Io(e)));
        }
        Ok(())
    }

    fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn created_fresh(&self) -> bool {
        self.created_fresh
    }

    fn unit_bytes(&self) -> Option<usize> {
        Some(self.manifest.header.unit_bytes as usize)
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<bool, BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        if self.flush.is_some() {
            return Err(StoreError::Invalid(
                "cannot replace sorted-run store while a table flush is owed".into(),
            )
            .into());
        }
        if let Some(merge) = self.merge.take() {
            merge.cleanup_files(&*self.dir, None);
        }

        let mut sorted: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for (k, v) in entries {
            sorted.insert(k.as_slice(), v.as_slice());
        }

        let run_cfg = self.run_config();
        let write_buf_target = run_cfg.write_buffer_bytes as u64;
        let mut written_runs: Vec<RunMeta> = Vec::new();
        let mut writer: Option<RunWriter> = None;

        let finish_one = |mut w: RunWriter,
                          out: &mut Vec<RunMeta>,
                          work_written: &mut u64|
         -> Result<(), (u64, super::run::FinishError)> {
            let run_id = w.run();
            let flushed = w.flush_chunked(u64::MAX).map_err(|error| {
                (
                    run_id,
                    super::run::FinishError {
                        error,
                        sync_or_rename: false,
                    },
                )
            })?;
            *work_written = work_written.saturating_add(flushed);
            w.start_finish().map_err(|err| (run_id, err))?;
            loop {
                match w.step_finish(u64::MAX, true) {
                    Ok(FinishStep::Paused(n)) => {
                        *work_written = work_written.saturating_add(n);
                    }
                    Ok(FinishStep::Done { meta, written }) => {
                        *work_written = work_written.saturating_add(written);
                        out.push(meta);
                        return Ok(());
                    }
                    Err(err) => return Err((run_id, err)),
                }
            }
        };

        for (key, val) in sorted {
            if let Some(w_ref) = writer.as_ref()
                && !w_ref.has_room_for(key.len(), Some(val.len()))
            {
                let w = writer.take().expect("checked Some");
                if let Err((run_id, err)) =
                    finish_one(w, &mut written_runs, &mut self.work_written_bytes)
                {
                    if err.sync_or_rename || !is_no_room(&err.error) {
                        self.stopped = true;
                    }
                    let _ = remove_if_present(&*self.dir, &run_tmp_name(run_id));
                    let _ = remove_if_present(&*self.dir, &run_file_name(run_id));
                    remove_runs_best_effort(&*self.dir, &written_runs);
                    return Err(BackError::Store(err.error));
                }
            }
            if writer.is_none() {
                let run_num = match alloc_next_run(&mut self.next_run) {
                    Ok(n) => n,
                    Err(err) => {
                        remove_runs_best_effort(&*self.dir, &written_runs);
                        return Err(BackError::Store(err));
                    }
                };
                match RunWriter::create(Arc::clone(&self.dir), run_num, upto, upto, run_cfg) {
                    Ok(w) => writer = Some(w),
                    Err(err) => {
                        if !is_no_room(&err) {
                            self.stopped = true;
                        }
                        let _ = remove_if_present(&*self.dir, &run_tmp_name(run_num));
                        remove_runs_best_effort(&*self.dir, &written_runs);
                        return Err(BackError::Store(err));
                    }
                }
            }
            let w = writer.as_mut().expect("writer created");
            if let Err(err) = w.push_deferred(key, Some(val)) {
                let run_id = w.run();
                drop(writer.take());
                if !is_no_room(&err) {
                    self.stopped = true;
                }
                let _ = remove_if_present(&*self.dir, &run_tmp_name(run_id));
                remove_runs_best_effort(&*self.dir, &written_runs);
                return Err(BackError::Store(err));
            }
            if w.pending_write_bytes() >= write_buf_target {
                match w.flush_chunked(u64::MAX) {
                    Ok(n) => {
                        self.work_written_bytes = self.work_written_bytes.saturating_add(n);
                    }
                    Err(err) => {
                        let run_id = w.run();
                        drop(writer.take());
                        if !is_no_room(&err) {
                            self.stopped = true;
                        }
                        let _ = remove_if_present(&*self.dir, &run_tmp_name(run_id));
                        remove_runs_best_effort(&*self.dir, &written_runs);
                        return Err(BackError::Store(err));
                    }
                }
            }
        }

        if let Some(w) = writer.take()
            && let Err((run_id, err)) =
                finish_one(w, &mut written_runs, &mut self.work_written_bytes)
        {
            if err.sync_or_rename || !is_no_room(&err.error) {
                self.stopped = true;
            }
            let _ = remove_if_present(&*self.dir, &run_tmp_name(run_id));
            let _ = remove_if_present(&*self.dir, &run_file_name(run_id));
            remove_runs_best_effort(&*self.dir, &written_runs);
            return Err(BackError::Store(err.error));
        }

        let generation = match self.manifest.header.generation.checked_add(1) {
            Some(g) => g,
            None => {
                remove_runs_best_effort(&*self.dir, &written_runs);
                return Err(StoreError::Full("manifest generations are exhausted".into()).into());
            }
        };
        let mut new_manifest = self.manifest.clone();
        new_manifest.header.generation = generation;
        new_manifest.header.position = upto;
        new_manifest.header.journal_epoch = mark.epoch;
        new_manifest.header.journal_seq = mark.seq;
        new_manifest.header.next_run = self.next_run;
        new_manifest.identity = self.identity.clone();
        new_manifest.runs.clear();
        for meta in &written_runs {
            new_manifest.runs.push(ManifestRun {
                level: 1,
                meta: meta.clone(),
            });
        }
        new_manifest.canonical_sort_runs();

        self.commit_manifest(new_manifest, &written_runs)?;
        self.installs += 1;
        self.picker = LevelPicker::new(self.settings.level_policy(), self.settings.l0_stop);
        Ok(true)
    }
}

/// Fault and pacing controller wrapping the real on-disk `RunBack` so the
/// front's generic test suites can run against sorted runs unchanged.
#[cfg(any(test, feature = "simulator"))]
#[derive(Clone)]
pub struct RunsUnderTest {
    inner: Arc<(Mutex<TestHooks>, Condvar)>,
}

#[cfg(any(test, feature = "simulator"))]
#[derive(Debug)]
struct TestHooks {
    steps: u32,
    held: bool,
    waiting: u32,
    position: Lsn,
    spoiled: Option<Vec<u8>>,
    spoiled_open: bool,
    failing: Option<bool>,
    full_after_wait: bool,
    failing_backup: Option<usize>,
    misplaced_backup: bool,
}

#[cfg(any(test, feature = "simulator"))]
impl fmt::Debug for RunsUnderTest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunsUnderTest").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "simulator"))]
impl Default for RunsUnderTest {
    fn default() -> Self {
        Self::taking(1)
    }
}

#[cfg(any(test, feature = "simulator"))]
impl RunsUnderTest {
    fn lock(&self) -> MutexGuard<'_, TestHooks> {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wait_released(&self) {
        let mut hooks = self.lock();
        hooks.waiting += 1;
        while hooks.held {
            hooks = self
                .inner
                .1
                .wait(hooks)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        hooks.waiting -= 1;
    }

    fn check_spoiled(
        &self,
        version: &dyn BackVersion,
        key: Option<&[u8]>,
        found_by: FoundBy,
    ) -> Result<(), BackError> {
        let spoiled = self.lock().spoiled.clone();
        let Some(spoiled) = spoiled else {
            return Ok(());
        };
        if key.is_some_and(|k| k != spoiled.as_slice()) {
            return Ok(());
        }
        let mut iter = version.range(Bound::Unbounded, Bound::Excluded(spoiled.as_slice()));
        let mut unit = 0u64;
        while iter.next()?.is_some() {
            unit += 1;
        }
        drop(iter);
        let expected = match version.get(spoiled.as_slice())? {
            Some(Change::Put(val)) => crc32c(&val),
            _ => 0,
        };
        Err(BackError::Damage(Damage {
            found_by,
            file: 1,
            unit,
            first: Lsn(0),
            last: version.position(),
            expected,
            found: !expected,
        }))
    }
}

#[cfg(any(test, feature = "simulator"))]
impl BackUnderTest for RunsUnderTest {
    fn taking(steps: u32) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(TestHooks {
                    steps: steps.max(1),
                    held: false,
                    waiting: 0,
                    position: Lsn(0),
                    spoiled: None,
                    spoiled_open: false,
                    failing: None,
                    full_after_wait: false,
                    failing_backup: None,
                    misplaced_backup: false,
                }),
                Condvar::new(),
            )),
        }
    }

    fn open_store(
        &self,
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
    ) -> Result<DiskViewStore, StoreError> {
        DiskViewStore::open_runs_under_test(dir, config, self)
    }

    fn hold(&self) {
        self.lock().held = true;
    }

    fn release(&self) {
        self.lock().held = false;
        self.inner.1.notify_all();
    }

    fn waiting(&self) -> bool {
        self.lock().waiting > 0
    }

    fn position(&self) -> Lsn {
        self.lock().position
    }

    fn spoil(&self, key: &[u8]) {
        self.lock().spoiled = Some(key.to_vec());
    }

    fn spoil_open(&self) {
        self.lock().spoiled_open = true;
    }

    fn fail_next_step(&self, kept: bool) {
        self.lock().failing = Some(kept);
    }

    fn full_after_wait(&self) {
        self.lock().full_after_wait = true;
    }

    fn fail_backup_after(&self, bytes: usize) {
        self.lock().failing_backup = Some(bytes);
    }

    fn misplace_next_backup(&self) {
        self.lock().misplaced_backup = true;
    }

    fn backup_in(to: &dyn Dir) -> Option<Lsn> {
        let names = to.list().ok()?;
        let highest = names.iter().filter_map(|n| parse_manifest_name(n)).max()?;
        let manifest = read_manifest(to, highest, FoundBy::Backup).ok()?;
        let present: BTreeSet<u64> = names.iter().filter_map(|n| parse_run_name(n)).collect();
        for entry in &manifest.runs {
            if !present.contains(&entry.meta.header.run) {
                return None;
            }
        }
        Some(manifest.header.position)
    }
}

#[cfg(any(test, feature = "simulator"))]
pub(crate) struct TestRunSettings {
    pub inner: RunBackSettings,
    pub hooks: RunsUnderTest,
}

#[cfg(any(test, feature = "simulator"))]
pub(crate) struct TestRunBack {
    inner: RunBack,
    hooks: RunsUnderTest,
    reported_position: (Lsn, JournalMark),
    cached_version: Arc<TestRunVersion>,
    pending_bytes: Option<u64>,
    steps_left: u32,
    stopped: bool,
}

#[cfg(any(test, feature = "simulator"))]
impl TestRunBack {
    fn wrap_version(inner: Arc<dyn BackVersion>, hooks: &RunsUnderTest) -> Arc<TestRunVersion> {
        Arc::new(TestRunVersion {
            inner,
            hooks: hooks.clone(),
        })
    }

    fn refresh_version(&mut self) {
        let latest = self.inner.version();
        if !std::ptr::addr_eq(
            Arc::as_ptr(&self.cached_version.inner),
            Arc::as_ptr(&latest),
        ) {
            self.cached_version = Self::wrap_version(latest, &self.hooks);
        }
    }
}

#[cfg(any(test, feature = "simulator"))]
impl Back for TestRunBack {
    type Settings = TestRunSettings;

    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &TestRunSettings,
    ) -> Result<Self, BackError> {
        let hooks = settings.hooks.clone();
        {
            let h = hooks.lock();
            if h.spoiled_open {
                return Err(BackError::Damage(open_damage(0, h.position)));
            }
        }
        let inner = RunBack::open(dir, identity, &settings.inner)?;
        let pos = inner.position();
        let cached_version = Self::wrap_version(inner.version(), &hooks);
        hooks.lock().position = pos.0;
        Ok(Self {
            inner,
            hooks,
            reported_position: pos,
            cached_version,
            pending_bytes: None,
            steps_left: 0,
            stopped: false,
        })
    }

    fn position(&self) -> (Lsn, JournalMark) {
        self.reported_position
    }

    fn install(
        &mut self,
        changes: Arc<Table>,
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<(), BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        let bytes = changes.bytes().max(1);
        self.inner.install(changes, upto, mark)?;
        self.pending_bytes = Some(bytes);
        self.steps_left = self.hooks.lock().steps;
        Ok(())
    }

    fn step(&mut self, budget: u64) -> Result<Owed, BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        let Some(pending) = self.pending_bytes else {
            let res = self.inner.step(budget);
            self.refresh_version();
            return res;
        };
        let (held, failing) = {
            let mut h = self.hooks.lock();
            if !h.held {
                self.steps_left = self.steps_left.saturating_sub(1);
            }
            if h.held || self.steps_left > 0 {
                (true, None)
            } else {
                (false, h.failing.take())
            }
        };
        if held {
            return Ok(Owed {
                bytes: pending,
                spent: 0,
            });
        }
        let cur_version = self.inner.version();
        self.hooks
            .check_spoiled(&*cur_version, None, FoundBy::Step)?;
        drop(cur_version);

        if let Some(kept) = failing {
            if kept {
                self.inner.finish_flush_only()?;
                self.hooks.lock().position = self.inner.position().0;
            }
            self.stopped = true;
            return Err(StoreError::Io(io::Error::other(
                "a sync of the sorted-run store was made to fail",
            ))
            .into());
        }
        let installs_before = self.inner.installs;
        let res = self.inner.step(budget);
        if self.inner.installs > installs_before || (res.is_ok() && self.inner.flush.is_none()) {
            self.pending_bytes = None;
            self.reported_position = self.inner.position();
            self.hooks.lock().position = self.reported_position.0;
        }
        self.refresh_version();
        res
    }

    fn ready(&self) -> bool {
        !self.stopped && self.pending_bytes.is_none() && self.inner.ready()
    }

    fn wait(&mut self) -> Result<(), BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        while self.pending_bytes.is_some() {
            self.hooks.wait_released();
            self.step(u64::MAX)?;
        }
        let res = self.inner.wait();
        self.reported_position = self.inner.position();
        self.hooks.lock().position = self.reported_position.0;
        self.refresh_version();
        res?;
        if mem::take(&mut self.hooks.lock().full_after_wait) {
            return Err(StoreError::Full(
                "the sorted-run store was made to find no room after it made its set durable"
                    .into(),
            )
            .into());
        }
        Ok(())
    }

    fn version(&self) -> Arc<dyn BackVersion> {
        Arc::clone(&self.cached_version) as Arc<dyn BackVersion>
    }

    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError> {
        let (failing, misplaced) = {
            let mut h = self.hooks.lock();
            (h.failing_backup.take(), mem::take(&mut h.misplaced_backup))
        };
        if let Some(written) = failing {
            let mut m = self.inner.manifest.clone();
            let bytes = m.encode()?;
            if to.exists(MANIFEST_TMP)? {
                remove_if_present(to, MANIFEST_TMP)?;
            }
            let mut f = to.create(MANIFEST_TMP)?;
            f.write_at(0, &bytes[..written.min(bytes.len())])?;
            return Err(StoreError::Io(io::Error::other(
                "a write of a backup of the sorted-run store was made to fail part way through",
            ))
            .into());
        }
        let mut info = self.inner.backup(to, anchor)?;
        if misplaced {
            info.mark.seq = info.mark.seq.saturating_add(1_000_000);
        }
        Ok(info)
    }

    fn backup_linked(
        &self,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        let misplaced = mem::take(&mut self.hooks.lock().misplaced_backup);
        let mut info = self.inner.backup_linked(replica, anchor)?;
        if misplaced {
            info.mark.seq = info.mark.seq.saturating_add(1_000_000);
        }
        Ok(info)
    }

    fn backup_copy(
        &self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        let misplaced = mem::take(&mut self.hooks.lock().misplaced_backup);
        let mut info = self.inner.backup_copy(to, replica, anchor)?;
        if misplaced {
            info.mark.seq = info.mark.seq.saturating_add(1_000_000);
        }
        Ok(info)
    }

    fn manifest_generation(&self) -> Option<u64> {
        self.inner.manifest_generation()
    }

    fn stats(&self) -> BackStats {
        self.inner.stats()
    }

    fn reap(&mut self) -> Result<(), BackError> {
        if self.stopped {
            return Ok(());
        }
        self.inner.reap()
    }

    fn is_stopped(&self) -> bool {
        self.stopped || self.inner.is_stopped()
    }

    fn created_fresh(&self) -> bool {
        self.inner.created_fresh()
    }

    fn unit_bytes(&self) -> Option<usize> {
        self.inner.unit_bytes()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<bool, BackError> {
        if self.stopped {
            return Err(StoreError::Io(io::Error::other(
                "the sorted-run store stopped after a storage error and must be opened again",
            ))
            .into());
        }
        let replaced = self.inner.replace_all(entries, upto, mark)?;
        if replaced {
            self.pending_bytes = None;
            self.steps_left = 0;
            self.reported_position = self.inner.position();
            self.hooks.lock().position = self.reported_position.0;
            self.refresh_version();
        }
        Ok(replaced)
    }
}

#[cfg(any(test, feature = "simulator"))]
struct TestRunVersion {
    inner: Arc<dyn BackVersion>,
    hooks: RunsUnderTest,
}

#[cfg(any(test, feature = "simulator"))]
impl BackVersion for TestRunVersion {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        self.hooks
            .check_spoiled(&*self.inner, Some(key), FoundBy::Lookup)?;
        self.inner.get(key)
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        Box::new(TestRunIter {
            inner: self.inner.range(from, to),
            version: &*self.inner,
            hooks: &self.hooks,
            cur_key: Vec::new(),
            cur_val: None,
        })
    }

    fn parts(&self) -> usize {
        self.inner.parts().max(1)
    }

    fn check(&self, part: usize) -> Result<(), BackError> {
        self.hooks
            .check_spoiled(&*self.inner, None, FoundBy::Check)?;
        if part < self.inner.parts() {
            self.inner.check(part)
        } else {
            Ok(())
        }
    }

    fn check_counted(&self, part: usize, counts: &mut RunCheckCounts) -> Result<(), BackError> {
        self.hooks
            .check_spoiled(&*self.inner, None, FoundBy::Check)?;
        if part < self.inner.parts() {
            self.inner.check_counted(part, counts)
        } else {
            Ok(())
        }
    }

    fn part_file(&self, part: usize) -> (String, u64) {
        if part < self.inner.parts() {
            self.inner.part_file(part)
        } else {
            (format!("part-{part}"), 1)
        }
    }

    fn manifest_generation(&self) -> Option<u64> {
        self.inner.manifest_generation()
    }

    fn journal_mark(&self) -> Option<JournalMark> {
        self.inner.journal_mark()
    }

    fn unit_bytes(&self) -> Option<usize> {
        self.inner.unit_bytes()
    }

    fn journal_secret(&self) -> Option<u64> {
        self.inner.journal_secret()
    }
}

#[cfg(any(test, feature = "simulator"))]
struct TestRunIter<'a> {
    inner: Box<dyn ChangeIter + 'a>,
    version: &'a dyn BackVersion,
    hooks: &'a RunsUnderTest,
    cur_key: Vec<u8>,
    cur_val: Option<Vec<u8>>,
}

#[cfg(any(test, feature = "simulator"))]
impl ChangeIter for TestRunIter<'_> {
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError> {
        let Some((key, val)) = self.inner.next()? else {
            return Ok(None);
        };
        self.cur_key.clear();
        self.cur_key.extend_from_slice(key);
        self.cur_val = val.map(<[u8]>::to_vec);
        self.hooks
            .check_spoiled(self.version, Some(&self.cur_key), FoundBy::Scan)?;
        Ok(Some((&self.cur_key[..], self.cur_val.as_deref())))
    }
}

#[cfg(test)]
mod tests {
    use zr_io::{SimClock, SimDisk};

    use super::*;
    use crate::dview::cache::{DEFAULT_CACHE_BYTES, DEFAULT_CACHE_META_SHARE, DEFAULT_OPEN_FILES};

    fn test_identity() -> Identity {
        Identity {
            partition: 1,
            name: "items".into(),
            app_version: "1.0".into(),
            cluster: 0,
            declared: 0,
        }
    }

    fn test_settings(l0_stop: usize) -> RunBackSettings {
        RunBackSettings {
            max_key_bytes: 4096,
            max_value_bytes: 16 << 20,
            block_bytes: 4096,
            run_bytes: 16384,
            filter_bits: 10,
            filter_key: [3u8; 16],
            journal_secret: 42,
            l0_stop,
            level0_runs: l0_stop.saturating_add(4),
            level_ratio: 10,
            step_cap_bytes: 32 << 20,
            write_buffer_bytes: 4096,
            cache_bytes: DEFAULT_CACHE_BYTES,
            cache_meta_share: DEFAULT_CACHE_META_SHARE,
            open_files: DEFAULT_OPEN_FILES,
        }
    }

    #[test]
    fn pinned_version_keeps_retired_runs_until_dropped_and_reaped() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("view");
        let mut back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");

        // Flush two overlapping runs, then promote run 1 to L1 via manifest move.
        for (seq, val) in [(1u64, &b"v1"[..]), (2, &b"v2"[..])] {
            let mut table = Table::default();
            table.put(b"k1", val);
            back.install(Arc::new(table), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install");
            back.step(u64::MAX).expect("flush");
        }
        assert!(!back.ready(), "level 0 is at l0_stop = 2");
        back.wait().expect("promote run 1 to L1");
        assert_eq!(back.moves, 1);

        // Add run 3 overlapping run 1 in L1 so the next wait executes a rewriting merge.
        let mut t3 = Table::default();
        t3.put(b"k1", b"v3");
        back.install(Arc::new(t3), Lsn(3), JournalMark { epoch: 1, seq: 3 })
            .expect("install 3");
        back.step(u64::MAX).expect("flush 3");
        assert!(!back.ready(), "level 0 is at l0_stop = 2 again");
        let pinned = back.version();

        // Rewriting merge replaces runs 1, 2, 3 with run 4 while `pinned` is alive.
        back.wait().expect("rewrite merge L0 + L1");
        assert!(back.ready());
        assert_eq!(back.merges, 1);
        let names = dir.list().expect("list");
        for id in [1u64, 2, 3, 4] {
            assert!(
                names.contains(&run_file_name(id)),
                "{id} missing in {names:?}"
            );
        }
        assert_eq!(
            pinned.get(b"k1").expect("get"),
            Some(Change::Put(b"v3".to_vec()))
        );

        // Even another flush's orphan sweep must keep the pinned runs alive.
        let mut t4 = Table::default();
        t4.put(b"k4", b"val4");
        back.install(Arc::new(t4), Lsn(4), JournalMark { epoch: 1, seq: 4 })
            .expect("install 4");
        back.step(u64::MAX).expect("flush 4");
        let names = dir.list().expect("list");
        for id in [1u64, 2, 3] {
            assert!(
                names.contains(&run_file_name(id)),
                "{id} missing in {names:?}"
            );
        }

        // Once the last reader drops the old version, reap deletes the retired runs.
        drop(pinned);
        back.reap().expect("reap");
        let names = dir.list().expect("list");
        for id in [1u64, 2, 3] {
            assert!(
                !names.contains(&run_file_name(id)),
                "{id} still in {names:?}"
            );
        }
        assert!(names.contains(&run_file_name(4)), "{names:?}");
        assert!(names.contains(&run_file_name(5)), "{names:?}");
    }

    #[test]
    fn pinned_version_survives_flush_then_drain() {
        let disk = SimDisk::new(2, SimClock::new(0));
        let dir = disk.dir("view");
        let mut back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");

        for (seq, val) in [(1u64, &b"v1"[..]), (2, &b"v2"[..])] {
            let mut t = Table::default();
            t.put(b"k1", val);
            back.install(Arc::new(t), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install");
            back.step(u64::MAX).expect("flush");
        }
        // Promote run 1 to L1; run 2 stays in L0. Pin v1 covering runs {1, 2}.
        back.wait().expect("promote run 1");
        let v1 = back.version();

        // Third flush adds run 3 (retires zero runs); v1 must stay tracked.
        let mut t3 = Table::default();
        t3.put(b"k1", b"v3");
        back.install(Arc::new(t3), Lsn(3), JournalMark { epoch: 1, seq: 3 })
            .expect("install 3");
        back.step(u64::MAX).expect("flush 3");

        // Rewriting merge replaces {1, 2, 3} with run 4 while only v1 ({1, 2}) is pinned.
        back.wait().expect("rewrite merge");
        let names = dir.list().expect("list");
        assert!(names.contains(&run_file_name(1)), "{names:?}");
        assert!(names.contains(&run_file_name(2)), "{names:?}");
        assert!(!names.contains(&run_file_name(3)), "{names:?}");
        assert!(names.contains(&run_file_name(4)), "{names:?}");
        assert_eq!(
            v1.get(b"k1").expect("v1 get"),
            Some(Change::Put(b"v2".to_vec()))
        );

        drop(v1);
        back.reap().expect("reap");
        let names = dir.list().expect("list");
        assert!(!names.contains(&run_file_name(1)), "{names:?}");
        assert!(!names.contains(&run_file_name(2)), "{names:?}");
        assert!(names.contains(&run_file_name(4)), "{names:?}");
        assert!(back.pending_unlinks.is_empty());
        assert!(back.old_versions.is_empty());
    }

    #[test]
    fn pinned_version_survives_two_disjoint_drains() {
        let disk = SimDisk::new(3, SimClock::new(0));
        let dir = disk.dir("view");
        let mut back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");

        let big_a = vec![1u8; 3000];
        let big_m = vec![2u8; 3000];
        for (seq, (k, v)) in [
            (&b"a/01"[..], big_a.as_slice()),
            (&b"m/01"[..], big_m.as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let seq = (seq + 1) as u64;
            let mut t = Table::default();
            t.put(k, v);
            back.install(Arc::new(t), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install");
            back.step(u64::MAX).expect("flush");
        }
        // Promote a/01 (run 1) to L1.
        back.wait().expect("promote left");
        let mut t3 = Table::default();
        t3.put(b"a/00", b"seed");
        t3.put(b"a/02", b"seed");
        back.install(Arc::new(t3), Lsn(3), JournalMark { epoch: 1, seq: 3 })
            .expect("install 3");
        back.step(u64::MAX).expect("flush 3");
        // Promote m/01 (run 2) to L1 (it overlaps no older L0 and no L1).
        back.wait().expect("promote right");
        // Now L1 holds two disjoint runs: r_left (a/01) and r_right (m/01), and L0 holds run 3.
        let l1 = &back.version.levels()[1];
        assert_eq!(l1.len(), 2, "expected two disjoint L1 runs");
        let r_left = l1[0].run();
        let r_right = l1[1].run();
        let v1 = back.version();

        // Drain 1 overlaps only r_left; v2 carries r_right forward and is then dropped.
        let mut t4 = Table::default();
        t4.put(b"a/01", b"small");
        back.install(Arc::new(t4), Lsn(4), JournalMark { epoch: 1, seq: 4 })
            .expect("install left");
        back.step(u64::MAX).expect("flush left");
        back.wait().expect("left rewrite merge");

        // Drain 2 overlaps only r_right while v2 is dead and v1 is still alive.
        for (seq, k) in [(5u64, &b"m/01"[..]), (6, &b"m/01"[..])] {
            let mut t = Table::default();
            t.put(k, format!("small-{seq}").as_bytes());
            back.install(Arc::new(t), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install right");
            back.step(u64::MAX).expect("flush right");
        }
        back.wait().expect("right rewrite merge");

        let names = dir.list().expect("list");
        assert!(names.contains(&run_file_name(r_left)), "{names:?}");
        assert!(names.contains(&run_file_name(r_right)), "{names:?}");
        assert_eq!(v1.get(b"a/01").expect("get left"), Some(Change::Put(big_a)));
        assert_eq!(
            v1.get(b"m/01").expect("get right"),
            Some(Change::Put(big_m))
        );

        drop(v1);
        back.reap().expect("reap");
        let names = dir.list().expect("list");
        assert!(!names.contains(&run_file_name(r_left)), "{names:?}");
        assert!(!names.contains(&run_file_name(r_right)), "{names:?}");
        assert!(back.pending_unlinks.is_empty());
        assert!(back.old_versions.is_empty());
    }

    #[test]
    fn run_back_rejects_max_key_bytes_over_u16_max_and_sweeps_zero_names() {
        let disk = SimDisk::new(4, SimClock::new(0));
        let dir = disk.dir("view");
        let bad = RunBackSettings {
            max_key_bytes: usize::from(u16::MAX) + 1,
            ..test_settings(2)
        };
        let err = RunBack::open(Arc::clone(&dir), &test_identity(), &bad).err();
        assert!(matches!(
            err,
            Some(BackError::Store(StoreError::Invalid(_)))
        ));
        assert!(dir.list().expect("list").is_empty());

        let back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");
        drop(back);

        // Stray zero-numbered files alongside a valid manifest are swept on open.
        for zero in [
            "MANIFEST-00000000000000000000",
            "00000000000000000000.run",
            "00000000000000000000.run.tmp",
        ] {
            let mut f = dir.create(zero).expect("create zero");
            f.sync().expect("sync zero");
        }
        dir.sync().expect("dir sync");

        let _reopened =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("reopen");
        let names = dir.list().expect("list");
        assert_eq!(names, vec![manifest_file_name(1)]);
    }
}
