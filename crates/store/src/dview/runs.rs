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
//! When level 0 reaches `l0_stop` runs, [`Back::ready`] returns `false` so the
//! next commit that would freeze a table waits in [`Back::wait`]. Until paced
//! multi-level merging is added in a later stage, `wait` drains level 0 with
//! any overlapping level-1 runs into disjoint level-1 runs and retires the
//! replaced runs once no [`RunVersion`] still references them.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::mem;
use std::ops::Bound;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::back::{
    Back, BackError, BackStats, BackVersion, BackupInfo, ChangeIter, Damage, Entry, FoundBy,
    Identity, JournalMark, LogAnchor, Owed,
};
use super::iter::MergeIter;
use super::manifest::{
    MANIFEST_TMP, Manifest, ManifestIdentity, ManifestRun, is_zero_manifest_name,
    journal_secret_bytes, manifest_file_name, parse_manifest_name, read_manifest,
};
use super::run::{
    RunConfig, RunMeta, RunWriter, parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name,
    unit_for_dir,
};
use super::table::{Change, Table, entry_size};
use super::under_test::BackUnderTest;
use super::version::RunVersion;
use super::{DiskViewConfig, DiskViewStore};
use crate::util::{no_room as io_no_room, parse_number, read_full, remove_if_present, zeroed};

/// Default level-0 hard stop count (`l0_stop`).
pub const DEFAULT_L0_STOP: usize = 12;

/// Subdirectory name used by the view store's journal.
const JOURNAL_DIR: &str = "journal";

/// Copy buffer size used when copying run files into a backup directory.
const BACKUP_COPY_BYTES: usize = 1 << 20;

/// Settings needed to open [`RunBack`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct RunBackSettings {
    pub max_key_bytes: usize,
    pub block_bytes: usize,
    pub run_bytes: u64,
    pub filter_bits: u32,
    pub filter_key: [u8; 16],
    pub journal_secret: u64,
    pub l0_stop: usize,
    pub write_buffer_bytes: usize,
}

impl RunBackSettings {
    pub(crate) fn from_config(config: &DiskViewConfig) -> Self {
        Self {
            max_key_bytes: config.max_key_bytes,
            block_bytes: config.block_bytes,
            run_bytes: config.run_bytes,
            filter_bits: config.filter_bits,
            filter_key: config.filter_key,
            journal_secret: config.journal_secret,
            l0_stop: config.l0_stop,
            write_buffer_bytes: config.step_bytes,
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

fn is_zero_run_name(name: &str) -> bool {
    name == "00000000000000000000.run" || name == "00000000000000000000.run.tmp"
}

fn is_map_view_file(name: &str) -> bool {
    if name == "view.open" {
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

/// Best-effort removal of unmanifested run files created during a failed flush
/// or drain, highest run number first.
fn remove_runs_best_effort(dir: &dyn Dir, runs: &[RunMeta]) {
    let mut nums: Vec<u64> = runs.iter().map(|m| m.header.run).collect();
    nums.sort_unstable();
    for num in nums.into_iter().rev() {
        let _ = remove_if_present(dir, &run_file_name(num));
    }
}

/// Active flush converting one frozen [`Table`] into level-0 sorted runs.
struct PendingFlush {
    changes: Arc<Table>,
    first_lsn: Lsn,
    upto: Lsn,
    mark: JournalMark,
    /// Last key already pushed into `writer` (or into a finished run).
    cursor: Option<Vec<u8>>,
    writer: Option<RunWriter>,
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
            writer: None,
            written_runs: Vec::new(),
            bytes_done: 0,
            total_bytes,
        }
    }

    fn owed(&self) -> Owed {
        Owed {
            bytes: self.total_bytes.saturating_sub(self.bytes_done).max(1),
        }
    }

    fn cleanup_files(self, dir: &dyn Dir) {
        if let Some(writer) = self.writer {
            let _ = writer.abort();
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
    version: Arc<RunVersion>,
    next_run: u64,
    flush: Option<PendingFlush>,
    /// Superseded non-empty versions that may still be held by active readers.
    old_versions: Vec<Weak<RunVersion>>,
    /// Run numbers dropped by newer manifests and awaiting unlink once unpinned.
    pending_unlinks: BTreeSet<u64>,
    stopped: bool,
    created_fresh: bool,
    installs: u64,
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

    fn alloc_run_number(&mut self) -> Result<u64, StoreError> {
        let num = self.next_run;
        self.next_run = num
            .checked_add(1)
            .ok_or_else(|| StoreError::Full("run numbers are exhausted".into()))?;
        Ok(num)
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

        let final_name = manifest_file_name(new_manifest.header.generation);
        // From rename onward, the new manifest may survive a crash: never remove
        // `created_runs` or the previous manifest on failure.
        if let Err(e) = self.dir.rename(MANIFEST_TMP, &final_name) {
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

        let new_version = RunVersion::from_manifest(&self.dir, &new_manifest, Some(&self.version));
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
    /// the current manifest nor pinned by a live superseded [`RunVersion`].
    /// Called only when no `RunWriter` is open.
    fn sweep_after_manifest(&mut self) -> Result<(), BackError> {
        let names = match self.dir.list() {
            Ok(n) => n,
            Err(e) => {
                self.stopped = true;
                return Err(BackError::Store(StoreError::Io(e)));
            }
        };
        let keep = self.live_run_set();
        let current_gen = self.manifest.header.generation;
        let mut old_manifests = Vec::new();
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
            } else if let Some(r) = parse_run_name(&name)
                && !keep.contains(&r)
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

        let mut removed = false;
        if has_manifest_tmp {
            self.remove_or_stop(MANIFEST_TMP)?;
            removed = true;
        }
        for g in old_manifests.into_iter().rev() {
            self.remove_or_stop(&manifest_file_name(g))?;
            removed = true;
        }
        for r in orphan_runs.into_iter().rev() {
            self.remove_or_stop(&run_file_name(r))?;
            self.pending_unlinks.remove(&r);
            removed = true;
        }
        // Any remaining unpinned ID was already absent from `dir.list()`.
        self.pending_unlinks.retain(|r| keep.contains(r));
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

    /// Finishes `writer`, removing both its `.run.tmp` and `.run` files on error
    /// since no manifest names the run yet. Any `file.sync`, `dir.rename`, or
    /// `dir.sync` failure stops the backend regardless of error kind.
    fn finish_writer(&mut self, writer: RunWriter) -> Result<RunMeta, StoreError> {
        let run_num = writer.run();
        match writer.finish_checked() {
            Ok(meta) => Ok(meta),
            Err(err) => {
                if err.sync_or_rename {
                    self.stopped = true;
                }
                let _ = remove_if_present(&*self.dir, &run_tmp_name(run_num));
                let _ = remove_if_present(&*self.dir, &run_file_name(run_num));
                Err(err.error)
            }
        }
    }

    /// Advances the active flush by up to `budget` bytes of entry work.
    fn step_flush(&mut self, budget: u64) -> Result<Owed, BackError> {
        let Some(mut flush) = self.flush.take() else {
            return Ok(Owed::default());
        };
        if budget == 0 {
            let owed = flush.owed();
            self.flush = Some(flush);
            return Ok(owed);
        }
        let changes = Arc::clone(&flush.changes);
        let run_cfg = self.run_config();
        let mut spent = 0u64;
        let mut paused = false;

        let res: Result<(), StoreError> = (|| {
            let from = match flush.cursor.as_deref() {
                Some(k) => Bound::Excluded(k),
                None => Bound::Unbounded,
            };
            let mut iter = changes.range(from).peekable();
            let mut last_pushed: Option<&[u8]> = None;

            while let Some((key, change)) = iter.next() {
                let val_ref = change.value();
                let val_len = val_ref.map(<[u8]>::len);

                if let Some(w) = flush.writer.take() {
                    if !w.has_room_for(key.len(), val_len) {
                        let meta = self.finish_writer(w)?;
                        let run_bytes = u64::from(meta.header.units) * run_cfg.unit_bytes as u64;
                        flush.written_runs.push(meta);
                        spent = spent.saturating_add(run_bytes);
                        if spent >= budget {
                            paused = true;
                            break;
                        }
                    } else {
                        flush.writer = Some(w);
                    }
                }
                let mut w = match flush.writer.take() {
                    Some(w) => w,
                    None => {
                        let run_num = self.alloc_run_number()?;
                        RunWriter::create(
                            Arc::clone(&self.dir),
                            run_num,
                            flush.first_lsn,
                            flush.upto,
                            run_cfg,
                        )?
                    }
                };
                let push_res = w.push(key, val_ref);
                flush.writer = Some(w);
                push_res?;
                last_pushed = Some(key);
                let sz = entry_size(key.len(), val_len.unwrap_or(0));
                flush.bytes_done = flush.bytes_done.saturating_add(sz);
                spent = spent.saturating_add(sz);
                if spent >= budget && iter.peek().is_some() {
                    paused = true;
                    break;
                }
            }
            if paused {
                if let Some(k) = last_pushed {
                    flush.cursor = Some(k.to_vec());
                }
            } else if let Some(w) = flush.writer.take() {
                let meta = self.finish_writer(w)?;
                flush.written_runs.push(meta);
            }
            Ok(())
        })();

        if let Err(err) = res {
            let retry = (!self.stopped && is_no_room(&err)).then(|| flush.reset_copy());
            flush.cleanup_files(&*self.dir);
            if let Some(fresh) = retry {
                self.flush = Some(fresh);
            } else {
                self.stopped = true;
            }
            return Err(BackError::Store(err));
        }

        if paused {
            let owed = flush.owed();
            self.flush = Some(flush);
            return Ok(owed);
        }

        // All entries are written and synced; publish them atomically via the manifest.
        let generation = match self.manifest.header.generation.checked_add(1) {
            Some(g) => g,
            None => {
                let retry = flush.reset_copy();
                flush.cleanup_files(&*self.dir);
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
                Ok(Owed::default())
            }
            Err(BackError::Store(e)) if is_no_room(&e) && !self.stopped => {
                self.flush = Some(flush.reset_copy());
                Err(BackError::Store(e))
            }
            Err(e) => Err(e),
        }
    }

    /// Drains all level-0 runs with any overlapping level-1 runs into disjoint
    /// level-1 runs when `wait` finds level 0 at `l0_stop`.
    fn drain_l0(&mut self) -> Result<(), BackError> {
        let levels = self.version.levels();
        let Some(first_l0) = levels[0].last() else {
            return Ok(());
        };
        let l0_newest_first: Vec<_> = levels[0].iter().rev().cloned().collect();
        let mut l0_min = first_l0.first_key();
        let mut l0_max = first_l0.last_key();
        for r in &l0_newest_first[1..] {
            if r.first_key() < l0_min {
                l0_min = r.first_key();
            }
            if r.last_key() > l0_max {
                l0_max = r.last_key();
            }
        }
        let l0_min = l0_min.to_vec();
        let l0_max = l0_max.to_vec();

        let mut overlapping_l1 = Vec::new();
        let mut drop_ids = BTreeSet::new();
        let mut first_lsn = Lsn(u64::MAX);
        let mut last_lsn = Lsn(0);

        for run in &l0_newest_first {
            drop_ids.insert(run.run());
            first_lsn = first_lsn.min(run.meta().header.first_lsn);
            last_lsn = last_lsn.max(run.meta().header.last_lsn);
        }
        for run in &levels[1] {
            if run.last_key() >= l0_min.as_slice() && run.first_key() <= l0_max.as_slice() {
                drop_ids.insert(run.run());
                first_lsn = first_lsn.min(run.meta().header.first_lsn);
                last_lsn = last_lsn.max(run.meta().header.last_lsn);
                overlapping_l1.push(Arc::clone(run));
            }
        }
        if first_lsn > last_lsn {
            first_lsn = last_lsn;
        }
        let is_lowest = !self.manifest.runs.iter().any(|r| r.level > 1);
        let mut iter =
            MergeIter::from_l0_and_l1(l0_newest_first, overlapping_l1, FoundBy::Step, !is_lowest);
        let run_cfg = self.run_config();
        let mut writer: Option<RunWriter> = None;
        let mut outputs: Vec<RunMeta> = Vec::new();

        let merge_res: Result<(), BackError> = (|| {
            while let Some((key, val)) = iter.next()? {
                let val_len = val.map(<[u8]>::len);
                let mut w = match writer.take() {
                    Some(w) if w.has_room_for(key.len(), val_len) => w,
                    Some(w) => {
                        outputs.push(self.finish_writer(w)?);
                        let run_num = self.alloc_run_number()?;
                        RunWriter::create(
                            Arc::clone(&self.dir),
                            run_num,
                            first_lsn,
                            last_lsn,
                            run_cfg,
                        )?
                    }
                    None => {
                        let run_num = self.alloc_run_number()?;
                        RunWriter::create(
                            Arc::clone(&self.dir),
                            run_num,
                            first_lsn,
                            last_lsn,
                            run_cfg,
                        )?
                    }
                };
                let push_res = w.push(key, val);
                writer = Some(w);
                push_res?;
            }
            if let Some(w) = writer.take() {
                outputs.push(self.finish_writer(w)?);
            }
            Ok(())
        })();
        drop(iter);

        if let Err(err) = merge_res {
            if let Some(w) = writer {
                let _ = w.abort();
            }
            remove_runs_best_effort(&*self.dir, &outputs);
            if let BackError::Store(ref se) = err
                && !is_no_room(se)
            {
                self.stopped = true;
            }
            return Err(err);
        }

        let generation = match self.manifest.header.generation.checked_add(1) {
            Some(g) => g,
            None => {
                remove_runs_best_effort(&*self.dir, &outputs);
                return Err(StoreError::Full("manifest generations are exhausted".into()).into());
            }
        };
        let mut new_manifest = self.manifest.clone();
        new_manifest.header.generation = generation;
        new_manifest.header.next_run = self.next_run;
        new_manifest.identity = self.identity.clone();
        new_manifest
            .runs
            .retain(|r| !drop_ids.contains(&r.meta.header.run));
        for meta in &outputs {
            new_manifest.runs.push(ManifestRun {
                level: 1,
                meta: meta.clone(),
            });
        }
        new_manifest.canonical_sort_runs();
        self.commit_manifest(new_manifest, &outputs)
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
            if has_map_view && runs.is_empty() && run_tmps.is_empty() && !zero_manifest && !zero_run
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
            let mut file = dir.create(MANIFEST_TMP)?;
            if let Err(e) = file.write_at(0, &encoded).and_then(|()| file.sync()) {
                drop(file);
                let _ = remove_if_present(&*dir, MANIFEST_TMP);
                return Err(BackError::Store(StoreError::Io(e)));
            }
            drop(file);
            dir.rename(MANIFEST_TMP, &manifest_file_name(1))?;
            dir.sync()?;
            let version = RunVersion::from_manifest(&dir, &manifest, None);
            return Ok(Self {
                dir,
                settings: *settings,
                identity: requested_id,
                manifest,
                version,
                next_run: 1,
                flush: None,
                old_versions: Vec::new(),
                pending_unlinks: BTreeSet::new(),
                stopped: false,
                created_fresh: true,
                installs: 0,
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

        // O4: sync the directory BEFORE removing anything so an unsynced rename
        // of the newest manifest becomes durable before any older manifest goes.
        dir.sync()?;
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
        let version = RunVersion::from_manifest(&dir, &manifest, None);
        Ok(Self {
            dir,
            settings: *settings,
            identity: stored_identity,
            manifest,
            version,
            next_run,
            flush: None,
            old_versions: Vec::new(),
            pending_unlinks: BTreeSet::new(),
            stopped: false,
            created_fresh: false,
            installs: 0,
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
        self.step_flush(budget)
    }

    fn ready(&self) -> bool {
        !self.stopped && self.flush.is_none() && self.l0_count() < self.settings.l0_stop
    }

    fn wait(&mut self) -> Result<(), BackError> {
        self.refuse_stopped()?;
        self.reap()?;
        while self.flush.is_some() {
            self.step_flush(u64::MAX)?;
        }
        if self.l0_count() >= self.settings.l0_stop {
            self.drain_l0()?;
        }
        Ok(())
    }

    fn version(&self) -> Arc<dyn BackVersion> {
        Arc::clone(&self.version) as Arc<dyn BackVersion>
    }

    fn backup(&self, to: &dyn Dir, _anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError> {
        let mut copy_manifest = self.manifest.clone();
        let encoded = copy_manifest.encode()?;
        let unit_bytes = u64::from(copy_manifest.header.unit_bytes);
        let backup_damage = |entry: &ManifestRun, unit: u64| Damage {
            found_by: FoundBy::Backup,
            file: entry.meta.header.run,
            unit,
            first: entry.meta.header.first_lsn,
            last: entry.meta.header.last_lsn,
            expected: 0,
            found: 0,
        };
        let mut buf = Vec::new();

        let mut keep_runs = BTreeSet::new();
        for entry in &copy_manifest.runs {
            let num = entry.meta.header.run;
            keep_runs.insert(num);
            let final_name = run_file_name(num);
            if buf.is_empty() {
                buf = zeroed(BACKUP_COPY_BYTES)?;
            }
            let tmp_name = run_tmp_name(num);
            if to.exists(&tmp_name)? {
                remove_if_present(to, &tmp_name)?;
            }
            let src = match self.dir.open(&final_name) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(BackError::Damage(backup_damage(entry, 0)));
                }
                Err(e) => return Err(BackError::Store(StoreError::Io(e))),
            };
            let expected_len = u64::from(entry.meta.header.units)
                .checked_mul(unit_bytes)
                .ok_or_else(|| BackError::Damage(backup_damage(entry, 0)))?;
            let len = src.len()?;
            if len != expected_len {
                return Err(BackError::Damage(backup_damage(entry, 0)));
            }
            let mut dst = to.create(&tmp_name)?;
            let copied: Result<(), BackError> = (|| {
                let mut offset = 0u64;
                while offset < len {
                    let chunk = (len - offset).min(buf.len() as u64) as usize;
                    match read_full(&*src, offset, &mut buf[..chunk]) {
                        Ok(true) => {}
                        Ok(false) => {
                            return Err(BackError::Damage(backup_damage(
                                entry,
                                offset / unit_bytes,
                            )));
                        }
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                            return Err(BackError::Damage(backup_damage(
                                entry,
                                offset / unit_bytes,
                            )));
                        }
                        Err(e) => return Err(BackError::Store(StoreError::Io(e))),
                    }
                    dst.write_at(offset, &buf[..chunk])?;
                    offset += chunk as u64;
                }
                dst.sync()?;
                Ok(())
            })();
            drop(dst);
            if let Err(err) = copied {
                let _ = remove_if_present(to, &tmp_name);
                return Err(err);
            }
            to.rename(&tmp_name, &final_name)?;
        }
        to.sync()?;

        if to.exists(MANIFEST_TMP)? {
            remove_if_present(to, MANIFEST_TMP)?;
        }
        let mut mf = to.create(MANIFEST_TMP)?;
        if let Err(e) = mf.write_at(0, &encoded).and_then(|()| mf.sync()) {
            drop(mf);
            let _ = remove_if_present(to, MANIFEST_TMP);
            return Err(BackError::Store(StoreError::Io(e)));
        }
        drop(mf);
        let gen_num = copy_manifest.header.generation;
        to.rename(MANIFEST_TMP, &manifest_file_name(gen_num))?;
        to.sync()?;

        // Clean up superseded manifests and runs in the target backup directory,
        // highest number first.
        let mut old_manifests = Vec::new();
        let mut old_runs = Vec::new();
        let mut old_tmps = Vec::new();
        let mut zero_names = Vec::new();
        let mut has_manifest_tmp = false;
        for name in to.list()? {
            if name == MANIFEST_TMP {
                has_manifest_tmp = true;
            } else if is_zero_manifest_name(&name) || is_zero_run_name(&name) {
                zero_names.push(name);
            } else if let Some(g) = parse_manifest_name(&name)
                && g != gen_num
            {
                old_manifests.push(g);
            } else if let Some(r) = parse_run_name(&name)
                && !keep_runs.contains(&r)
            {
                old_runs.push(r);
            } else if let Some(r) = parse_run_tmp_name(&name) {
                old_tmps.push(r);
            }
        }
        old_manifests.sort_unstable();
        old_runs.sort_unstable();
        old_tmps.sort_unstable();
        zero_names.sort();

        let mut removed = false;
        if has_manifest_tmp {
            remove_if_present(to, MANIFEST_TMP)?;
            removed = true;
        }
        for g in old_manifests.into_iter().rev() {
            remove_if_present(to, &manifest_file_name(g))?;
            removed = true;
        }
        for r in old_runs.into_iter().rev() {
            remove_if_present(to, &run_file_name(r))?;
            removed = true;
        }
        for r in old_tmps.into_iter().rev() {
            remove_if_present(to, &run_tmp_name(r))?;
            removed = true;
        }
        for name in zero_names {
            remove_if_present(to, &name)?;
            removed = true;
        }
        if removed {
            to.sync()?;
        }

        Ok(BackupInfo {
            position: copy_manifest.header.position,
            mark: copy_manifest.header.journal_mark(),
        })
    }

    fn stats(&self) -> BackStats {
        let unit = u64::from(self.manifest.header.unit_bytes);
        let mut entries = 0u64;
        let mut bytes = 0u64;
        for run in &self.manifest.runs {
            entries = entries.saturating_add(run.meta.header.entries);
            bytes = bytes.saturating_add(u64::from(run.meta.header.units).saturating_mul(unit));
        }
        BackStats {
            entries,
            bytes,
            installs: self.installs,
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
}

/// Fault and pacing controller wrapping the real on-disk `RunBack` so the
/// front's generic test suites can run against sorted runs unchanged.
#[derive(Clone)]
pub struct RunsUnderTest {
    inner: Arc<(Mutex<TestHooks>, Condvar)>,
}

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

impl fmt::Debug for RunsUnderTest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunsUnderTest").finish_non_exhaustive()
    }
}

impl Default for RunsUnderTest {
    fn default() -> Self {
        Self::taking(1)
    }
}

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

pub(crate) struct TestRunSettings {
    pub inner: RunBackSettings,
    pub hooks: RunsUnderTest,
}

pub(crate) struct TestRunBack {
    inner: RunBack,
    hooks: RunsUnderTest,
    reported_position: (Lsn, JournalMark),
    cached_version: Arc<TestRunVersion>,
    pending_bytes: Option<u64>,
    steps_left: u32,
    stopped: bool,
}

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
            return self.inner.step(budget);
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
            return Ok(Owed { bytes: pending });
        }
        let cur_version = self.inner.version();
        self.hooks
            .check_spoiled(&*cur_version, None, FoundBy::Step)?;
        drop(cur_version);

        if let Some(kept) = failing {
            if kept {
                while self.inner.flush.is_some() {
                    self.inner.step(u64::MAX)?;
                }
                self.hooks.lock().position = self.inner.position().0;
            }
            self.stopped = true;
            return Err(StoreError::Io(io::Error::other(
                "a sync of the sorted-run store was made to fail",
            ))
            .into());
        }
        let owed = self.inner.step(budget)?;
        if owed.bytes == 0 {
            self.pending_bytes = None;
            self.reported_position = self.inner.position();
            self.hooks.lock().position = self.reported_position.0;
            self.refresh_version();
        }
        Ok(owed)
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
        self.inner.wait()?;
        self.reported_position = self.inner.position();
        self.hooks.lock().position = self.reported_position.0;
        self.refresh_version();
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
}

struct TestRunVersion {
    inner: Arc<dyn BackVersion>,
    hooks: RunsUnderTest,
}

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
}

struct TestRunIter<'a> {
    inner: Box<dyn ChangeIter + 'a>,
    version: &'a dyn BackVersion,
    hooks: &'a RunsUnderTest,
    cur_key: Vec<u8>,
    cur_val: Option<Vec<u8>>,
}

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
            block_bytes: 4096,
            run_bytes: 16384,
            filter_bits: 10,
            filter_key: [3u8; 16],
            journal_secret: 42,
            l0_stop,
            write_buffer_bytes: 4096,
        }
    }

    #[test]
    fn pinned_version_keeps_retired_runs_until_dropped_and_reaped() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("view");
        let mut back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");

        for seq in 1..=2u64 {
            let mut table = Table::default();
            table.put(format!("k{seq}").as_bytes(), b"val");
            back.install(Arc::new(table), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install");
            back.step(u64::MAX).expect("flush");
        }
        assert!(!back.ready(), "level 0 is at l0_stop = 2");
        let pinned = back.version();

        // Drain level 0 -> level 1 while `pinned` is still alive.
        back.wait().expect("drain L0");
        assert!(back.ready());
        let names = dir.list().expect("list");
        assert!(names.contains(&run_file_name(1)), "{names:?}");
        assert!(names.contains(&run_file_name(2)), "{names:?}");
        assert!(names.contains(&run_file_name(3)), "{names:?}");
        assert_eq!(
            pinned.get(b"k1").expect("get"),
            Some(Change::Put(b"val".to_vec()))
        );

        // Even another flush's orphan sweep must keep the pinned runs alive.
        let mut t3 = Table::default();
        t3.put(b"k3", b"val3");
        back.install(Arc::new(t3), Lsn(3), JournalMark { epoch: 1, seq: 3 })
            .expect("install 3");
        back.step(u64::MAX).expect("flush 3");
        let names = dir.list().expect("list");
        assert!(names.contains(&run_file_name(1)), "{names:?}");
        assert!(names.contains(&run_file_name(2)), "{names:?}");

        // Once the last reader drops the old version, reap deletes the retired runs.
        drop(pinned);
        back.reap().expect("reap");
        let names = dir.list().expect("list");
        assert!(!names.contains(&run_file_name(1)), "{names:?}");
        assert!(!names.contains(&run_file_name(2)), "{names:?}");
        assert!(names.contains(&run_file_name(3)), "{names:?}");
        assert!(names.contains(&run_file_name(4)), "{names:?}");
    }

    #[test]
    fn pinned_version_survives_flush_then_drain() {
        let disk = SimDisk::new(2, SimClock::new(0));
        let dir = disk.dir("view");
        let mut back =
            RunBack::open(Arc::clone(&dir), &test_identity(), &test_settings(2)).expect("open");

        let mut t1 = Table::default();
        t1.put(b"k1", b"v1");
        back.install(Arc::new(t1), Lsn(1), JournalMark { epoch: 1, seq: 1 })
            .expect("install 1");
        back.step(u64::MAX).expect("flush 1");
        let v1 = back.version();

        // Second flush retires zero runs; v1 must still stay tracked.
        let mut t2 = Table::default();
        t2.put(b"k2", b"v2");
        back.install(Arc::new(t2), Lsn(2), JournalMark { epoch: 1, seq: 2 })
            .expect("install 2");
        back.step(u64::MAX).expect("flush 2");

        // Drain replaces both run 1 and run 2 while only v1 is pinned (v2 is dropped).
        back.wait().expect("drain");
        let names = dir.list().expect("list");
        assert!(names.contains(&run_file_name(1)), "{names:?}");
        assert!(!names.contains(&run_file_name(2)), "{names:?}");
        assert!(names.contains(&run_file_name(3)), "{names:?}");
        assert_eq!(
            v1.get(b"k1").expect("v1 get"),
            Some(Change::Put(b"v1".to_vec()))
        );

        drop(v1);
        back.reap().expect("reap");
        let names = dir.list().expect("list");
        assert!(!names.contains(&run_file_name(1)), "{names:?}");
        assert!(names.contains(&run_file_name(3)), "{names:?}");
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
        for (seq, (k, v)) in [(&b"a/01"[..], &big_a), (&b"m/01"[..], &big_m)]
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
        // Drain splits into two disjoint L1 runs because run_bytes = 16 KiB.
        back.wait().expect("initial drain");
        let l1 = &back.version.levels()[1];
        assert_eq!(l1.len(), 2, "expected two disjoint L1 runs");
        let r_left = l1[0].run();
        let r_right = l1[1].run();
        let v1 = back.version();

        // Drain 1 overlaps only r_left; v2 carries r_right forward and is then dropped.
        for (seq, k) in [(3u64, &b"a/00"[..]), (4, &b"a/02"[..])] {
            let mut t = Table::default();
            t.put(k, b"small");
            back.install(Arc::new(t), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install left");
            back.step(u64::MAX).expect("flush left");
        }
        back.wait().expect("left drain");

        // Drain 2 overlaps only r_right while v2 is dead and v1 is still alive.
        for (seq, k) in [(5u64, &b"m/00"[..]), (6, &b"m/02"[..])] {
            let mut t = Table::default();
            t.put(k, b"small");
            back.install(Arc::new(t), Lsn(seq), JournalMark { epoch: 1, seq })
                .expect("install right");
            back.step(u64::MAX).expect("flush right");
        }
        back.wait().expect("right drain");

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
