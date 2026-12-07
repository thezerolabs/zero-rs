//! Incremental single-job run merger with byte-level budget tracking.
//!
//! At most one [`PendingMerge`] exists at a time. Its input run IDs and
//! [`LazyRun`] handles are fixed when the job begins, so an interleaved flush
//! that finishes while a merge is paused only appends new runs to level 0 and
//! never invalidates the job's inputs or disjointness invariants.
//!
//! Every output file written by a failed or aborted merge is removed at once
//! (highest run number first) before returning the error.

use std::collections::BTreeSet;
use std::mem;
use std::sync::Arc;

use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::back::{BackError, FoundBy};
use super::iter::{MergeIter, MergeNext};
use super::levels::level_bytes;
use super::pace::StepBudget;
use super::run::{
    FinishError, FinishStep, RunConfig, RunMeta, RunWriter, run_file_name, run_tmp_name,
};
use super::version::LazyRun;
use crate::util::remove_if_present;

/// Best-effort removal of unmanifested run files created during an aborted
/// flush or merge, highest run number first.
pub(crate) fn remove_runs_best_effort(dir: &dyn Dir, runs: &[RunMeta]) {
    let mut nums: Vec<u64> = runs.iter().map(|m| m.header.run).collect();
    nums.sort_unstable();
    for num in nums.into_iter().rev() {
        let _ = remove_if_present(dir, &run_file_name(num));
    }
}

/// Completed rewriting merge ready to be committed into the next manifest.
pub(crate) struct CompletedMerge {
    pub source: u8,
    pub target: u8,
    pub input_ids: BTreeSet<u64>,
    pub outputs: Vec<RunMeta>,
    pub cursor_key: Option<Vec<u8>>,
}

/// Outcome of advancing a [`PendingMerge`] under a [`StepBudget`].
pub(crate) enum MergeProgress {
    /// Budget exhausted (or one indivisible block finished); call again later.
    Paused,
    /// All output runs are durable on disk and ready for manifest publication.
    ReadyToCommit(CompletedMerge),
}

/// Failure category produced while stepping a [`PendingMerge`].
pub(crate) enum MergeError {
    /// Failure while opening or reading an input run (either damage or a
    /// transient storage read error).
    Read(BackError),
    /// Failure while creating or writing an unmanifested output run prior to
    /// `file.sync`.
    Write(StoreError),
    /// Failure while finishing an output run, tagging `file.sync`,
    /// `dir.rename`, and `dir.sync` errors that must stop the backend.
    Finish { run: u64, err: FinishError },
}

/// Active incremental rewriting merge from `source` into `target` (`source + 1`).
pub(crate) struct PendingMerge {
    source: u8,
    target: u8,
    input_ids: BTreeSet<u64>,
    cursor_key: Option<Vec<u8>>,
    first_lsn: Lsn,
    last_lsn: Lsn,
    run_cfg: RunConfig,
    /// Streaming merge iterator over the fixed inputs (`None` once exhausted).
    iter: Option<MergeIter>,
    /// One popped entry that did not fit in the previous full output run,
    /// preserved across a pause while that writer finishes incrementally.
    pending_entry: Option<(Vec<u8>, Option<Vec<u8>>)>,
    writer: Option<RunWriter>,
    writer_finishing: bool,
    outputs: Vec<RunMeta>,
    estimated_total_bytes: u64,
    work_done: u64,
}

impl PendingMerge {
    /// Starts a new incremental rewriting merge over `upper` (newest-first
    /// when `source == 0`, one run when `source >= 1`) and strictly disjoint
    /// `lower` (ascending key order at `source + 1`).
    pub(crate) fn new(
        source: u8,
        upper: Vec<Arc<LazyRun>>,
        lower: Vec<Arc<LazyRun>>,
        drop_deletes: bool,
        cursor_key: Option<Vec<u8>>,
        run_cfg: RunConfig,
    ) -> Self {
        let target = source.saturating_add(1);
        let mut input_ids = BTreeSet::new();
        let mut first_lsn = Lsn(u64::MAX);
        let mut last_lsn = Lsn(0);
        for run in upper.iter().chain(lower.iter()) {
            input_ids.insert(run.run());
            first_lsn = first_lsn.min(run.meta().header.first_lsn);
            last_lsn = last_lsn.max(run.meta().header.last_lsn);
        }
        if first_lsn > last_lsn {
            first_lsn = last_lsn;
        }
        let input_bytes = level_bytes(&upper).saturating_add(level_bytes(&lower));
        let estimated_total_bytes = input_bytes.saturating_mul(2).max(1);
        let iter = MergeIter::from_l0_and_l1(upper, lower, FoundBy::Step, !drop_deletes);
        Self {
            source,
            target,
            input_ids,
            cursor_key,
            first_lsn,
            last_lsn,
            run_cfg,
            iter: Some(iter),
            pending_entry: None,
            writer: None,
            writer_finishing: false,
            outputs: Vec::new(),
            estimated_total_bytes,
            work_done: 0,
        }
    }

    /// Estimated remaining work bytes (always `>= 1` until manifest commit).
    pub(crate) fn owed_bytes(&self) -> u64 {
        self.estimated_total_bytes
            .saturating_sub(self.work_done)
            .max(1)
    }

    /// Run number of the currently open temporary `.run.tmp` writer, if any.
    ///
    /// Excluded from post-manifest orphan sweeps when a flush commits while
    /// this merge is paused.
    pub(crate) fn active_tmp_run(&self) -> Option<u64> {
        self.writer.as_ref().map(RunWriter::run)
    }

    /// Run numbers of already-finished (not yet manifested) output `.run` files.
    ///
    /// Excluded from post-manifest orphan sweeps when a flush commits while
    /// this merge is paused.
    pub(crate) fn output_run_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.outputs.iter().map(|m| m.header.run)
    }

    /// Drops input handles and removes every unmanifested file created by this
    /// merge (active `.run.tmp`, possible `.run` of a failed finish, and all
    /// completed outputs highest run number first).
    pub(crate) fn cleanup_files(self, dir: &dyn Dir, failed_finish_run: Option<u64>) {
        drop(self.iter);
        if let Some(writer) = self.writer {
            let num = writer.run();
            let _ = writer.abort();
            let _ = remove_if_present(dir, &run_file_name(num));
        }
        if let Some(num) = failed_finish_run {
            let _ = remove_if_present(dir, &run_tmp_name(num));
            let _ = remove_if_present(dir, &run_file_name(num));
        }
        remove_runs_best_effort(dir, &self.outputs);
    }

    /// Moves the completed merge's manifest update payload out of `self`.
    fn take_completed(&mut self) -> CompletedMerge {
        self.iter = None;
        CompletedMerge {
            source: self.source,
            target: self.target,
            input_ids: mem::take(&mut self.input_ids),
            outputs: mem::take(&mut self.outputs),
            cursor_key: self.cursor_key.take(),
        }
    }

    /// Advances this merge by up to `budget`, recording exact bytes read from
    /// input runs and written to output runs into `budget`.
    pub(crate) fn step(
        &mut self,
        dir: &Arc<dyn Dir>,
        budget: &mut StepBudget,
        alloc_run: &mut dyn FnMut() -> Result<u64, StoreError>,
    ) -> Result<MergeProgress, MergeError> {
        if budget.budget() == 0 {
            return Ok(MergeProgress::Paused);
        }
        let unit = self.run_cfg.unit_bytes as u64;
        let write_buf_target = self.run_cfg.write_buffer_bytes as u64;

        loop {
            // 1. Finish a sealed output run incrementally under the budget.
            if self.writer_finishing {
                let Some(mut w) = self.writer.take() else {
                    self.writer_finishing = false;
                    continue;
                };
                match w.step_finish(budget.remaining(), budget.allow_oversized()) {
                    Ok(FinishStep::Paused(written)) => {
                        budget.add_written(written);
                        self.work_done = self.work_done.saturating_add(written);
                        self.writer = Some(w);
                        return Ok(MergeProgress::Paused);
                    }
                    Ok(FinishStep::Done { meta, written }) => {
                        budget.add_written(written);
                        self.work_done = self.work_done.saturating_add(written);
                        self.outputs.push(meta);
                        self.writer_finishing = false;
                        continue;
                    }
                    Err(err) => {
                        let run = w.run();
                        drop(w);
                        return Err(MergeError::Finish { run, err });
                    }
                }
            }

            // 2. Flush buffered data blocks when the batch buffer reaches
            //    `step_bytes` or exceeds the remaining step budget.
            if let Some(w) = self.writer.as_mut() {
                let pending = w.pending_write_bytes();
                if pending > 0 && (pending >= write_buf_target || pending > budget.remaining()) {
                    if budget.remaining() < unit {
                        if !budget.allow_oversized() {
                            return Ok(MergeProgress::Paused);
                        }
                        let written = w.flush_chunked(unit).map_err(MergeError::Write)?;
                        budget.add_written(written);
                        self.work_done = self.work_done.saturating_add(written);
                        return Ok(MergeProgress::Paused);
                    }
                    let limit = pending.min(budget.remaining());
                    let written = w.flush_chunked(limit).map_err(MergeError::Write)?;
                    budget.add_written(written);
                    self.work_done = self.work_done.saturating_add(written);
                    if w.pending_write_bytes() > 0 {
                        return Ok(MergeProgress::Paused);
                    }
                }
            }

            // 3. Pull the next merged entry (either carried over across a run
            //    split pause or read lazily under the remaining budget).
            let next_entry = if let Some(entry) = self.pending_entry.take() {
                Some(entry)
            } else if let Some(iter) = self.iter.as_mut() {
                match iter.next_owned_budgeted(budget.remaining(), budget.allow_oversized()) {
                    Ok(MergeNext::Entry(entry, read)) => {
                        budget.add_read(read);
                        self.work_done = self.work_done.saturating_add(read);
                        Some(entry)
                    }
                    Ok(MergeNext::Paused(read)) => {
                        budget.add_read(read);
                        self.work_done = self.work_done.saturating_add(read);
                        return Ok(MergeProgress::Paused);
                    }
                    Ok(MergeNext::Done(read)) => {
                        budget.add_read(read);
                        self.work_done = self.work_done.saturating_add(read);
                        self.iter = None;
                        None
                    }
                    Err(err) => {
                        self.iter = None;
                        return Err(MergeError::Read(err));
                    }
                }
            } else {
                None
            };

            let Some((key, val)) = next_entry else {
                if let Some(w) = self.writer.as_mut() {
                    if let Err(err) = w.start_finish() {
                        let run = w.run();
                        return Err(MergeError::Finish { run, err });
                    }
                    self.writer_finishing = true;
                    continue;
                }
                return Ok(MergeProgress::ReadyToCommit(self.take_completed()));
            };

            // 4. Split output run when the next entry would cross `run_bytes`.
            let val_len = val.as_deref().map(<[u8]>::len);
            if let Some(w) = self.writer.as_mut()
                && !w.has_room_for(key.len(), val_len)
            {
                self.pending_entry = Some((key, val));
                if let Err(err) = w.start_finish() {
                    let run = w.run();
                    return Err(MergeError::Finish { run, err });
                }
                self.writer_finishing = true;
                continue;
            }

            if self.writer.is_none() {
                let run_num = alloc_run().map_err(MergeError::Write)?;
                let w = RunWriter::create(
                    Arc::clone(dir),
                    run_num,
                    self.first_lsn,
                    self.last_lsn,
                    self.run_cfg,
                )
                .map_err(MergeError::Write)?;
                self.writer = Some(w);
            }

            if let Some(w) = self.writer.as_mut() {
                w.push_deferred(&key, val.as_deref())
                    .map_err(MergeError::Write)?;
            }
        }
    }
}
