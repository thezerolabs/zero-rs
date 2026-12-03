//! The store itself: a commit, step by step, and the bounds that hold
//! whatever the store behind the table does.

use std::mem;
use std::sync::Arc;
use std::time::Instant;

use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::Dir;

use super::back::{Back, BackError, BackSettings, Identity, JournalMark};
use super::config::DiskViewConfig;
use super::journal::{AppendError, Journal, JournalSettings};
use super::mem_back::{MemBack, MemBackDisk};
use super::reader::{Shared, State};
use super::table::{Account, Table, growth};
use crate::util::{le_u32, le_u64, stopped};

/// The bytes of a record before its entries: the checkpoint and the two
/// counts.
const RECORD_FIXED: usize = 16;

/// Appends the record of `batch` committed at `checkpoint`: the checkpoint,
/// the number of puts and of deletes, each put as the lengths of its key
/// and value and then both, each delete as the length of its key and the
/// key. Numbers are little-endian.
fn encode(out: &mut Vec<u8>, batch: &ViewBatch, checkpoint: Lsn) {
    out.extend_from_slice(&checkpoint.0.to_le_bytes());
    out.extend_from_slice(&(batch.puts.len() as u32).to_le_bytes());
    out.extend_from_slice(&(batch.deletes.len() as u32).to_le_bytes());
    for (key, value) in &batch.puts {
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(value);
    }
    for key in &batch.deletes {
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key);
    }
}

/// Applies `record` to `table` as its commit did, and returns the commit's
/// checkpoint. `None` if the bytes are not a record; the table may then
/// hold a part of it.
fn replay(record: &[u8], table: &mut Table) -> Option<Lsn> {
    if record.len() < RECORD_FIXED {
        return None;
    }
    let checkpoint = le_u64(record, 0);
    let puts = le_u32(record, 8);
    let deletes = le_u32(record, 12);
    let mut rest = &record[RECORD_FIXED..];
    for _ in 0..puts {
        if rest.len() < 8 {
            return None;
        }
        let key = le_u32(rest, 0) as usize;
        let value = le_u32(rest, 4) as usize;
        rest = &rest[8..];
        if rest.len() < key || rest.len() - key < value {
            return None;
        }
        table.put(&rest[..key], &rest[key..key + value]);
        rest = &rest[key + value..];
    }
    for _ in 0..deletes {
        if rest.len() < 4 {
            return None;
        }
        let key = le_u32(rest, 0) as usize;
        rest = &rest[4..];
        if rest.len() < key {
            return None;
        }
        table.delete(&rest[..key]);
        rest = &rest[key..];
    }
    rest.is_empty().then_some(Lsn(checkpoint))
}

/// The error a caller is given for what the store behind, or the journal,
/// reported.
fn told(e: BackError) -> StoreError {
    match e {
        BackError::Store(e) => e,
        BackError::Damage(damage) => StoreError::Corrupt(damage.text()),
    }
}

/// Whether `e` says the disk has no room.
fn no_room(e: &StoreError) -> bool {
    match e {
        StoreError::Full(_) => true,
        StoreError::Io(e) => e.kind() == std::io::ErrorKind::StorageFull,
        _ => false,
    }
}

/// Figures of a [`DiskViewStore`], read with [`DiskViewStore::stats`].
///
/// A size counts an entry as 8 bytes, its key and its value; a deleted key
/// that the table still names counts as an entry with no value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskViewStats {
    /// The size of the table that takes commits.
    pub active_bytes: u64,
    /// The size of the table handed to the store behind and not yet freed.
    /// A reader in the middle of a scan may hold it a little longer than
    /// the store does.
    pub frozen_bytes: u64,
    /// The bytes of journal held: every segment up to the end of what it
    /// holds.
    pub journal_bytes: u64,
    /// The commits that waited for the store behind before they wrote
    /// anything, since the store was opened.
    pub waits: u64,
    /// The time those commits waited, in nanoseconds.
    pub wait_nanos: u64,
    /// The most the two tables held together since the store was opened.
    pub peak_table_bytes: u64,
    /// The most the journal held since the store was opened.
    pub peak_journal_bytes: u64,
    /// The entries the store behind the table holds durably.
    pub back_entries: u64,
    /// Their size.
    pub back_bytes: u64,
    /// The tables the store behind has made its own since the store was
    /// opened.
    pub installs: u64,
    /// The work the store behind owed after the last commit, in bytes.
    pub owed_bytes: u64,
}

/// A [`ViewStore`] for a view larger than memory.
///
/// A commit is written to a journal and synced, then applied to a table in
/// memory. When the table reaches [`DiskViewConfig::table_bytes`] it is
/// handed, whole and sorted, to the store behind it, and a new table takes
/// the commits; once that store holds the table durably, the table and the
/// journal that covered it are let go of. A key is read from the table that
/// takes commits, then from the one handed on, then from the store behind.
///
/// Memory is bounded by the settings, whatever the store behind does: there
/// is never a second table handed on while the first is owed. A commit that
/// would fill the table while one is owed waits for the store behind before
/// it writes anything. The waits and their time are counted
/// ([`DiskViewStats::waits`]).
///
/// When a commit returns an error, nothing that can be read has changed. A
/// failed write or sync stops the store: every later commit is refused,
/// reads go on, and the store must be opened again. A batch over a limit, a
/// checkpoint behind the store's, and a disk with no room for the next
/// segment of the journal are refused without stopping it.
pub struct DiskViewStore {
    shared: Arc<Shared>,
    config: DiskViewConfig,
    journal: Journal,
    back: Box<dyn Back>,
    /// The life of the view the journal's records belong to.
    epoch: u64,
    /// The record the table handed on ends at, while it is owed.
    owed: Option<u64>,
    /// What the journal had taken when the table that takes commits was
    /// begun.
    begun_at: u64,
    failed: bool,
    waits: u64,
    wait_nanos: u64,
    peak_table_bytes: u64,
    peak_journal_bytes: u64,
    owed_bytes: u64,
}

impl DiskViewStore {
    /// Opens the view kept in `dir`, making it if the directory holds
    /// none, over a store behind it that is kept in memory.
    ///
    /// The journal is in `dir`; what the store behind holds is in `back`,
    /// which the caller keeps for as long as the view is to last. Opening
    /// reads the journal, puts back into the table every commit `back`
    /// does not hold, and cuts nothing: what a crash left of a write that
    /// was never acknowledged is passed over where it lies.
    ///
    /// Settings a store cannot be opened with, an identity or a secret
    /// other than the view's, and a journal written with another size of
    /// segment are [`StoreError::Invalid`]. A journal that is damaged is
    /// [`StoreError::Corrupt`], with the place.
    pub fn open(
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
        back: &MemBackDisk,
    ) -> Result<DiskViewStore, StoreError> {
        config.check()?;
        let identity = Identity {
            partition: config.partition,
            projection: config.projection.clone(),
            app_version: config.app_version.clone(),
            cluster: config.cluster,
            reads_only_through_step: config.reads_only_through_step,
        };
        let settings = BackSettings {
            secret: config.journal_secret,
            memory: back.clone(),
        };
        let back = MemBack::open(Arc::clone(&dir), &identity, &settings).map_err(told)?;
        DiskViewStore::over(&*dir, config, Box::new(back))
    }

    /// Opens the front of a view over `back`, which is open.
    fn over(
        dir: &dyn Dir,
        config: DiskViewConfig,
        back: Box<dyn Back>,
    ) -> Result<DiskViewStore, StoreError> {
        let (position, mark) = back.position();
        let settings = JournalSettings {
            secret: config.journal_secret,
            epoch: mark.epoch,
            segment_bytes: config.journal_segment_bytes,
            max_batch_bytes: config.max_batch_bytes,
        };
        // Every record whose checkpoint is past the position the back stands
        // at goes back into the table.
        let mut active = Table::default();
        let mut checkpoint = position;
        let journal = Journal::open(dir, &settings, mark.seq, &mut |_, record| {
            if record.len() >= 8 && le_u64(record, 0) <= position.0 {
                return true;
            }
            match replay(record, &mut active) {
                Some(at) if at >= checkpoint => {
                    checkpoint = at;
                    true
                }
                _ => false,
            }
        })
        .map_err(told)?;

        let account = Arc::new(Account::default());
        account.set_active(active.bytes());
        let state = State {
            active,
            frozen: None,
            version: back.version(),
            checkpoint,
        };
        let mut store = DiskViewStore {
            shared: Arc::new(Shared::new(state, account, config.scan_page_bytes)),
            config,
            journal,
            back,
            epoch: mark.epoch,
            owed: None,
            begun_at: 0,
            failed: false,
            waits: 0,
            wait_nanos: 0,
            peak_table_bytes: 0,
            peak_journal_bytes: 0,
            owed_bytes: 0,
        };
        // A journal left longer than its bound is not left so: the table
        // it filled is handed on before the first commit.
        if store.full() && store.back.ready() {
            store.hand_on().map_err(told)?;
        }
        store.note_peaks();
        Ok(store)
    }

    /// Whether the store has stopped after a failed write or sync. Commits
    /// are then refused until it is opened again.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// The store's figures.
    pub fn stats(&self) -> DiskViewStats {
        let back = self.back.stats();
        DiskViewStats {
            active_bytes: self.shared.account.active(),
            frozen_bytes: self.shared.account.frozen(),
            journal_bytes: self.journal.bytes(),
            waits: self.waits,
            wait_nanos: self.wait_nanos,
            peak_table_bytes: self.peak_table_bytes,
            peak_journal_bytes: self.peak_journal_bytes,
            back_entries: back.entries,
            back_bytes: back.bytes,
            installs: back.installs,
            owed_bytes: self.owed_bytes,
        }
    }

    /// Reads everything the store behind the table holds and checks it.
    /// Returns the position that store stands at: what was checked holds
    /// every change up to it. The tables in memory and the journal are not
    /// read.
    pub fn check(&self) -> Result<Lsn, StoreError> {
        let version = Arc::clone(&self.shared.read().version);
        for part in 0..version.parts() {
            version.check(part).map_err(told)?;
        }
        Ok(version.position())
    }

    /// Copies what the store behind the table holds durably into `to` and
    /// syncs it. Returns the position the copy stands at: it holds every
    /// change up to that position and none after it. The commits after it
    /// are in the journal, which is not copied.
    pub fn backup(&self, to: &dyn Dir) -> Result<Lsn, StoreError> {
        let info = self.back.backup(to, None).map_err(told)?;
        if info.mark.epoch != self.epoch || info.mark.seq > self.journal.last() {
            return Err(StoreError::Corrupt(format!(
                "the copy stands at record {} of epoch {} of the journal, whose last record is \
                 {} of epoch {}",
                info.mark.seq,
                info.mark.epoch,
                self.journal.last(),
                self.epoch
            )));
        }
        Ok(info.position)
    }

    /// Checks `batch` against the limits and returns the size of its
    /// record.
    fn check_batch(&self, batch: &ViewBatch) -> Result<usize, StoreError> {
        let config = &self.config;
        let key_too_long = |key: &[u8]| {
            StoreError::Invalid(format!(
                "a key of {} bytes is over the limit of {} bytes",
                key.len(),
                config.max_key_bytes
            ))
        };
        let mut size = RECORD_FIXED as u64;
        for (key, value) in &batch.puts {
            if key.len() > config.max_key_bytes {
                return Err(key_too_long(key));
            }
            if value.len() > config.max_value_bytes {
                return Err(StoreError::Invalid(format!(
                    "a value of {} bytes is over the limit of {} bytes",
                    value.len(),
                    config.max_value_bytes
                )));
            }
            size = size.saturating_add(8 + key.len() as u64 + value.len() as u64);
        }
        for key in &batch.deletes {
            if key.len() > config.max_key_bytes {
                return Err(key_too_long(key));
            }
            size = size.saturating_add(4 + key.len() as u64);
        }
        if size > config.max_batch_bytes as u64 {
            return Err(StoreError::Invalid(format!(
                "a batch of {size} bytes is over the limit of {} bytes",
                config.max_batch_bytes
            )));
        }
        Ok(size as usize)
    }

    /// The bytes of journal behind the table that takes commits.
    fn behind(&self) -> u64 {
        self.journal.written_bytes().saturating_sub(self.begun_at)
    }

    /// Whether the table that takes commits is to be handed on: it has
    /// reached its size, or the journal behind it has reached its bound.
    fn full(&self) -> bool {
        self.shared.account.active() >= self.config.table_bytes
            || self.behind() >= self.config.journal_bound()
    }

    /// Whether a batch that may add `grows` bytes to the table, and whose
    /// record takes `record` bytes of journal, would leave the table to be
    /// handed on.
    fn would_fill(&self, grows: u64, record: u64) -> bool {
        self.shared.account.active().saturating_add(grows) >= self.config.table_bytes
            || self.behind().saturating_add(record) >= self.config.journal_bound()
    }

    /// Freezes the table that takes commits and hands it to the store
    /// behind, which is ready for it. A new table takes the commits.
    fn hand_on(&mut self) -> Result<(), BackError> {
        let seq = self.journal.last();
        let (table, upto) = {
            let mut state = self.shared.write();
            let table = mem::take(&mut state.active).freeze(&self.shared.account);
            state.frozen = Some(Arc::clone(&table));
            self.shared.account.set_active(0);
            (table, state.checkpoint)
        };
        self.owed = Some(seq);
        self.begun_at = self.journal.written_bytes();
        let mark = JournalMark {
            epoch: self.epoch,
            seq,
        };
        self.back.install(table, upto, mark)
    }

    /// Once the store behind holds the table handed on: readers pass from
    /// the table to that store in one step, and the journal that covered
    /// the table is let go of.
    fn settle(&mut self) -> Result<(), StoreError> {
        let Some(seq) = self.owed else {
            return Ok(());
        };
        let (_, mark) = self.back.position();
        if mark.seq < seq {
            return Ok(());
        }
        let version = self.back.version();
        let freed = {
            let mut state = self.shared.write();
            (
                mem::replace(&mut state.version, version),
                state.frozen.take(),
            )
        };
        // Freed here, not under the lock: a large table takes a while.
        drop(freed);
        self.owed = None;
        self.journal.release(mark.seq)
    }

    /// What a commit does once it is durable and applied: hands the table
    /// on if it is full, has the store behind do its share of work, and
    /// looks after the journal.
    fn maintain(&mut self) -> Result<(), BackError> {
        if self.full() && self.back.ready() {
            self.hand_on()?;
        }
        let owed = self.back.step(self.config.step_cap_bytes)?;
        self.owed_bytes = owed.bytes;
        self.settle()?;
        self.journal.tend()?;
        Ok(())
    }

    /// Keeps the largest sizes seen.
    fn note_peaks(&mut self) {
        let account = &self.shared.account;
        let tables = account.active().saturating_add(account.frozen());
        self.peak_table_bytes = self.peak_table_bytes.max(tables);
        self.peak_journal_bytes = self.peak_journal_bytes.max(self.journal.bytes());
    }
}

impl ViewStore for DiskViewStore {
    fn checkpoint(&self) -> Lsn {
        self.shared.checkpoint()
    }

    /// Applies `batch` and moves the checkpoint, durably and as one.
    ///
    /// A checkpoint below the current one, a key or value over its limit
    /// and a batch over its limit are [`StoreError::Invalid`]; none of
    /// them stops the store or changes anything. The checkpoint may stay
    /// where it is. When this returns an error, nothing that can be read
    /// has changed.
    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        let current = self.shared.checkpoint();
        if checkpoint < current {
            return Err(StoreError::Invalid(format!(
                "a commit at checkpoint {checkpoint} is behind the current checkpoint {current}"
            )));
        }
        let size = self.check_batch(batch)?;
        if batch.is_empty() && checkpoint == current {
            return Ok(());
        }

        // The one place a commit waits for more than its own sync: the
        // table this batch would fill cannot be handed on while the one
        // before it is owed, and a second table is never frozen.
        if !self.back.ready() && self.would_fill(growth(batch), self.journal.record_bytes(size)) {
            let began = Instant::now();
            let waited = self.back.wait();
            let nanos = u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.waits += 1;
            self.wait_nanos = self.wait_nanos.saturating_add(nanos);
            let settled = match waited {
                Ok(()) => self.settle(),
                // No room on the disk: nothing was written, and the store
                // goes on.
                Err(BackError::Store(e)) if no_room(&e) => return Err(e),
                Err(e) => Err(told(e)),
            };
            if let Err(e) = settled {
                self.failed = true;
                return Err(e);
            }
        }

        let written = self.journal.append(|out| encode(out, batch, checkpoint));
        match written {
            Ok(_) => {}
            Err(AppendError::Refused(e)) => return Err(e),
            Err(AppendError::Failed(e)) => {
                self.failed = true;
                return Err(e);
            }
        }
        {
            let mut state = self.shared.write();
            state.active.apply(batch);
            state.checkpoint = checkpoint;
            self.shared.account.set_active(state.active.bytes());
        }
        self.note_peaks();

        // The commit is durable and can be read. What fails from here on
        // stops the store and does not fail the commit: a commit that
        // returns an error has changed nothing.
        if self.maintain().is_err() {
            self.failed = true;
        }
        self.note_peaks();
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.shared.get(key).map_err(told)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.shared.scan(prefix, visit).map_err(told)
    }
}
