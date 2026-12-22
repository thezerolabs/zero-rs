//! The store itself: a commit, step by step, and the bounds that hold
//! whatever the store behind the table does.

use std::hash::{BuildHasher, RandomState};
use std::io;
use std::mem;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{Clock, Dir, DirLock, SystemClock};

use super::back::{Back, BackError, BackupInfo, Damage, FoundBy, Identity, JournalMark, LogAnchor};
use super::backup::{
    self, BackupMailbox, BackupResult, BackupTarget, DiskViewHandle, OnlineJournalMeta,
    backup_dir_name,
};
use super::block::DataBlockBuilder;
use super::check::{self, CheckReport, LogPositionConfirmation};
use super::config::DiskViewConfig;
use super::journal::{self, AppendError, Journal, JournalSettings};
use super::manifest::{
    MANIFEST_TMP, MAX_LEVELS, is_zero_manifest_name, parse_manifest_name, read_manifest_header,
};
use super::mark::{self, Health};
#[cfg(any(test, feature = "simulator"))]
use super::mem_back::{MemBack, MemBackDisk, MemBackSettings};
use super::pace::Pacer;
use super::reader::{Reader, Shared, State};
use super::restore::{self, LogOracle, RestoreReport};
use super::run::{parse_run_name, parse_run_tmp_name};
use super::runs::{RunBack, RunBackSettings, is_zero_run_name};
#[cfg(any(test, feature = "simulator"))]
use super::runs::{RunsUnderTest, TestRunBack, TestRunSettings};
use super::state_back::{
    StateBack, StateBackSettings, StateViewResources, default_resources, recorded_state_secret,
};
#[cfg(any(test, feature = "simulator"))]
use super::state_back::{StateRunsUnderTest, TestStateBack, TestStateSettings};
use super::table::{Account, Table, growth};
use crate::util::{le_u32, le_u64, stopped};

/// The lock file name in a view directory, matching `DirStorage` and offline
/// view/dir tools.
const LOCK_NAME: &str = "lock";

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

/// Validates the binary encoding of a journal record without allocating a
/// table, returning its checkpoint on success.
pub(crate) fn validate_record(record: &[u8]) -> Option<Lsn> {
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
        rest = &rest[key..];
    }
    rest.is_empty().then_some(Lsn(checkpoint))
}

fn clone_store_error(err: &StoreError) -> StoreError {
    match err {
        StoreError::Io(e) => StoreError::Io(io::Error::new(e.kind(), e.to_string())),
        StoreError::Corrupt(s) => StoreError::Corrupt(s.clone()),
        StoreError::NotFound => StoreError::NotFound,
        StoreError::Invalid(s) => StoreError::Invalid(s.clone()),
        StoreError::Full(s) => StoreError::Full(s.clone()),
        StoreError::NotHeld(p) => StoreError::NotHeld(*p),
        other => StoreError::Invalid(other.to_string()),
    }
}

/// The view as an error names it.
fn view_name(config: &DiskViewConfig) -> String {
    format!(
        "the view {:?} of partition {}",
        config.projection, config.partition
    )
}

/// Figures of a [`DiskViewStore`], read with [`DiskViewStore::stats`].
///
/// A size counts an entry as 8 bytes, its key and its value; a deleted key
/// that the table still names counts as an entry with no value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiskViewStats {
    /// The size of the table that takes commits.
    pub active_bytes: u64,
    /// The size of the table handed to the store behind and not yet freed.
    /// A reader that is gathering a page of a scan may hold it a little
    /// longer than the store does; none holds it while a visitor runs.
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
    /// The entries the store behind the table holds durably. An estimate:
    /// that store may count a key more than once.
    pub back_entries: u64,
    /// Their size; an estimate, as their count is.
    pub back_bytes: u64,
    /// The tables the store behind has made its own since the store was
    /// opened.
    pub installs: u64,
    /// The work the store behind owed after the last commit or the last
    /// [`DiskViewStore::step`], in bytes.
    pub owed_bytes: u64,
    /// Number of durable sorted runs currently held in each level (`0..8`).
    pub level_runs: [u64; MAX_LEVELS as usize],
    /// Total on-disk bytes held by durable sorted runs in each level (`0..8`).
    pub level_bytes: [u64; MAX_LEVELS as usize],
    /// Completed rewriting merge jobs since the store was opened.
    pub merges: u64,
    /// Completed manifest-only level promotions since the store was opened.
    pub moves: u64,
    /// Cumulative sorted-run bytes read by merge jobs since the store was opened.
    pub work_read_bytes: u64,
    /// Cumulative sorted-run bytes written by flushes and merges since the store was opened.
    pub work_written_bytes: u64,
    /// Unpaid pacing work credit currently carried forward to subsequent commits.
    pub carried_work_bytes: u64,
    /// Exact bytes currently held in the sorted-run block cache across both
    /// shares (`cache_meta_bytes + cache_data_bytes`), always at most
    /// [`DiskViewConfig::cache_bytes`].
    pub cache_bytes: u64,
    /// Exact bytes currently held in the metadata share of the block cache
    /// (top index, filter, and index blocks).
    pub cache_meta_bytes: u64,
    /// Exact bytes currently held in the data share of the block cache.
    pub cache_data_bytes: u64,
    /// Highest total bytes held in the block cache since the store was opened,
    /// always at most [`DiskViewConfig::cache_bytes`].
    pub peak_cache_bytes: u64,
    /// Block cache lookups satisfied without disk I/O since open.
    pub cache_hits: u64,
    /// Block cache lookups that missed and read from disk since open (excluding
    /// merge and check reads, which bypass the cache).
    pub cache_misses: u64,
    /// Metadata blocks evicted for capacity by other metadata blocks since open.
    pub cache_meta_evictions: u64,
    /// Data blocks evicted for capacity by data blocks or metadata reclamation
    /// since open.
    pub cache_data_evictions: u64,
    /// Blocks not admitted to the cache because caching is disabled or the
    /// block exceeded its available share bound.
    pub cache_bypasses: u64,
    /// Per-run point-lookup probes rejected as absent by a Bloom filter without
    /// reading index or data blocks.
    pub filter_rejects: u64,
    /// Point lookups that performed more than one sorted-run disk read since open.
    pub multi_read_lookups: u64,
    /// Open sorted-run file handles currently retained in the handle cache,
    /// always at most [`DiskViewConfig::open_files`].
    pub open_files: u64,
    /// Open sorted-run file handles evicted to stay within
    /// [`DiskViewConfig::open_files`].
    pub open_file_evictions: u64,
    /// The times damage was found in the view, a mark found at open
    /// counting as one. Only the first is written down.
    pub findings: u64,
    /// Cumulative count of damage marks removed offline after a clean full
    /// check and log chain-hash confirmation (`MARKS_CLEARED`), read at open.
    pub marks_cleared: u64,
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
///
/// Damage is stored data that fails its check where a write cut short
/// cannot be the cause. Whoever finds it, the store or one of its readers,
/// records it in the view's directory before the error is returned: the
/// file `DAMAGE`. From then on every call but [`ViewStore::checkpoint`] is
/// refused with one text, [`StoreError::Corrupt`], that names the view,
/// the file, the unit, what found the damage and when, in this run and
/// after every later open: opening a view that is marked gives a store in
/// that state, and reads the mark and nothing else of the view.
/// [`DiskViewStore::damage`] gives the text. The store never removes the
/// mark; the repair is the operator's.
///
/// Under default features (without `feature = "simulator"`), the in-memory
/// test backend (`MemBackDisk`) and `DiskViewStore::open` are omitted:
#[cfg_attr(
    not(feature = "simulator"),
    doc = "```compile_fail\nuse zero_rs_store::dview::{DiskViewStore, MemBackDisk};\nlet _: fn(MemBackDisk) = |_| {};\nlet _ = DiskViewStore::open;\n```"
)]
#[cfg_attr(
    feature = "simulator",
    doc = "```no_run\nuse zero_rs_store::dview::{DiskViewStore, MemBackDisk};\nlet _: fn(MemBackDisk) = |_| {};\nlet _ = DiskViewStore::open;\n```"
)]
pub struct DiskViewStore {
    /// What the store shares with its readers: the tables, and what is
    /// known of damage.
    shared: Arc<Shared>,
    /// Bounded single-slot request mailbox shared with [`DiskViewHandle`].
    mailbox: Arc<BackupMailbox>,
    /// Immutable journal metadata shared with [`DiskViewHandle`] for online checks.
    journal_meta: OnlineJournalMeta,
    /// All that takes a commit. A store has none when it reads nothing of
    /// its view: the view was marked as damaged, or was found damaged
    /// while it was opened.
    front: Option<Front>,
    /// Exclusive directory lock held while this store or any of its readers lives.
    lock: Arc<Option<DirLock>>,
    /// The commits this store has taken since it was opened.
    commits: u64,
}

impl Drop for DiskViewStore {
    fn drop(&mut self) {
        self.mailbox.close();
    }
}

/// The journal, the store behind and the bounds: all of a store that takes
/// a commit.
struct Front {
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
    pacer: Pacer,
}

/// The journal secret a store opened with `config` seals under (D603).
/// A secret `config` sets, any but 0, is taken as it is, and a view made
/// under another is refused at open as before. With none set, a view that
/// exists keeps the one its back recorded when it was made (`recorded`):
/// 0 for a view made under the default by a build before this one. A new
/// view draws one at random, never 0.
fn journal_secret_for(config: &DiskViewConfig, recorded: Option<u64>) -> u64 {
    if config.journal_secret != 0 {
        return config.journal_secret;
    }
    recorded.unwrap_or_else(fresh_journal_secret)
}

/// A journal secret drawn at random, never 0: what a keyed hash makes of
/// the time under keys the standard library draws from the operating
/// system's source of randomness for its hash maps, as a log draws its own.
fn fresh_journal_secret() -> u64 {
    loop {
        let secret = RandomState::new().hash_one(SystemTime::now());
        if secret != 0 {
            return secret;
        }
    }
}

/// The journal secret the view of sorted runs in `dir` recorded in its
/// newest manifest, or `None` where `dir` holds no manifest: where a view
/// is still to be made. A manifest whose header cannot be read gives 0, and
/// the open that follows records the damage it finds.
fn recorded_run_secret(dir: &dyn Dir) -> Result<Option<u64>, StoreError> {
    let Some(highest) = dir
        .list()?
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
    else {
        return Ok(None);
    };
    match read_manifest_header(dir, highest) {
        Ok(header) => Ok(Some(le_u64(&header.journal_secret, 0))),
        Err(StoreError::Io(e)) if e.kind() != io::ErrorKind::NotFound => Err(StoreError::Io(e)),
        Err(_) => Ok(Some(0)),
    }
}

impl DiskViewStore {
    /// Opens the view kept in `dir`, making it if the directory holds
    /// none, over a store behind it that is kept in memory.
    ///
    /// The journal is in `dir`; what the store behind holds is in `back`,
    /// which the caller keeps for as long as the view is to last. Opening
    /// reads the journal, puts back into the table every commit `back`
    /// does not hold, and cuts nothing: what a crash left of a write that
    /// was never acknowledged is passed over where it lies. If nothing
    /// written after the last record vouches for it, opening writes that
    /// record a second time and syncs it before it returns, so that every
    /// commit it gives back is durable before another is acknowledged on
    /// top of it.
    ///
    /// Settings a store cannot be opened with, an identity or a secret
    /// other than the view's, and a journal written with another size of
    /// segment are [`StoreError::Invalid`].
    ///
    /// One store at a time may have a view open: opening acquires an exclusive
    /// lock on `"lock"` via [`Dir::lock_anywhere`], failing with
    /// [`StoreError::Io`] ([`io::ErrorKind::WouldBlock`]) while another store
    /// or reader in this process or another holds it. A reader of a store that
    /// was dropped keeps the lock held while it lives, because it may record
    /// damage it finds.
    ///
    /// A view that is marked as damaged is opened all the same: the store
    /// that is returned refuses every call by the damage's name, and
    /// nothing of the view but the mark was read. Damage that opening
    /// itself finds, in the journal or by the store behind, is recorded
    /// first and gives the same store. [`DiskViewStore::damage`] says
    /// which store was returned.
    #[cfg(any(test, feature = "simulator"))]
    #[doc(hidden)]
    pub fn open(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
        back: &MemBackDisk,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, back.made_secret());
        let settings = MemBackSettings {
            secret: config.journal_secret,
            disk: back.clone(),
        };
        DiskViewStore::over::<MemBack>(dir, config, &settings, Arc::new(SystemClock::new()))
    }

    /// Opens the view kept in `dir` over immutable on-disk sorted runs and a
    /// sequential manifest, creating an empty view if `dir` holds none.
    ///
    /// A marked view (`DAMAGE` or `DAMAGE.tmp`) opens in a refusing state
    /// without reading runs or the journal and without removing any file.
    /// Runs or a journal with no manifest, a corrupt highest-generation
    /// manifest, or a manifest naming a missing run are recorded in `DAMAGE`
    /// and opened in the same refusing state.
    pub fn open_runs(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, recorded_run_secret(&*dir)?);
        let settings = RunBackSettings::from_config(&config);
        DiskViewStore::over::<RunBack>(dir, config, &settings, Arc::new(SystemClock::new()))
    }

    /// Opens the view kept in `dir` over sorted runs using an explicit `clock`
    /// to timestamp damage marks.
    pub fn open_runs_with_clock(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, recorded_run_secret(&*dir)?);
        let settings = RunBackSettings::from_config(&config);
        DiskViewStore::over::<RunBack>(dir, config, &settings, clock)
    }

    /// Opens the view kept in `dir` over sorted runs wrapped by `hooks` for
    /// the generic front test suites.
    #[cfg(any(test, feature = "simulator"))]
    pub(crate) fn open_runs_under_test(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
        hooks: &RunsUnderTest,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, recorded_run_secret(&*dir)?);
        let settings = TestRunSettings {
            inner: RunBackSettings::from_config(&config),
            hooks: hooks.clone(),
        };
        DiskViewStore::over::<TestRunBack>(dir, config, &settings, Arc::new(SystemClock::new()))
    }

    /// Opens the view kept in `dir` over `zero-rs-state` sorted runs with
    /// 15+1 XOR parity, creating an empty view if `dir` holds none.
    pub fn open_state(
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
    ) -> Result<DiskViewStore, StoreError> {
        let resources = default_resources(&config);
        DiskViewStore::open_state_with_resources(dir, config, &resources)
    }

    /// Opens the view kept in `dir` over `zero-rs-state` sorted runs sharing
    /// the node-wide [`StateViewResources`] (shared block cache, merge pacer,
    /// device counters, and clock).
    pub fn open_state_with_resources(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
        resources: &StateViewResources,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, recorded_state_secret(&*dir)?);
        let settings = StateBackSettings::from_config(&config, resources.clone());
        let clock = Arc::clone(resources.clock());
        DiskViewStore::over::<StateBack>(dir, config, &settings, clock)
    }

    /// Opens the view kept in `dir` over `zero-rs-state` sorted runs wrapped
    /// by `hooks` for the generic front test suites.
    #[cfg(any(test, feature = "simulator"))]
    pub(crate) fn open_state_under_test(
        dir: Arc<dyn Dir>,
        mut config: DiskViewConfig,
        hooks: &StateRunsUnderTest,
    ) -> Result<DiskViewStore, StoreError> {
        config.journal_secret = journal_secret_for(&config, recorded_state_secret(&*dir)?);
        let resources = default_resources(&config);
        let settings = TestStateSettings {
            inner: StateBackSettings::from_config(&config, resources.clone()),
            hooks: hooks.clone(),
        };
        let clock = Arc::clone(resources.clock());
        DiskViewStore::over::<TestStateBack>(dir, config, &settings, clock)
    }

    /// Opens the view kept in `dir` over a store behind it of kind `B`.
    /// `clock` gives the time a finding of damage is recorded with.
    fn over<B: Back + 'static>(
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
        settings: &B::Settings,
        clock: Arc<dyn Clock>,
    ) -> Result<DiskViewStore, StoreError> {
        config.check()?;
        let (lock, _) = dir.lock_anywhere(LOCK_NAME)?;
        let lock = Arc::new(lock);
        // The mark first: of a view that is marked nothing else is read except
        // its backup header (for the log pin) and the marks-cleared counter.
        let (health, marked) = Health::open(Arc::clone(&dir), clock, view_name(&config))?;
        if let Some(checkpoint) = marked {
            return Ok(DiskViewStore::unread_from_dir(
                health, checkpoint, &config, &*dir, None, lock,
            ));
        }

        // Reject invalid journal segment sizes before the backend creates files.
        let precheck = JournalSettings {
            secret: config.journal_secret,
            epoch: 1,
            segment_bytes: config.journal_segment_bytes,
            max_batch_bytes: config.max_batch_bytes,
        };
        journal::check_settings(&*dir, &precheck)?;
        mark::check_marks_cleared_version(&*dir)?;

        let identity = Identity {
            partition: config.partition,
            name: config.projection.clone(),
            app_version: config.app_version.clone(),
            cluster: config.cluster,
            declared: u8::from(config.reads_only_through_step),
        };
        let back = match B::open(Arc::clone(&dir), &identity, settings) {
            Ok(back) => back,
            Err(BackError::Store(e)) => return Err(e),
            Err(BackError::Damage(damage)) => {
                health.record(damage, Lsn(0));
                return Ok(DiskViewStore::unread_from_dir(
                    health,
                    Lsn(0),
                    &config,
                    &*dir,
                    None,
                    lock,
                ));
            }
        };
        let (position, mark) = back.position();
        let journal_settings = JournalSettings {
            secret: config.journal_secret,
            epoch: mark.epoch,
            segment_bytes: config.journal_segment_bytes,
            max_batch_bytes: config.max_batch_bytes,
        };
        // Every record after the one the back holds everything up to goes
        // back into the table, whatever its checkpoint: a commit may leave
        // the checkpoint where it is.
        let mut active = Table::default();
        let mut checkpoint = position;
        let opened = Journal::open(
            &*dir,
            &journal_settings,
            mark.seq,
            back.unit_bytes(),
            &mut |_, record| match replay(record, &mut active) {
                Some(at) if at >= checkpoint => {
                    checkpoint = at;
                    true
                }
                _ => false,
            },
        );
        let journal = match opened {
            Ok(journal) => journal,
            Err(BackError::Store(e)) => return Err(e),
            Err(BackError::Damage(damage)) => {
                // Every record before the damage was whole: the view stood
                // at the checkpoint of the last of them.
                health.record(damage, checkpoint);
                return Ok(DiskViewStore::unread_from_dir(
                    health,
                    checkpoint,
                    &config,
                    &*dir,
                    back.manifest_generation(),
                    lock,
                ));
            }
        };
        // Guard against a directory wrapper that cannot probe `journal/`
        // without creating it: a freshly initialized backend with pre-existing
        // journal segments means the manifest was lost (damage, not empty).
        if back.created_fresh() && journal.had_segments() {
            health.record(
                Damage {
                    found_by: FoundBy::Open,
                    file: 0,
                    unit: 0,
                    first: Lsn(0),
                    last: Lsn(0),
                    expected: 0,
                    found: 0,
                },
                Lsn(0),
            );
            return Ok(DiskViewStore::unread_from_dir(
                health,
                Lsn(0),
                &config,
                &*dir,
                back.manifest_generation(),
                lock,
            ));
        }

        let marks_cleared = match mark::read_marks_cleared(&*dir) {
            Ok(count) => count,
            Err(StoreError::Corrupt(_)) => {
                health.record(
                    Damage {
                        found_by: FoundBy::Open,
                        file: 0,
                        unit: 0,
                        first: Lsn(0),
                        last: checkpoint,
                        expected: 0,
                        found: 0,
                    },
                    checkpoint,
                );
                return Ok(DiskViewStore::unread_from_dir(
                    health,
                    checkpoint,
                    &config,
                    &*dir,
                    back.manifest_generation(),
                    lock,
                ));
            }
            Err(e) => return Err(e),
        };
        let pin = if back.created_fresh() {
            None
        } else {
            backup::probe_latest_pin(&*dir, back.manifest_generation()).0
        };

        // What the journal held when none of it went back into the table
        // is not behind the table: the store behind holds all of it.
        let begun_at = if journal.last() > mark.seq {
            0
        } else {
            journal.written_bytes()
        };
        let account = Arc::new(Account::default());
        account.set_active(active.bytes());
        let journal_meta = OnlineJournalMeta {
            secret: config.journal_secret,
            segment_bytes: config.journal_segment_bytes,
        };
        let state = State {
            active,
            frozen: None,
            version: back.version(),
            checkpoint,
            journal_seq: journal.last(),
            back_mark: mark,
        };
        let shared = Arc::new(Shared::new(
            state,
            account,
            health,
            config.scan_page_bytes,
            pin,
            marks_cleared,
        ));
        let pacer = Pacer::new(config.pace, config.step_cap_bytes);
        let mut front = Front {
            shared: Arc::clone(&shared),
            config,
            journal,
            back: Box::new(back),
            epoch: mark.epoch,
            owed: None,
            begun_at,
            failed: false,
            waits: 0,
            wait_nanos: 0,
            peak_table_bytes: 0,
            peak_journal_bytes: 0,
            owed_bytes: 0,
            pacer,
        };
        // A journal left longer than its bound is not left so: the table
        // it filled is handed on before the first commit.
        if front.may_hand_on() {
            match front.hand_on() {
                Ok(()) => {}
                Err(BackError::Store(e)) => return Err(e),
                Err(BackError::Damage(damage)) => {
                    shared.health.record(damage, checkpoint);
                }
            }
        }
        front.owed_bytes = front.back.stats().owed_bytes;
        front.note_peaks();
        Ok(DiskViewStore {
            shared,
            mailbox: Arc::new(BackupMailbox::default()),
            journal_meta,
            front: Some(front),
            lock,
            commits: 0,
        })
    }

    /// A store over a view of which nothing is read, because `health`
    /// knows it to be damaged. It answers `checkpoint`, `damage`, `pin`, and
    /// `marks_cleared` and refuses every other call. Reads only the backup
    /// header (for the pin) and `MARKS_CLEARED`, never runs or the journal,
    /// and never fails on corrupt metadata.
    fn unread_from_dir(
        health: Health,
        checkpoint: Lsn,
        config: &DiskViewConfig,
        dir: &dyn Dir,
        known_gen: Option<u64>,
        lock: Arc<Option<DirLock>>,
    ) -> DiskViewStore {
        let (marks_cleared, mc_note) = mark::read_marks_cleared_best_effort(dir);
        let fallback_gen = known_gen.or_else(|| {
            dir.list()
                .ok()
                .and_then(|names| names.iter().filter_map(|n| parse_manifest_name(n)).max())
        });
        let (pin, pin_note) = backup::probe_latest_pin(dir, fallback_gen);
        if let Some(note) = mc_note {
            health.append_note(&note);
        }
        if let Some(note) = pin_note {
            health.append_note(&note);
        }
        let shared = Shared::new(
            State::unread(checkpoint),
            Arc::new(Account::default()),
            health,
            config.scan_page_bytes,
            pin,
            marks_cleared,
        );
        DiskViewStore {
            shared: Arc::new(shared),
            mailbox: Arc::new(BackupMailbox::default()),
            journal_meta: OnlineJournalMeta {
                secret: config.journal_secret,
                segment_bytes: config.journal_segment_bytes,
            },
            front: None,
            lock,
            commits: 0,
        }
    }

    /// What is said of damage by the mark of the view kept in `dir`,
    /// without opening the view: the text a store opened over it would
    /// refuse every call with, or `None` for a view that is not marked.
    /// `config` gives the names the text calls the view by.
    pub fn damage_at(dir: &dyn Dir, config: &DiskViewConfig) -> Result<Option<String>, StoreError> {
        Ok(mark::text_at(dir, &view_name(config))?)
    }

    /// The damage the view is known to have: the text every call is
    /// refused with, or `None` while none is known.
    pub fn damage(&self) -> Option<String> {
        self.shared.health.text()
    }

    /// Whether the store has stopped after a failed write or sync, that of
    /// a mark of damage included. Commits are then refused until it is
    /// opened again.
    pub fn is_failed(&self) -> bool {
        self.shared.health.stopped()
            || self
                .front
                .as_ref()
                .is_some_and(|front| front.failed || front.back.is_stopped())
    }

    /// The store's figures. A store that reads nothing of its view has
    /// none but the findings of damage and the count of marks cleared offline.
    pub fn stats(&self) -> DiskViewStats {
        let stats = match &self.front {
            Some(front) => front.stats(),
            None => DiskViewStats::default(),
        };
        DiskViewStats {
            findings: self.shared.health.findings(),
            marks_cleared: self.shared.marks_cleared(),
            ..stats
        }
    }

    /// Returns a cloneable, thread-safe handle for requesting online backups
    /// and running online uncached checks on this store.
    ///
    /// Applications take this handle inside the view constructor closure before
    /// handing the store to the runtime.
    pub fn handle(&self) -> DiskViewHandle {
        DiskViewHandle {
            shared: Arc::clone(&self.shared),
            mailbox: Arc::clone(&self.mailbox),
            journal_meta: self.journal_meta,
        }
    }

    /// Checkpoint position `P` of the newest complete hard-linked backup in
    /// the view directory, or `None` when none exists (or its header failed its
    /// check). Available even on a marked store so the log pin holds while out
    /// of service.
    pub fn pin(&self) -> Option<Lsn> {
        self.shared.pin()
    }

    /// Cumulative durable count of damage marks removed via offline full check
    /// (`MARKS_CLEARED`), read at open (including when marked).
    pub fn marks_cleared(&self) -> u64 {
        self.shared.marks_cleared()
    }

    /// Reads the durable count of damage marks cleared offline in `dir` without
    /// opening the view. Returns `0` when `MARKS_CLEARED` is absent.
    pub fn marks_cleared_at(dir: &dyn Dir) -> Result<u64, StoreError> {
        mark::read_marks_cleared(dir)
    }

    /// Reads everything the store behind the table holds and checks it.
    /// Returns the position that store stands at: what was checked holds
    /// every change up to it. The tables in memory and the journal are not
    /// read. Damage it finds is recorded before the error is returned.
    pub fn check(&self) -> Result<Lsn, StoreError> {
        self.shared.health.refuse()?;
        let version = Arc::clone(&self.shared.read().version);
        for part in 0..version.parts() {
            version.check(part).map_err(|e| self.shared.tell(e))?;
        }
        Ok(version.position())
    }

    /// Runs a full online uncached check of the manifest, every run of a fixed
    /// pinned version (one run at a time), and the journal, returning exact
    /// counts read and the first finding. Writes `DAMAGE` before returning when
    /// new damage is found.
    pub fn check_online(&self) -> Result<CheckReport, StoreError> {
        check::check_online(&self.shared, self.journal_meta)
    }

    /// Runs a full offline uncached check on a stopped view directory, reading
    /// the manifest, every block of every named run outside the cache, and the
    /// journal. Writes `DAMAGE` on the first finding if not already marked.
    ///
    /// Continues reading even on an already-marked view so operators can obtain
    /// a clean [`CheckReport`] for [`DiskViewStore::clear_damage_mark`]; passing
    /// never removes a mark on its own.
    pub fn check_dir(dir: &dyn Dir) -> Result<CheckReport, StoreError> {
        let (_lock, _) = dir.lock_anywhere(LOCK_NAME)?;
        check::check_view_dir(dir)
    }

    /// Runs [`DiskViewStore::check_dir`] with an explicit `clock` for
    /// timestamping any newly written `DAMAGE` mark.
    pub fn check_dir_with_clock(
        dir: &dyn Dir,
        clock: &dyn Clock,
    ) -> Result<CheckReport, StoreError> {
        let (_lock, _) = dir.lock_anywhere(LOCK_NAME)?;
        check::check_view_dir_with_clock(dir, clock)
    }

    /// Runs a strictly read-only full offline uncached check on a stopped view
    /// directory without writing a `DAMAGE` mark.
    ///
    /// Existing `DAMAGE` or `DAMAGE.tmp` marks are still reported via
    /// [`CheckReport::already_marked`].
    pub fn check_dir_read_only(dir: &dyn Dir) -> Result<CheckReport, StoreError> {
        check::check_view_dir_inner(dir, &SystemClock::new(), false)
    }

    /// Runs a full uncached check over a backup directory (manifest, `BACKUP`
    /// record, and every block of every named run). Never writes `DAMAGE`.
    pub fn check_backup(backup_dir: &dyn Dir) -> Result<CheckReport, StoreError> {
        check::check_backup_dir(backup_dir)
    }

    /// Removes `DAMAGE` and `DAMAGE.tmp` from a stopped view directory when
    /// given a clean whole-view offline [`CheckReport`] and caller confirmation
    /// that the view's checkpoint matches the partition log's chain hash where
    /// the log still reaches it. Durably increments `MARKS_CLEARED` and returns
    /// the new count.
    pub fn clear_damage_mark(
        dir: &dyn Dir,
        report: &CheckReport,
        confirmation: LogPositionConfirmation,
    ) -> Result<u64, StoreError> {
        let (_lock, _) = dir.lock_anywhere(LOCK_NAME)?;
        check::clear_damage_mark(dir, report, confirmation)
    }

    /// Copies what the store behind the table holds durably into `to` and
    /// syncs it. Returns the position the copy stands at: it holds every
    /// change up to that position and none after it. The commits after it
    /// are in the journal, which is not copied. A backup that fails leaves
    /// the store as it was, and nothing of what it wrote in `to` reads as
    /// a backup: what `to` held before is as it was. A backup into a `to`
    /// that holds one replaces it once it is whole.
    pub fn backup(&self, to: &dyn Dir) -> Result<Lsn, StoreError> {
        self.front()?.backup(to)
    }

    /// Flushes both the frozen and active tables and waits until the backend's
    /// durable position equals the view's checkpoint `P`, then creates a
    /// hard-linked backup in `backup-<generation>/` recording `replica`, `P`,
    /// and `anchor` in `BACKUP`. Updates [`DiskViewStore::pin`] on completion.
    pub fn backup_linked(
        &mut self,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        self.shared.health.refuse()?;
        let cp = self.shared.checkpoint();
        if let Some(a) = anchor
            && !a.contains(cp)
        {
            return Err(StoreError::Invalid(format!(
                "backup log anchor (first={}, count={}) does not contain checkpoint position {cp}",
                a.first, a.count
            )));
        }
        self.backup_linked_with(replica, |_| anchor)
    }

    fn backup_linked_with(
        &mut self,
        replica: u64,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        backup::check_backup_index_version(&**self.shared.health.dir())?;
        let res = self
            .front_mut()?
            .backup_linked_flushed(replica, anchor_at)?;
        self.shared.set_pin(Some(res.position));
        Ok(res)
    }

    /// Flushes both tables and waits until the backend's durable position
    /// equals the view's checkpoint `P`, then copies all runs, a `BACKUP`
    /// record carrying `replica` and `anchor`, and the manifest into `to`.
    ///
    /// Refuses with `StoreError::Invalid` without mutating `to` if `to` already
    /// holds a complete backup of a different generation (or different manifest
    /// checksums).
    pub fn backup_copy(
        &mut self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        self.shared.health.refuse()?;
        let cp = self.shared.checkpoint();
        if let Some(a) = anchor
            && !a.contains(cp)
        {
            return Err(StoreError::Invalid(format!(
                "backup log anchor (first={}, count={}) does not contain checkpoint position {cp}",
                a.first, a.count
            )));
        }
        self.backup_copy_with(to, replica, |_| anchor)
    }

    fn backup_copy_with(
        &mut self,
        to: &dyn Dir,
        replica: u64,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        self.front_mut()?
            .backup_copy_flushed(to, replica, anchor_at)
    }

    /// Serves at most one pending online backup requested through
    /// [`DiskViewHandle`], returning `Ok(None)` immediately (with a single
    /// atomic load) when no request is waiting.
    ///
    /// Flushes both tables first so `position()` equals the view's checkpoint
    /// `P`, calls `anchor_at(P)` once to obtain the partition log's anchor at
    /// `P`, executes the backup, and delivers the outcome to the waiting
    /// [`super::BackupTicket`].
    pub fn serve(
        &mut self,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<Option<BackupResult>, StoreError> {
        let Some(req) = self.mailbox.take() else {
            return Ok(None);
        };
        let outcome = match self.shared.health.refuse() {
            Err(e) => Err(e),
            Ok(()) => match &req.target {
                BackupTarget::Linked { replica } => self.backup_linked_with(*replica, anchor_at),
                BackupTarget::Copy { to, replica } => {
                    self.backup_copy_with(&**to, *replica, anchor_at)
                }
            },
        };
        match outcome {
            Ok(res) => {
                req.complete(Ok(res.clone()));
                Ok(Some(res))
            }
            Err(err) => {
                let copy = clone_store_error(&err);
                req.complete(Err(copy));
                Err(err)
            }
        }
    }

    /// Takes a hard-linked backup of a stopped view in `dir`, replaying the
    /// journal, flushing both tables so `position()` equals the checkpoint `P`,
    /// calling `anchor_at(P)` once, and linking `backup-<generation>/`.
    ///
    /// Refuses an empty directory without creating files and refuses any marked
    /// or damaged view with `StoreError::Corrupt`.
    pub fn backup_offline(
        dir: Arc<dyn Dir>,
        config: &DiskViewConfig,
        replica: u64,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        Self::backup_offline_with_clock(
            dir,
            config,
            replica,
            Arc::new(SystemClock::new()),
            anchor_at,
        )
    }

    /// Takes an offline hard-linked backup using an explicit `clock` for any
    /// damage mark timestamp.
    pub fn backup_offline_with_clock(
        dir: Arc<dyn Dir>,
        config: &DiskViewConfig,
        replica: u64,
        clock: Arc<dyn Clock>,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        config.check()?;
        if let Some(text) = mark::text_at(&*dir, &view_name(config))? {
            return Err(StoreError::Corrupt(text));
        }
        let has_view_file = dir.list()?.iter().any(|name| {
            name == MANIFEST_TMP
                || is_zero_manifest_name(name)
                || parse_manifest_name(name).is_some()
                || is_zero_run_name(name)
                || parse_run_name(name).is_some()
                || parse_run_tmp_name(name).is_some()
        });
        let has_journal = dir.open_subdir("journal")?.is_some();
        if !has_view_file && !has_journal {
            return Err(StoreError::Invalid(
                "directory holds no disk-backed view to back up".into(),
            ));
        }
        backup::check_backup_index_version(&*dir)?;
        let mut store = Self::open_runs_with_clock(dir, config.clone(), clock)?;
        if let Some(text) = store.damage() {
            return Err(StoreError::Corrupt(text));
        }
        store.backup_linked_with(replica, anchor_at)
    }

    /// **Restore path (a):** restores a stopped view from its own hard-linked
    /// backup `backup-<generation>/` inside `view_dir`.
    pub fn restore_from_backup(
        view_dir: &dyn Dir,
        generation: u64,
        config: &DiskViewConfig,
        local_replica: u64,
        log: &dyn LogOracle,
    ) -> Result<RestoreReport, StoreError> {
        let (_lock, _) = view_dir.lock_anywhere(LOCK_NAME)?;
        restore::restore_from_backup(view_dir, generation, config, local_replica, log)
    }

    /// **Restore path (b):** restores a stopped view from an off-device copy
    /// of one of its own backups in `from_dir`.
    pub fn restore_from_copy(
        view_dir: &dyn Dir,
        from_dir: &dyn Dir,
        config: &DiskViewConfig,
        local_replica: u64,
        log: &dyn LogOracle,
    ) -> Result<RestoreReport, StoreError> {
        let (_lock, _) = view_dir.lock_anywhere(LOCK_NAME)?;
        restore::restore_from_copy(view_dir, from_dir, config, local_replica, log)
    }

    /// **Restore path (b'):** replaces one sorted-run file `run_number` in
    /// `view_dir` from an off-device copy in `from_dir`, keeping the view's own
    /// position with no partition log required.
    pub fn put_run(
        view_dir: &dyn Dir,
        from_dir: &dyn Dir,
        run_number: u64,
    ) -> Result<RestoreReport, StoreError> {
        let (_lock, _) = view_dir.lock_anywhere(LOCK_NAME)?;
        restore::put_run(view_dir, from_dir, run_number)
    }

    /// **Restore path (c):** restores a stopped view from a backup taken on
    /// another replica of the same group after checking all peer conditions
    /// (including the receiver's chain-hash anchor at `P`) before mutating
    /// `view_dir`.
    pub fn restore_from_peer(
        view_dir: &dyn Dir,
        from_dir: &dyn Dir,
        config: &DiskViewConfig,
        log: &dyn LogOracle,
    ) -> Result<RestoreReport, StoreError> {
        let (_lock, _) = view_dir.lock_anywhere(LOCK_NAME)?;
        restore::restore_from_peer(view_dir, from_dir, config, log)
    }

    /// Has the store behind the table do its share of work when no commit
    /// comes to bring it: what a commit does once it is durable. The store
    /// behind works for at most [`DiskViewConfig::step_cap_bytes`]; a table
    /// it now holds durably is let go of, with the journal that covered
    /// it. Returns the work that store still owes, in bytes: 0 when it
    /// owes none.
    ///
    /// Whoever owns the store calls this from time to time while no commit
    /// comes, and sooner while work is owed: a store behind may have work
    /// of its own that no commit brings. Nothing that can be read changes,
    /// and no record is written to the journal.
    ///
    /// A step also writes and syncs the header of the journal's next
    /// segment, whose file is made ahead, off this thread, once the current
    /// segment is half full; a commit never does while a step comes first.
    /// The first step after that file is made writes the header, so the
    /// owner is to step on a timer while each segment fills its second
    /// half, under load as well as when no commit comes, and often enough
    /// that a step falls after the file is made: that keeps every commit
    /// to one write and one sync. Where no step came after it was made, the
    /// commit that goes on to the new segment writes and syncs its header
    /// first, and, if the file is not made yet, waits for it.
    ///
    /// A failed write or sync is returned and stops the store, as it does
    /// after a commit. Damage the store behind finds is recorded before
    /// the error is returned.
    pub fn step(&mut self) -> Result<u64, StoreError> {
        self.front_mut()?.step()
    }

    /// All that takes a commit, unless the view is known to be damaged.
    fn front(&self) -> Result<&Front, StoreError> {
        self.shared.health.refuse()?;
        // A store has none only over a view that is known to be damaged,
        // and that was refused above.
        self.front.as_ref().ok_or_else(|| stopped("view"))
    }

    /// As [`DiskViewStore::front`], to change it.
    fn front_mut(&mut self) -> Result<&mut Front, StoreError> {
        self.shared.health.refuse()?;
        self.front.as_mut().ok_or_else(|| stopped("view"))
    }
}

impl Front {
    /// The figures of a store that takes commits, but for the findings of
    /// damage.
    fn stats(&self) -> DiskViewStats {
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
            level_runs: back.level_runs,
            level_bytes: back.level_bytes,
            merges: back.merges,
            moves: back.moves,
            work_read_bytes: back.work_read_bytes,
            work_written_bytes: back.work_written_bytes,
            carried_work_bytes: self.pacer.carried(),
            cache_bytes: back.cache_bytes,
            cache_meta_bytes: back.cache_meta_bytes,
            cache_data_bytes: back.cache_data_bytes,
            peak_cache_bytes: back.peak_cache_bytes,
            cache_hits: back.cache_hits,
            cache_misses: back.cache_misses,
            cache_meta_evictions: back.cache_meta_evictions,
            cache_data_evictions: back.cache_data_evictions,
            cache_bypasses: back.cache_bypasses,
            filter_rejects: back.filter_rejects,
            multi_read_lookups: back.multi_read_lookups,
            open_files: back.open_files,
            open_file_evictions: back.open_file_evictions,
            findings: 0,
            marks_cleared: 0,
        }
    }

    fn verify_backup_mark(&self, info: BackupInfo) -> Result<(), StoreError> {
        if info.mark.epoch != self.epoch || info.mark.seq > self.journal.last() {
            // The store behind says it holds a record of the journal that
            // the journal never held: what it keeps of where it stands is
            // damaged, and it is recorded as every other damage is.
            return Err(self.shared.tell(BackError::Damage(Damage {
                found_by: FoundBy::Backup,
                file: info.mark.seq,
                unit: info.mark.epoch,
                first: Lsn(0),
                last: info.position,
                expected: 0,
                found: 0,
            })));
        }
        Ok(())
    }

    /// Copies what the store behind the table holds durably into `to`.
    fn backup(&self, to: &dyn Dir) -> Result<Lsn, StoreError> {
        let info = self
            .back
            .backup(to, None)
            .map_err(|e| self.shared.tell(e))?;
        self.verify_backup_mark(info)?;
        Ok(info.position)
    }

    /// Flushes both frozen and active tables and waits until the backend's
    /// durable position equals the view's checkpoint and latest journal record.
    fn flush_all(&mut self) -> Result<Lsn, StoreError> {
        if self.failed || self.back.is_stopped() {
            return Err(stopped("view"));
        }
        if let Err(e) = self.settle() {
            self.failed = true;
            return Err(e);
        }
        while self.owed.is_some() || !self.back.ready() {
            self.wait_for_back()?;
        }
        let checkpoint = self.shared.checkpoint();
        let journal_last = self.journal.last();
        let (back_pos, back_mark) = self.back.position();
        if back_mark.epoch != self.epoch || back_mark.seq > journal_last {
            return Err(self.shared.tell(BackError::Damage(Damage {
                found_by: FoundBy::Backup,
                file: back_mark.seq,
                unit: back_mark.epoch,
                first: Lsn(0),
                last: back_pos,
                expected: 0,
                found: 0,
            })));
        }
        let need_active = back_pos < checkpoint
            || back_mark.seq < journal_last
            || self.shared.account.active() > 0;
        if need_active {
            match self.hand_on() {
                Ok(()) => {}
                Err(BackError::Store(e)) => {
                    self.failed = true;
                    return Err(e);
                }
                Err(BackError::Damage(damage)) => {
                    return Err(self.shared.health.record(damage, checkpoint));
                }
            }
            while self.owed.is_some() {
                self.wait_for_back()?;
            }
        }
        let (final_pos, final_mark) = self.back.position();
        if final_mark.epoch != self.epoch || final_mark.seq > self.journal.last() {
            return Err(self.shared.tell(BackError::Damage(Damage {
                found_by: FoundBy::Backup,
                file: final_mark.seq,
                unit: final_mark.epoch,
                first: Lsn(0),
                last: final_pos,
                expected: 0,
                found: 0,
            })));
        }
        let now_cp = self.shared.checkpoint();
        if final_pos != now_cp || final_mark.seq != self.journal.last() {
            self.failed = true;
            return Err(StoreError::Invalid(format!(
                "backend position ({final_pos}, seq {}) did not reach checkpoint ({now_cp}, seq \
                 {}) after flushing both tables",
                final_mark.seq,
                self.journal.last()
            )));
        }
        self.note_peaks();
        Ok(final_pos)
    }

    fn backup_linked_flushed(
        &mut self,
        replica: u64,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        let pos = self.flush_all()?;
        let anchor = anchor_at(pos);
        let info = self
            .back
            .backup_linked(replica, anchor)
            .map_err(|e| self.shared.tell(e))?;
        self.verify_backup_mark(info)?;
        Ok(BackupResult {
            generation: info.generation,
            dir_name: (info.generation > 0).then(|| backup_dir_name(info.generation)),
            replica,
            position: info.position,
            journal_epoch: info.mark.epoch,
            journal_seq: info.mark.seq,
            runs: info.runs,
            anchor,
        })
    }

    fn backup_copy_flushed(
        &mut self,
        to: &dyn Dir,
        replica: u64,
        anchor_at: impl FnOnce(Lsn) -> Option<LogAnchor>,
    ) -> Result<BackupResult, StoreError> {
        let pos = self.flush_all()?;
        let anchor = anchor_at(pos);
        let info = self
            .back
            .backup_copy(to, replica, anchor)
            .map_err(|e| self.shared.tell(e))?;
        self.verify_backup_mark(info)?;
        Ok(BackupResult {
            generation: info.generation,
            dir_name: None,
            replica,
            position: info.position,
            journal_epoch: info.mark.epoch,
            journal_seq: info.mark.seq,
            runs: info.runs,
            anchor,
        })
    }

    /// Runs `Back::wait` with full wait/work accounting and settles any table
    /// made durable. Leaves `self.failed` false on retryable `Full`/`Io` while
    /// the backend stays running, and records damage before returning `Corrupt`.
    fn wait_for_back(&mut self) -> Result<(), StoreError> {
        let current = self.shared.checkpoint();
        let before_work = {
            let s = self.back.stats();
            s.work_read_bytes.saturating_add(s.work_written_bytes)
        };
        let began = Instant::now();
        let waited = self.back.wait();
        let nanos = u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.waits += 1;
        self.wait_nanos = self.wait_nanos.saturating_add(nanos);
        let after = self.back.stats();
        let delta = after
            .work_read_bytes
            .saturating_add(after.work_written_bytes)
            .saturating_sub(before_work);
        self.owed_bytes = after.owed_bytes;
        self.pacer.record_work(delta, after.owed_bytes);
        let settled = match waited {
            Ok(()) => self.settle().and_then(|()| match self.owed {
                // The wait said the table it owed is durable, and the store
                // behind does not name it: a second table would be one more
                // than the bound.
                Some(seq) => Err(StoreError::Invalid(format!(
                    "the store behind returned from its wait and does not hold record {seq} of \
                     the journal, which it owes"
                ))),
                None => Ok(()),
            }),
            // No room on the disk or transient merge read error while the
            // backend stayed running: nothing was written, and the store goes
            // on. The wait may have made the table it owed durable before the
            // error; if so, it is let go of here.
            Err(BackError::Store(e))
                if !self.back.is_stopped()
                    && matches!(e, StoreError::Full(_) | StoreError::Io(_)) =>
            {
                match self.settle() {
                    Ok(()) => return Err(e),
                    Err(settle_error) => Err(settle_error),
                }
            }
            Err(BackError::Store(e)) => Err(e),
            // Recorded before it is told. Nothing was written, and every call
            // from now on is refused by its name.
            Err(BackError::Damage(damage)) => {
                return Err(self.shared.health.record(damage, current));
            }
        };
        if let Err(e) = settled {
            self.failed = true;
            return Err(e);
        }
        Ok(())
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
            if let Some(limit) = self.back.max_key_bytes()
                && key.len() > limit
            {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes is over the backend limit of {limit} bytes",
                    key.len()
                )));
            }
            if value.len() > config.max_value_bytes {
                return Err(StoreError::Invalid(format!(
                    "a value of {} bytes is over the limit of {} bytes",
                    value.len(),
                    config.max_value_bytes
                )));
            }
            if let Some(unit_bytes) = self.back.unit_bytes()
                && DataBlockBuilder::single_entry_units(key.len(), Some(value.len()), unit_bytes)
                    .is_none()
            {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes and value of {} bytes exceed the single-block run limit \
                     for unit size {unit_bytes}",
                    key.len(),
                    value.len()
                )));
            }
            size = size.saturating_add(8 + key.len() as u64 + value.len() as u64);
        }
        for key in &batch.deletes {
            if key.len() > config.max_key_bytes {
                return Err(key_too_long(key));
            }
            if let Some(limit) = self.back.max_key_bytes()
                && key.len() > limit
            {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes is over the backend limit of {limit} bytes",
                    key.len()
                )));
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

    /// Whether the table that takes commits is to be handed on now: it is
    /// full, no table is owed, and the store behind is ready.
    fn may_hand_on(&self) -> bool {
        self.owed.is_none() && self.full() && self.back.ready()
    }

    /// Freezes the table that takes commits and hands it to the store
    /// behind, which is ready for it. A new table takes the commits.
    fn hand_on(&mut self) -> Result<(), BackError> {
        debug_assert!(
            self.owed.is_none(),
            "a table is handed on while the one before it is owed"
        );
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

    /// Once the store behind holds the table handed on, or installs a newer
    /// version: readers switch in one step, unpinned retired files are reaped,
    /// and the journal behind an installed table is let go of.
    fn settle(&mut self) -> Result<(), StoreError> {
        let mut swapped = false;
        let mut release_guard = None;
        let released = if let Some(seq) = self.owed {
            let (_, mark) = self.back.position();
            if mark.seq >= seq {
                release_guard = Some(self.shared.begin_journal_release());
                let version = self.back.version();
                let freed = {
                    let mut state = self.shared.write();
                    state.back_mark = mark;
                    (
                        mem::replace(&mut state.version, version),
                        state.frozen.take(),
                    )
                };
                // Freed here, not under the lock: a large table takes a while.
                drop(freed);
                self.owed = None;
                swapped = true;
                Some(mark.seq)
            } else {
                None
            }
        } else {
            let latest = self.back.version();
            let same = std::ptr::addr_eq(
                Arc::as_ptr(&self.shared.read().version),
                Arc::as_ptr(&latest),
            );
            if !same {
                let (_, mark) = self.back.position();
                let old = {
                    let mut state = self.shared.write();
                    state.back_mark = mark;
                    mem::replace(&mut state.version, latest)
                };
                drop(old);
                swapped = true;
            }
            None
        };
        if swapped {
            self.back.reap().map_err(|e| self.shared.tell(e))?;
        }
        if let Some(seq) = released {
            self.journal.release(seq)?;
        }
        drop(release_guard);
        Ok(())
    }

    /// What a commit does once it is durable and applied, and what a step
    /// does: hands the table on if it is full, has the store behind do its
    /// share of work, and looks after the journal. A step (`stepping`)
    /// also writes and syncs the header of the segment made ahead, which a
    /// commit leaves to it.
    ///
    /// The store behind may have made the table it owes durable since the
    /// last look, in a wait or by work of its own between two calls: that
    /// table is let go of first. A table is never handed on while the one
    /// before it is owed, whatever the store behind says of itself.
    fn maintain(&mut self, stepping: bool, commit_bytes: Option<u64>) -> Result<(), MaintainError> {
        self.settle().map_err(MaintainError::Failed)?;
        if self.may_hand_on() {
            self.hand_on().map_err(MaintainError::from_fatal)?;
        }
        let budget = match commit_bytes {
            Some(bytes) => self.pacer.credit_commit(bytes),
            None => self.pacer.explicit_step_budget(),
        };
        match self.back.step(budget) {
            Ok(owed) => {
                self.owed_bytes = owed.bytes;
                self.pacer.record_work(owed.spent, owed.bytes);
            }
            Err(BackError::Store(e))
                if !self.back.is_stopped()
                    && matches!(e, StoreError::Full(_) | StoreError::Io(_)) =>
            {
                self.settle().map_err(MaintainError::Failed)?;
                self.owed_bytes = self.back.stats().owed_bytes.max(1);
                return Err(MaintainError::Retryable(e));
            }
            Err(other) => return Err(MaintainError::from_fatal(other)),
        }
        self.settle().map_err(MaintainError::Failed)?;
        self.journal.tend(stepping).map_err(MaintainError::Failed)?;
        Ok(())
    }

    /// The share of work of the store behind, with no commit. The caller
    /// has asked whether the view is known to be damaged.
    fn step(&mut self) -> Result<u64, StoreError> {
        if self.failed || self.back.is_stopped() {
            return Err(stopped("view"));
        }
        let done = self.maintain(true, None);
        self.note_peaks();
        match done {
            Ok(()) => Ok(self.owed_bytes),
            Err(MaintainError::Retryable(e)) => Err(e),
            Err(MaintainError::Failed(e)) => {
                self.failed = true;
                Err(e)
            }
            Err(MaintainError::Damage(damage)) => {
                Err(self.shared.health.record(damage, self.shared.checkpoint()))
            }
        }
    }

    /// Keeps the largest sizes seen.
    fn note_peaks(&mut self) {
        let account = &self.shared.account;
        let tables = account.active().saturating_add(account.frozen());
        self.peak_table_bytes = self.peak_table_bytes.max(tables);
        self.peak_journal_bytes = self.peak_journal_bytes.max(self.journal.bytes());
    }

    /// A commit, step by step. The caller has asked whether the view is
    /// known to be damaged.
    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if self.failed || self.back.is_stopped() {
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

        // A table the store behind has made durable since the last look
        // is let go of before anything else.
        if let Err(e) = self.settle() {
            self.failed = true;
            return Err(e);
        }
        // The one place a commit waits for more than its own sync: the
        // table this batch would fill cannot be handed on while the one
        // before it is owed, and a second table is never frozen.
        let batch_growth = growth(batch);
        let record_bytes = self.journal.record_bytes(size);
        let blocked = self.owed.is_some() || !self.back.ready();
        if blocked && self.would_fill(batch_growth, record_bytes) {
            self.wait_for_back()?;
        }

        let written = self.journal.append(|out| encode(out, batch, checkpoint));
        let seq = match written {
            Ok(seq) => seq,
            Err(AppendError::Refused(e)) => return Err(e),
            Err(AppendError::Failed(e)) => {
                self.failed = true;
                return Err(e);
            }
        };
        {
            let mut state = self.shared.write();
            state.active.apply(batch);
            state.checkpoint = checkpoint;
            state.journal_seq = seq;
            self.shared.account.set_active(state.active.bytes());
        }
        self.note_peaks();

        // The commit is durable and can be read. What fails from here on
        // stops the store and does not fail the commit: a commit that
        // returns an error has changed nothing. Damage the store behind
        // finds at its work is recorded before this returns, and every
        // call after this one is refused by its name.
        let commit_bytes = batch_growth.max(record_bytes);
        match self.maintain(false, Some(commit_bytes)) {
            Ok(()) | Err(MaintainError::Retryable(_)) => {}
            Err(MaintainError::Failed(_)) => self.failed = true,
            Err(MaintainError::Damage(damage)) => {
                self.shared.health.record(damage, checkpoint);
            }
        }
        self.note_peaks();
        Ok(())
    }

    /// Atomically replaces the entire durable contents of this view with
    /// `entries` at `checkpoint` in one manifest generation without exposing
    /// intermediate deletes or partial chunks at the old checkpoint.
    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        if self.failed || self.back.is_stopped() {
            return Err(stopped("view"));
        }
        let current = self.shared.checkpoint();
        if checkpoint < current {
            return Err(StoreError::Invalid(format!(
                "a replace at checkpoint {checkpoint} is behind the current checkpoint {current}"
            )));
        }
        for (key, value) in entries {
            if key.len() > self.config.max_key_bytes {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes is over the limit of {} bytes",
                    key.len(),
                    self.config.max_key_bytes
                )));
            }
            if let Some(limit) = self.back.max_key_bytes()
                && key.len() > limit
            {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes is over the backend limit of {limit} bytes",
                    key.len()
                )));
            }
            if value.len() > self.config.max_value_bytes {
                return Err(StoreError::Invalid(format!(
                    "a value of {} bytes is over the limit of {} bytes",
                    value.len(),
                    self.config.max_value_bytes
                )));
            }
            if let Some(unit_bytes) = self.back.unit_bytes()
                && DataBlockBuilder::single_entry_units(key.len(), Some(value.len()), unit_bytes)
                    .is_none()
            {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes and value of {} bytes exceed the single-block run limit \
                     for unit size {unit_bytes}",
                    key.len(),
                    value.len()
                )));
            }
        }
        if let Err(e) = self.settle() {
            self.failed = true;
            return Err(e);
        }
        if self.owed.is_some() || !self.back.ready() {
            self.wait_for_back()?;
        }
        let seq = self.journal.last();
        let mark = JournalMark {
            epoch: self.epoch,
            seq,
        };
        let replaced = match self.back.replace_all(entries, checkpoint, mark) {
            Ok(done) => done,
            Err(BackError::Store(e)) => {
                if self.back.is_stopped() {
                    self.failed = true;
                }
                return Err(e);
            }
            Err(BackError::Damage(damage)) => {
                return Err(self.shared.health.record(damage, current));
            }
        };
        if !replaced {
            return Ok(false);
        }
        let release_guard = (seq > 0).then(|| self.shared.begin_journal_release());
        let new_version = self.back.version();
        let freed = {
            let mut state = self.shared.write();
            let old_active = mem::take(&mut state.active);
            let old_frozen = state.frozen.take();
            let old_version = mem::replace(&mut state.version, new_version);
            state.checkpoint = checkpoint;
            state.journal_seq = seq;
            state.back_mark = mark;
            self.shared.account.set_active(0);
            (old_active, old_frozen, old_version)
        };
        drop(freed);
        self.owed = None;
        self.owed_bytes = 0;
        self.begun_at = self.journal.written_bytes();
        if let Err(e) = self.back.reap().map_err(|e| self.shared.tell(e)) {
            self.failed = true;
            return Err(e);
        }
        if seq > 0
            && let Err(e) = self.journal.release(seq)
        {
            self.failed = true;
            return Err(e);
        }
        drop(release_guard);
        self.note_peaks();
        Ok(true)
    }
}

/// Outcome distinguishing recoverable out-of-space or transient merge read
/// errors reported strictly by `Back::step` (while the backend remains running)
/// from fatal maintenance errors in `settle`, `hand_on`, `journal.tend`, or a
/// stopped backend.
enum MaintainError {
    Retryable(StoreError),
    Failed(StoreError),
    Damage(Damage),
}

impl MaintainError {
    fn from_fatal(err: BackError) -> Self {
        match err {
            BackError::Store(e) => Self::Failed(e),
            BackError::Damage(d) => Self::Damage(d),
        }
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
        self.front_mut()?.commit(batch, checkpoint)?;
        self.commits += 1;
        Ok(())
    }

    /// The commits this store has taken since it was opened. The commits
    /// of a second store open over the same view would not be counted
    /// here: one store at a time may have a view open, as opening one
    /// says.
    fn commit_count(&self) -> Option<u64> {
        Some(self.commits)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.shared.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.shared.scan(prefix, visit)
    }

    /// A reader other threads can use while this store takes commits, and
    /// after the store has stopped or been dropped. Its scans go a page at
    /// a time, as the store's own do.
    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(Reader {
            shared: Arc::clone(&self.shared),
            _lock: Arc::clone(&self.lock),
        }))
    }

    fn damage(&self) -> Option<String> {
        let text = DiskViewStore::damage(self);
        if text.is_some() {
            // Wake any backup ticket that raced with damage discovery before
            // the follower stops stepping this store.
            self.mailbox.close();
        }
        text
    }

    fn pin(&self) -> Option<Lsn> {
        DiskViewStore::pin(self)
    }

    fn marks_cleared(&self) -> u64 {
        DiskViewStore::marks_cleared(self)
    }

    fn isolates_behind(&self) -> bool {
        true
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        let replaced = self.front_mut()?.replace_all(entries, checkpoint)?;
        if replaced {
            self.commits += 1;
        }
        Ok(replaced)
    }

    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<LogAnchor>,
    ) -> Result<(), StoreError> {
        match DiskViewStore::serve(self, anchor) {
            Ok(_) => Ok(()),
            Err(err) if DiskViewStore::damage(self).is_some() || self.is_failed() => Err(err),
            // Caller-side or target-directory backup errors are already
            // delivered to the waiting `BackupTicket` and must not stall a
            // healthy view follower.
            Err(_) => Ok(()),
        }
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        DiskViewStore::step(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_io::{SimClock, SimDisk};

    fn config() -> DiskViewConfig {
        DiskViewConfig {
            partition: 3,
            projection: "orders".into(),
            app_version: "1.0.0".into(),
            cluster: 7,
            max_batch_bytes: 64 << 10,
            journal_segment_bytes: 64 * 4096,
            ..DiskViewConfig::default()
        }
    }

    fn put(key: &[u8], value: &[u8]) -> ViewBatch {
        let mut batch = ViewBatch::new();
        batch.put(key.to_vec(), value.to_vec());
        batch
    }

    #[test]
    fn a_view_made_under_secret_0_by_0_3_1_opens_under_the_default_and_keeps_it() {
        let disk = SimDisk::new(3, SimClock::new(0));
        let clock: Arc<dyn Clock> = Arc::new(disk.clock());
        // Made as 0.3.1 made a view under the default: its journal sealed
        // under 0, which its manifest records.
        let old = config();
        assert_eq!(old.journal_secret, 0);
        let settings = RunBackSettings::from_config(&old);
        let mut store =
            DiskViewStore::over::<RunBack>(disk.dir("v"), old.clone(), &settings, clock.clone())
                .unwrap();
        store.commit(&put(b"k", b"v"), Lsn(1)).unwrap();
        drop(store);
        assert_eq!(recorded_run_secret(&*disk.dir("v")).unwrap(), Some(0));

        // This build opens it under the default, with what it holds, and
        // the view keeps its secret.
        for (key, at) in [(&b"k2"[..], 2), (b"k3", 3)] {
            let mut store =
                DiskViewStore::open_runs_with_clock(disk.dir("v"), config(), clock.clone())
                    .unwrap();
            assert_eq!(store.damage(), None);
            assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
            store.commit(&put(key, b"w"), Lsn(at)).unwrap();
        }
        assert_eq!(recorded_run_secret(&*disk.dir("v")).unwrap(), Some(0));
        let store =
            DiskViewStore::open_runs_with_clock(disk.dir("v"), config(), clock.clone()).unwrap();
        assert_eq!(store.get(b"k3").unwrap(), Some(b"w".to_vec()));
        assert_eq!(store.checkpoint(), Lsn(3));
        drop(store);

        // A view over a back in memory, made the same way.
        let back = MemBackDisk::new();
        let settings = MemBackSettings {
            secret: 0,
            disk: back.clone(),
        };
        let mut store =
            DiskViewStore::over::<MemBack>(disk.dir("m"), old, &settings, clock.clone()).unwrap();
        store.commit(&put(b"k", b"v"), Lsn(1)).unwrap();
        drop(store);
        let store = DiskViewStore::open(disk.dir("m"), config(), &back).unwrap();
        assert_eq!(store.damage(), None);
        assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
        assert_eq!(back.made_secret(), Some(0));
    }

    #[test]
    fn a_view_over_a_back_in_memory_made_under_the_default_draws_a_secret() {
        let disk = SimDisk::new(4, SimClock::new(0));
        let mut secrets = Vec::new();
        for dir in ["a", "b"] {
            let back = MemBackDisk::new();
            let mut store = DiskViewStore::open(disk.dir(dir), config(), &back).unwrap();
            store.commit(&put(b"k", b"v"), Lsn(1)).unwrap();
            drop(store);
            let secret = back.made_secret().expect("the back was made");
            let store = DiskViewStore::open(disk.dir(dir), config(), &back).unwrap();
            assert_eq!(store.damage(), None);
            assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
            assert_eq!(back.made_secret(), Some(secret));
            secrets.push(secret);
        }
        assert!(secrets.iter().all(|s| *s != 0), "secret 0: {secrets:x?}");
        assert_ne!(secrets[0], secrets[1]);
    }

    #[test]
    fn open_and_reader_hold_exclusive_lock_in_process() {
        let base = std::env::temp_dir().join(format!(
            "zr-dview-lock-{}-{}",
            std::process::id(),
            fresh_journal_secret()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let run_path = base.join("runs");
        let state_path = base.join("state");
        std::fs::create_dir_all(&run_path).unwrap();
        std::fs::create_dir_all(&state_path).unwrap();

        let assert_would_block = |res: Result<DiskViewStore, StoreError>, what: &str| match res {
            Err(StoreError::Io(e)) => assert_eq!(
                e.kind(),
                io::ErrorKind::WouldBlock,
                "{what}: expected WouldBlock, got {e}"
            ),
            Ok(_) => panic!("{what}: expected WouldBlock, but open succeeded"),
            Err(other) => panic!("{what}: expected WouldBlock, got {other}"),
        };

        // RunBack: held while store lives and while reader outlives store.
        let run_dir = zr_io::StdDir::open(&run_path, zr_io::StdOptions::default()).unwrap();
        let store = DiskViewStore::open_runs(run_dir.clone(), config()).unwrap();
        assert_would_block(
            DiskViewStore::open_runs(run_dir.clone(), config()),
            "second open_runs while store lives",
        );
        let reader = store.reader().expect("reader");
        drop(store);
        assert_would_block(
            DiskViewStore::open_runs(run_dir.clone(), config()),
            "second open_runs while reader lives",
        );
        drop(reader);
        let reopened = DiskViewStore::open_runs(run_dir, config()).unwrap();
        drop(reopened);

        // StateBack: held while store lives and while reader outlives store.
        let state_dir = zr_io::StdDir::open(&state_path, zr_io::StdOptions::default()).unwrap();
        let store = DiskViewStore::open_state(state_dir.clone(), config()).unwrap();
        assert_would_block(
            DiskViewStore::open_state(state_dir.clone(), config()),
            "second open_state while store lives",
        );
        let reader = store.reader().expect("reader");
        drop(store);
        assert_would_block(
            DiskViewStore::open_state(state_dir.clone(), config()),
            "second open_state while reader lives",
        );
        drop(reader);
        let reopened = DiskViewStore::open_state(state_dir, config()).unwrap();
        drop(reopened);

        let _ = std::fs::remove_dir_all(&base);
    }
}
