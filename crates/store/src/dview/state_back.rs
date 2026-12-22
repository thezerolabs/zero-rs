//! Sorted-run backend standing behind the disk-backed view store seam over
//! `zero-rs-state` runs, checkpoints, block cache, 15+1 XOR parity repair, and
//! scrub verification.
//!
//! Multiple views sharing one [`StateViewResources`] handle draw isolated
//! store-scoped handles from a single node-wide [`BlockCache`] (via
//! [`BlockCache::for_store`]) and share one byte-rate [`Pacer`] and
//! [`DeviceCounters`].
//!
//! All run writes and read-backs execute synchronously on the calling thread via
//! [`zr_state::run::write_run_sync`] so deterministic I/O fault-injection step
//! indices remain stable across replays.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering as AtomOrd};
use std::sync::{Arc, Mutex, Weak};
#[cfg(any(test, feature = "simulator"))]
use std::sync::{Condvar, MutexGuard};

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::{AlignedBuf, Clock, Dir, File, SystemClock};
use zr_state::block::Op;
use zr_state::cache::BlockCache;
use zr_state::checkpoint::{
    self, CheckpointError, intent_file_name, parse_intent_file_name, parse_seal_file_name,
    seal_file_name,
};
use zr_state::disk::DEFAULT_CACHE_SHARDS;
use zr_state::format::{
    BLOCK_SIZE_MAX, FILTER_BITS_MAX, FileId, FormatError, KEY_MAX, KIND_RECORDS, Parity, Settings,
    TIER_RATIO_MAX, TableSettings,
};
use zr_state::ladder::{self, LadderError, RecoveryOptions};
use zr_state::levels::{
    FileMeta, LevelSlot, Levels, PieceKind, PieceOutput, PieceStats, PlannedPiece, RunList,
    remove_seal_before_files,
};
use zr_state::listing::{Intent, KnownFile, Seal, SealedFile};
use zr_state::merge::{DeviceCounters, Pacer};
use zr_state::rule;
use zr_state::run::{
    Blocks, Found, OwnedEntry, Reads, Run, RunBuilder, RunError, RunSpec, write_run_sync,
};
use zr_state::scrub::{self, DEFAULT_SCRUB_RATE, RunScrubOutcome, ScrubMode};

use super::DiskViewConfig;
#[cfg(any(test, feature = "simulator"))]
use super::DiskViewStore;
use super::back::{
    Back, BackError, BackStats, BackVersion, BackupInfo, ChangeIter, Damage, Entry, FoundBy,
    Identity, JOURNAL_MARK_BYTES, JournalMark, LogAnchor, Owed,
};
use super::backup::{
    BACKUP_DIR_PREFIX, BACKUP_MAGIC, BACKUP_RECORD_NAME, BACKUP_RECORD_TMP, BACKUP_VERSION,
};
use super::manifest::MAX_LEVELS;
use super::run::{RunCheckCounts, unit_for_dir};
use super::runs::is_map_view_file;
use super::table::{Change, Table};
#[cfg(any(test, feature = "simulator"))]
use super::under_test::BackUnderTest;
use crate::util::{le_u32, le_u64, no_room as io_no_room, remove_if_present};

/// Magic identifying encoded view metadata stored inside `Intent::small`.
const META_MAGIC: &[u8; 8] = b"ZRVSMETA";
/// Format version of encoded view metadata inside `Intent::small`.
const META_VERSION: u32 = 1;
/// Subdirectory holding the view's write-ahead journal.
const JOURNAL_DIR: &str = "journal";
/// Big-endian `TableId(0)` prefix prepended to every user key.
const TABLE_PREFIX: [u8; 2] = [0u8, 0u8];
/// Maximum user key length supported by `StateBack` (`KEY_MAX - 2`).
pub(crate) const STATE_MAX_KEY_BYTES: usize = KEY_MAX - 2;
/// Maximum initial reservation passed to `RunBuilder::with_capacity` (68 MiB).
const MAX_BUILDER_CAPACITY: usize = 68 << 20;
/// Maximum entries read per streaming piece during a range scan.
const SCAN_PIECE_FIRST: usize = 32;
const SCAN_PIECE_MAX: usize = 4096;
const SCAN_PIECE_BYTES: usize = 256 << 10;

/// Node-wide resources shared across multiple [`super::DiskViewStore`] instances
/// backed by `zero-rs-state` sorted runs.
///
/// Each opened view calls [`BlockCache::for_store`] on the shared cache so all
/// views (and any partition `DiskStore` sharing the same [`BlockCache`]) stay
/// within one node-wide byte ceiling without colliding on repeating file IDs.
#[derive(Clone)]
pub struct StateViewResources {
    block_cache: Arc<BlockCache>,
    merge_pacer: Arc<Mutex<Pacer>>,
    counters: Arc<DeviceCounters>,
    clock: Arc<dyn Clock>,
    parity: Parity,
    reads: Reads,
    scrub_rate_bps: u64,
}

impl fmt::Debug for StateViewResources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateViewResources")
            .field("cache_limit", &self.block_cache.limit())
            .field("cache_bytes", &self.cache_bytes())
            .field("parity", &self.parity)
            .field("reads", &self.reads)
            .field("scrub_rate_bps", &self.scrub_rate_bps)
            .finish_non_exhaustive()
    }
}

impl StateViewResources {
    /// Creates a new shared resource handle owning a fresh node-wide
    /// [`BlockCache`] capped at `cache_bytes` and a [`Pacer`] capped at
    /// `merge_write_rate_bps` (`0` means unpaced).
    pub fn new(cache_bytes: u64, merge_write_rate_bps: u64, clock: Arc<dyn Clock>) -> Self {
        Self::from_shared_cache(
            Arc::new(BlockCache::new(cache_bytes, DEFAULT_CACHE_SHARDS)),
            merge_write_rate_bps,
            clock,
        )
    }

    /// Creates a shared resource handle reusing an existing node-wide
    /// [`BlockCache`] (for example the cache owned by a node's `DiskStore`).
    pub fn from_shared_cache(
        block_cache: Arc<BlockCache>,
        merge_write_rate_bps: u64,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            block_cache,
            merge_pacer: Arc::new(Mutex::new(Pacer::new(merge_write_rate_bps))),
            counters: Arc::new(DeviceCounters::default()),
            clock,
            parity: Parity::OneInSixteen,
            reads: Reads::Direct,
            scrub_rate_bps: DEFAULT_SCRUB_RATE,
        }
    }

    /// Overrides the parity scheme used for newly created views (default is
    /// 15+1 XOR parity, [`Parity::OneInSixteen`]).
    pub fn with_parity(mut self, parity: Parity) -> Self {
        self.parity = parity;
        self
    }

    /// Overrides the preferred file read mode (default is [`Reads::Direct`],
    /// falling back transparently to [`Reads::ThroughCache`] on `Unsupported`).
    pub fn with_reads(mut self, reads: Reads) -> Self {
        self.reads = reads;
        self
    }

    /// Overrides the background scrub rate hint in bytes per second.
    pub fn with_scrub_rate(mut self, scrub_rate_bps: u64) -> Self {
        self.scrub_rate_bps = scrub_rate_bps;
        self
    }

    /// Returns the shared node-wide [`BlockCache`].
    pub fn block_cache(&self) -> &Arc<BlockCache> {
        &self.block_cache
    }

    /// Returns total bytes currently resident across all stores sharing the
    /// node-wide [`BlockCache`].
    pub fn cache_bytes(&self) -> u64 {
        let s = self.block_cache.stats();
        s.part_bytes
            .saturating_add(s.data_bytes)
            .saturating_add(s.borrowed_bytes)
    }

    /// Returns the byte ceiling configured on the shared [`BlockCache`].
    pub fn cache_limit(&self) -> u64 {
        self.block_cache.limit()
    }

    /// Returns a snapshot of the shared [`BlockCache`] counters.
    pub fn cache_stats(&self) -> zr_state::cache::CacheStats {
        self.block_cache.stats()
    }

    /// Returns the shared [`DeviceCounters`].
    pub fn device_counters(&self) -> &Arc<DeviceCounters> {
        &self.counters
    }

    /// Returns the shared byte-rate [`Pacer`].
    pub fn pacer(&self) -> &Arc<Mutex<Pacer>> {
        &self.merge_pacer
    }

    /// Returns the clock used for pacing and damage mark timestamps.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Returns the configured parity scheme.
    pub fn parity(&self) -> Parity {
        self.parity
    }

    /// Returns the preferred read mode.
    pub fn reads(&self) -> Reads {
        self.reads
    }

    /// Returns the configured scrub rate hint in bytes per second.
    pub fn scrub_rate_bps(&self) -> u64 {
        self.scrub_rate_bps
    }

    fn for_store_cache(&self) -> Arc<BlockCache> {
        Arc::new(self.block_cache.for_store())
    }
}

/// Settings needed to open [`StateBack`].
#[derive(Clone)]
pub(crate) struct StateBackSettings {
    pub block_bytes: usize,
    pub table_bytes: u64,
    pub run_bytes: u64,
    pub filter_bits: u32,
    pub journal_secret: u64,
    pub l0_stop: usize,
    pub level0_runs: usize,
    pub level_ratio: u32,
    pub resources: StateViewResources,
}

impl StateBackSettings {
    pub(crate) fn from_config(config: &DiskViewConfig, resources: StateViewResources) -> Self {
        Self {
            block_bytes: config.block_bytes,
            table_bytes: config.table_bytes,
            run_bytes: config.run_bytes,
            filter_bits: config.filter_bits,
            journal_secret: config.journal_secret,
            l0_stop: config.l0_stop,
            level0_runs: config.level0_runs,
            level_ratio: config.level_ratio,
            resources,
        }
    }

    fn validate_and_build(&self, dir: &dyn Dir) -> Result<(usize, Settings), StoreError> {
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
        let dir_unit = unit_for_dir(dir)?;
        let raw_bs = self.block_bytes.max(dir_unit);
        let block_size = raw_bs.checked_next_power_of_two().ok_or_else(|| {
            StoreError::Invalid(format!("block_bytes of {raw_bs} overflows usize"))
        })?;
        if block_size > BLOCK_SIZE_MAX as usize {
            return Err(StoreError::Invalid(format!(
                "block_size of {block_size} exceeds maximum {BLOCK_SIZE_MAX}"
            )));
        }
        let bs_u64 = block_size as u64;
        let settings = Settings {
            block_size: block_size as u32,
            table_bytes: self.table_bytes.max(bs_u64),
            snapshot_every: 1,
            tier_ratio: self.level_ratio.clamp(2, u32::from(TIER_RATIO_MAX)) as u8,
            piece_bytes: self.run_bytes.max(bs_u64),
            parity: self.resources.parity,
            rule_version: rule::RULE_VERSION,
            tables: vec![TableSettings {
                id: 0,
                bits: self.filter_bits.min(u32::from(FILTER_BITS_MAX)) as u8,
                kind: KIND_RECORDS,
                appended: false,
            }],
        };
        settings
            .validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        Ok((dir_unit, settings))
    }
}

/// Durable view metadata embedded inside `Intent::small` (`ZRVSMETA` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
struct StateMeta {
    identity: Identity,
    journal_secret: u64,
    mark: JournalMark,
    unit_bytes: u32,
}

impl StateMeta {
    fn encode(&self) -> Vec<u8> {
        let name = self.identity.name.as_bytes();
        let app_ver = self.identity.app_version.as_bytes();
        let mut out = Vec::with_capacity(72 + name.len() + app_ver.len());
        out.extend_from_slice(META_MAGIC);
        out.extend_from_slice(&META_VERSION.to_le_bytes());
        out.extend_from_slice(&u64::from(self.identity.partition).to_le_bytes());
        out.extend_from_slice(&self.identity.cluster.to_le_bytes());
        out.extend_from_slice(&self.journal_secret.to_le_bytes());
        out.extend_from_slice(&self.mark.to_bytes());
        out.extend_from_slice(&self.unit_bytes.to_le_bytes());
        out.push(self.identity.declared);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&(app_ver.len() as u32).to_le_bytes());
        out.extend_from_slice(app_ver);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        const FIXED: usize = 8 + 4 + 8 + 8 + 8 + JOURNAL_MARK_BYTES + 4 + 4 + 4;
        if raw.len() < FIXED + 8 || &raw[..8] != META_MAGIC {
            return None;
        }
        let body_len = raw.len() - 4;
        if crc32c(&raw[..body_len]) != le_u32(raw, body_len) {
            return None;
        }
        let body = &raw[..body_len];
        if le_u32(body, 8) != META_VERSION {
            return None;
        }
        let partition_u64 = le_u64(body, 12);
        let partition = u32::try_from(partition_u64).ok()?;
        let cluster = le_u64(body, 20);
        let journal_secret = le_u64(body, 28);
        let mut mark_bytes = [0u8; JOURNAL_MARK_BYTES];
        mark_bytes.copy_from_slice(&body[36..36 + JOURNAL_MARK_BYTES]);
        let mark = JournalMark::from_bytes(mark_bytes);
        let unit_bytes = le_u32(body, 52);
        if unit_bytes == 0 {
            return None;
        }
        let declared = body[56];
        if body[57..60] != [0, 0, 0] {
            return None;
        }
        let mut pos = 60;
        let name_len = le_u32(body, pos) as usize;
        pos += 4;
        let name_end = pos.checked_add(name_len)?;
        if name_end + 4 > body.len() {
            return None;
        }
        let name = std::str::from_utf8(&body[pos..name_end]).ok()?.to_string();
        pos = name_end;
        let ver_len = le_u32(body, pos) as usize;
        pos += 4;
        let ver_end = pos.checked_add(ver_len)?;
        if ver_end != body.len() {
            return None;
        }
        let app_version = std::str::from_utf8(&body[pos..ver_end]).ok()?.to_string();
        Some(Self {
            identity: Identity {
                partition,
                name,
                app_version,
                cluster,
                declared,
            },
            journal_secret,
            mark,
            unit_bytes,
        })
    }
}

fn check_identity(recorded: &StateMeta, wanted: &Identity, secret: u64) -> Result<(), StoreError> {
    if recorded.identity.partition != wanted.partition {
        return Err(StoreError::Invalid(format!(
            "view belongs to partition {}, cannot open as partition {}",
            recorded.identity.partition, wanted.partition
        )));
    }
    if recorded.identity.name != wanted.name {
        return Err(StoreError::Invalid(format!(
            "view projection {:?} does not match {:?}",
            recorded.identity.name, wanted.name
        )));
    }
    if recorded.identity.cluster != wanted.cluster {
        return Err(StoreError::Invalid(format!(
            "view cluster {} does not match {}",
            recorded.identity.cluster, wanted.cluster
        )));
    }
    if !recorded.identity.app_version.is_empty()
        && !wanted.app_version.is_empty()
        && recorded.identity.app_version != wanted.app_version
    {
        return Err(StoreError::Invalid(format!(
            "view app_version {:?} does not match {:?}",
            recorded.identity.app_version, wanted.app_version
        )));
    }
    if recorded.journal_secret != secret {
        return Err(StoreError::Invalid(
            "view journal_secret does not match recorded secret".into(),
        ));
    }
    Ok(())
}

/// Reads the journal secret recorded in the newest sealed checkpoint in `dir`,
/// or `None` when `dir` holds no seal file.
pub(crate) fn recorded_state_secret(dir: &dyn Dir) -> Result<Option<u64>, StoreError> {
    let Some(highest) = dir
        .list()?
        .iter()
        .filter_map(|n| parse_seal_file_name(n))
        .max()
    else {
        return Ok(None);
    };
    match checkpoint::read_intent(dir, highest, Reads::Direct) {
        Ok(intent) => Ok(Some(
            StateMeta::decode(&intent.small).map_or(0, |m| m.journal_secret),
        )),
        Err(CheckpointError::Io(e)) if e.kind() != io::ErrorKind::NotFound => {
            Err(StoreError::Io(e))
        }
        Err(_) => Ok(Some(0)),
    }
}

fn encode_key(user_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + user_key.len());
    out.extend_from_slice(&TABLE_PREFIX);
    out.extend_from_slice(user_key);
    out
}

fn decode_key(ikey: &[u8]) -> Option<&[u8]> {
    (ikey.len() >= 2 && ikey[..2] == TABLE_PREFIX).then(|| &ikey[2..])
}

fn open_damage_at(file: u64, last: Lsn) -> Damage {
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

fn stopped_err() -> BackError {
    BackError::Store(StoreError::Io(io::Error::other(
        "the state-backed view store stopped after a storage error and must be opened again",
    )))
}

fn map_run_write_err(err: RunError, stopped: &mut bool) -> BackError {
    match err {
        RunError::Full(e) => BackError::Store(StoreError::Full(e.to_string())),
        RunError::Io(e) => {
            if !io_no_room(&e) {
                *stopped = true;
            }
            BackError::Store(StoreError::Io(e))
        }
        RunError::ReadBack { file, damaged } => {
            *stopped = true;
            BackError::Store(StoreError::Io(io::Error::other(format!(
                "run {file} failed read-back ({} damaged block(s))",
                damaged.len()
            ))))
        }
        RunError::Format(e) => {
            *stopped = true;
            BackError::Store(StoreError::Corrupt(e.to_string()))
        }
    }
}

fn map_cp_err(err: CheckpointError, stopped: &mut bool) -> BackError {
    match err {
        CheckpointError::Io(e) => {
            if !io_no_room(&e) {
                *stopped = true;
            }
            BackError::Store(StoreError::Io(e))
        }
        CheckpointError::Format(e) => {
            *stopped = true;
            BackError::Store(StoreError::Corrupt(e.to_string()))
        }
        CheckpointError::ReadBack { name, reason } => {
            *stopped = true;
            BackError::Store(StoreError::Io(io::Error::other(format!(
                "checkpoint {name} read-back failed: {reason}"
            ))))
        }
        CheckpointError::TooLarge { name, len, limit } => {
            *stopped = true;
            BackError::Store(StoreError::Invalid(format!(
                "checkpoint {name} length {len} exceeds limit {limit}"
            )))
        }
    }
}

fn probe_reads(dir: &dyn Dir, requested: Reads, probe_name: &str) -> Reads {
    if requested == Reads::ThroughCache {
        return Reads::ThroughCache;
    }
    let Ok(file) = dir.open(probe_name) else {
        return requested;
    };
    let align = file.write_unit().max(1);
    let mut buf = AlignedBuf::new(align, align);
    match file.read_direct(0, buf.as_mut_slice()) {
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Reads::ThroughCache,
        _ => Reads::Direct,
    }
}

/// [`Blocks`] reader backed by a [`File`] that transparently falls back from
/// [`Reads::Direct`] to [`Reads::ThroughCache`] on [`io::ErrorKind::Unsupported`].
struct FallbackFileBlocks<'a> {
    file: &'a dyn File,
    block_size: usize,
    direct_unsupported: &'a AtomicBool,
    preferred: Reads,
}

impl<'a> FallbackFileBlocks<'a> {
    fn new(
        file: &'a dyn File,
        block_size: usize,
        preferred: Reads,
        direct_unsupported: &'a AtomicBool,
    ) -> Self {
        Self {
            file,
            block_size,
            direct_unsupported,
            preferred,
        }
    }

    fn effective(&self) -> Reads {
        if self.preferred == Reads::ThroughCache || self.direct_unsupported.load(AtomOrd::Relaxed) {
            Reads::ThroughCache
        } else {
            Reads::Direct
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut mode = self.effective();
        let mut done = 0;
        let mut failed = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let res = match mode {
                Reads::Direct => self.file.read_direct(at, &mut buf[done..]),
                Reads::ThroughCache => self.file.read_at(at, &mut buf[done..]),
            };
            match res {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "a run's file ends before its layout does",
                    ));
                }
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if mode == Reads::Direct && e.kind() == io::ErrorKind::Unsupported => {
                    self.direct_unsupported.store(true, AtomOrd::Relaxed);
                    mode = Reads::ThroughCache;
                }
                Err(e) => {
                    failed += 1;
                    if failed >= zr_state::run::READ_TRIES {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }
}

impl Blocks for FallbackFileBlocks<'_> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        let at = u64::from(slot) * self.block_size as u64;
        self.read_exact_at(at, out).map_err(RunError::Io)
    }
}

/// Shared reader context retained across versions of one view.
struct ReadCtx {
    dir: Arc<dyn Dir>,
    settings: Settings,
    cache: Arc<BlockCache>,
    counters: Arc<DeviceCounters>,
    preferred_reads: Reads,
    direct_unsupported: AtomicBool,
    runs: Mutex<HashMap<FileId, Arc<Run>>>,
}

impl ReadCtx {
    fn effective_reads(&self) -> Reads {
        if self.preferred_reads == Reads::ThroughCache
            || self.direct_unsupported.load(AtomOrd::Relaxed)
        {
            Reads::ThroughCache
        } else {
            Reads::Direct
        }
    }

    fn invalidate(&self, id: FileId, slots: &[u32]) {
        self.runs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
        for &slot in slots {
            self.cache.remove(id, slot..slot + 1);
        }
    }

    fn open_run(&self, meta: &FileMeta) -> Result<(Box<dyn File>, Arc<Run>), RunError> {
        let file = self.dir.open(&meta.id.file_name()).map_err(RunError::Io)?;
        let cached = self
            .runs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&meta.id)
            .cloned();
        if let Some(run) = cached {
            return Ok((file, run));
        }
        let len = file.len().map_err(RunError::Io)?;
        let blocks = FallbackFileBlocks::new(
            &*file,
            self.settings.block_size as usize,
            self.preferred_reads,
            &self.direct_unsupported,
        );
        let run = Arc::new(Run::open(
            &blocks,
            meta.id,
            len,
            self.settings.block_size as usize,
            self.settings.parity,
        )?);
        self.runs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(meta.id, Arc::clone(&run));
        Ok((file, run))
    }

    /// Runs `scrub_run` in `VerifyAndRepair` mode on `meta`, persisting
    /// `*.damage` marks when unrepairable.
    fn scrub_file(&self, meta: &FileMeta, found_by: FoundBy) -> Result<(u64, bool), BackError> {
        let outcome = scrub::scrub_run(
            &*self.dir,
            meta.id,
            self.settings.block_size as usize,
            self.settings.parity,
            Some(&meta.footer_hash),
            self.effective_reads(),
            ScrubMode::VerifyAndRepair,
            true,
            Some(&self.counters),
        )
        .map_err(|e| BackError::Store(StoreError::Io(e)))?;
        match outcome {
            RunScrubOutcome::Clean { bytes_read, .. } => Ok((bytes_read, false)),
            RunScrubOutcome::Repaired {
                blocks, bytes_read, ..
            } => {
                self.invalidate(meta.id, &blocks);
                Ok((bytes_read, true))
            }
            RunScrubOutcome::Damaged { marks, .. } => Err(BackError::Damage(Damage {
                found_by,
                file: meta.id.get(),
                unit: marks.first().map_or(0, |m| u64::from(m.block)),
                first: Lsn(meta.first_position),
                last: Lsn(meta.last_position),
                expected: 0,
                found: 0,
            })),
        }
    }

    fn get_in_file(&self, meta: &FileMeta, ikey: &[u8]) -> Result<Found, BackError> {
        let try_once = || -> Result<Found, RunError> {
            let (file, run) = self.open_run(meta)?;
            let blocks = FallbackFileBlocks::new(
                &*file,
                self.settings.block_size as usize,
                self.preferred_reads,
                &self.direct_unsupported,
            );
            run.get(&blocks, Some(&self.cache), ikey)
        };
        match try_once() {
            Ok(found) => Ok(found),
            Err(RunError::Format(_)) => {
                let (_, repaired) = self.scrub_file(meta, FoundBy::Lookup)?;
                if !repaired {
                    return Err(BackError::Damage(Damage {
                        found_by: FoundBy::Lookup,
                        file: meta.id.get(),
                        unit: 0,
                        first: Lsn(meta.first_position),
                        last: Lsn(meta.last_position),
                        expected: 0,
                        found: 0,
                    }));
                }
                match try_once() {
                    Ok(found) => Ok(found),
                    Err(RunError::Format(_)) => Err(BackError::Damage(Damage {
                        found_by: FoundBy::Lookup,
                        file: meta.id.get(),
                        unit: 0,
                        first: Lsn(meta.first_position),
                        last: Lsn(meta.last_position),
                        expected: 0,
                        found: 0,
                    })),
                    Err(e) => Err(BackError::Store(StoreError::Io(io::Error::other(
                        e.to_string(),
                    )))),
                }
            }
            Err(RunError::Io(e)) => Err(BackError::Store(StoreError::Io(e))),
            Err(other) => Err(BackError::Store(StoreError::Io(io::Error::other(
                other.to_string(),
            )))),
        }
    }

    fn read_piece(
        &self,
        meta: &FileMeta,
        from: &[u8],
        resume: Option<&[u8]>,
        end: Option<&[u8]>,
        want: usize,
        found_by: FoundBy,
    ) -> Result<(Vec<OwnedEntry>, bool), BackError> {
        let try_once = || -> Result<(Vec<OwnedEntry>, bool), RunError> {
            let (file, run) = self.open_run(meta)?;
            let blocks = FallbackFileBlocks::new(
                &*file,
                self.settings.block_size as usize,
                self.preferred_reads,
                &self.direct_unsupported,
            );
            let mut out = Vec::new();
            let mut bytes = 0usize;
            for item in run.cursor(&blocks, from)? {
                let entry = item?;
                if resume.is_some_and(|k| entry.key.as_slice() <= k) {
                    continue;
                }
                if end.is_some_and(|hi| entry.key.as_slice() >= hi) {
                    return Ok((out, false));
                }
                bytes = bytes.saturating_add(entry.key.len() + entry.value.len());
                out.push(entry);
                if out.len() >= want || bytes >= SCAN_PIECE_BYTES {
                    return Ok((out, true));
                }
            }
            Ok((out, false))
        };
        match try_once() {
            Ok(res) => Ok(res),
            Err(RunError::Format(_)) => {
                let (_, repaired) = self.scrub_file(meta, found_by)?;
                if !repaired {
                    return Err(BackError::Damage(Damage {
                        found_by,
                        file: meta.id.get(),
                        unit: 0,
                        first: Lsn(meta.first_position),
                        last: Lsn(meta.last_position),
                        expected: 0,
                        found: 0,
                    }));
                }
                match try_once() {
                    Ok(res) => Ok(res),
                    Err(RunError::Format(_)) => Err(BackError::Damage(Damage {
                        found_by,
                        file: meta.id.get(),
                        unit: 0,
                        first: Lsn(meta.first_position),
                        last: Lsn(meta.last_position),
                        expected: 0,
                        found: 0,
                    })),
                    Err(e) => Err(BackError::Store(StoreError::Io(io::Error::other(
                        e.to_string(),
                    )))),
                }
            }
            Err(RunError::Io(e)) => Err(BackError::Store(StoreError::Io(e))),
            Err(other) => Err(BackError::Store(StoreError::Io(io::Error::other(
                other.to_string(),
            )))),
        }
    }
}

/// Active flush waiting for [`StateBack::step`] or [`StateBack::wait`].
struct PendingFlush {
    changes: Arc<Table>,
    upto: Lsn,
    mark: JournalMark,
    bytes: u64,
}

/// Immutable reader snapshot over a `zero-rs-state` [`RunList`].
struct StateBackVersion {
    ctx: Arc<ReadCtx>,
    run_list: Arc<RunList>,
    files: Vec<FileMeta>,
    position: Lsn,
    mark: JournalMark,
    seal_boundary: u64,
    unit_bytes: usize,
    journal_secret: u64,
}

impl StateBackVersion {
    fn new(
        ctx: Arc<ReadCtx>,
        run_list: Arc<RunList>,
        position: Lsn,
        mark: JournalMark,
        seal_boundary: u64,
        unit_bytes: usize,
        journal_secret: u64,
    ) -> Self {
        let mut by_id: BTreeMap<FileId, FileMeta> = BTreeMap::new();
        for level in &run_list.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        for f in &g.files {
                            by_id.entry(f.id).or_insert_with(|| f.clone());
                        }
                    }
                    LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            for f in &g.files {
                                by_id.entry(f.id).or_insert_with(|| f.clone());
                            }
                        }
                        for f in &m.outputs {
                            by_id.entry(f.id).or_insert_with(|| f.clone());
                        }
                    }
                }
            }
        }
        Self {
            ctx,
            run_list,
            files: by_id.into_values().collect(),
            position,
            mark,
            seal_boundary,
            unit_bytes,
            journal_secret,
        }
    }
}

impl BackVersion for StateBackVersion {
    fn position(&self) -> Lsn {
        self.position
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        if key.len() > STATE_MAX_KEY_BYTES {
            return Ok(None);
        }
        let ikey = encode_key(key);
        for meta in self.run_list.candidate_files(&ikey) {
            match self.ctx.get_in_file(meta, &ikey)? {
                Found::Entry { op: Op::Put, value } => return Ok(Some(Change::Put(value))),
                Found::Entry {
                    op: Op::Delete | Op::Add,
                    ..
                }
                | Found::Deleted => return Ok(None),
                Found::Absent => {}
            }
        }
        Ok(None)
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        let (start, skip_start) = match from {
            Bound::Unbounded => (TABLE_PREFIX.to_vec(), None),
            Bound::Included(k) => (encode_key(k), None),
            Bound::Excluded(k) => {
                let ek = encode_key(k);
                (ek.clone(), Some(ek))
            }
        };
        let end = match to {
            Bound::Unbounded => Some(vec![0u8, 1u8]),
            Bound::Excluded(k) => Some(encode_key(k)),
            Bound::Included(k) => {
                let mut ek = encode_key(k);
                ek.push(0u8);
                Some(ek)
            }
        };
        Box::new(StateRangeIter::new(
            &self.ctx,
            &self.run_list,
            start,
            skip_start,
            end,
        ))
    }

    fn parts(&self) -> usize {
        self.files.len()
    }

    fn check(&self, part: usize) -> Result<(), BackError> {
        let mut counts = RunCheckCounts::default();
        self.check_counted(part, &mut counts)
    }

    fn check_counted(&self, part: usize, counts: &mut RunCheckCounts) -> Result<(), BackError> {
        let Some(meta) = self.files.get(part) else {
            return Ok(());
        };
        let (bytes_read, _) = self.ctx.scrub_file(meta, FoundBy::Check)?;
        counts.bytes_read = counts.bytes_read.saturating_add(bytes_read);
        Ok(())
    }

    fn part_file(&self, part: usize) -> (String, u64) {
        match self.files.get(part) {
            Some(meta) => (meta.id.file_name(), meta.id.get()),
            None => (format!("part-{part}"), part as u64 + 1),
        }
    }

    fn manifest_generation(&self) -> Option<u64> {
        Some(self.seal_boundary)
    }

    fn journal_mark(&self) -> Option<JournalMark> {
        Some(self.mark)
    }

    fn unit_bytes(&self) -> Option<usize> {
        Some(self.unit_bytes)
    }

    fn journal_secret(&self) -> Option<u64> {
        Some(self.journal_secret)
    }
}

struct RangeSource {
    files: Vec<FileMeta>,
    clip_start: Vec<u8>,
    clip_end: Option<Vec<u8>>,
    entries: VecDeque<OwnedEntry>,
    file: usize,
    resume: Option<Vec<u8>>,
    piece: usize,
}

impl RangeSource {
    fn next_entry(&mut self, ctx: &ReadCtx) -> Result<Option<OwnedEntry>, BackError> {
        loop {
            if let Some(entry) = self.entries.pop_front() {
                return Ok(Some(entry));
            }
            if self.file >= self.files.len() {
                return Ok(None);
            }
            let meta = &self.files[self.file];
            let from = self.resume.as_deref().unwrap_or(&self.clip_start);
            let (piece, more) = ctx.read_piece(
                meta,
                from,
                self.resume.as_deref(),
                self.clip_end.as_deref(),
                self.piece,
                FoundBy::Scan,
            )?;
            self.piece = self.piece.saturating_mul(2).min(SCAN_PIECE_MAX);
            match piece.last() {
                Some(last) if more => self.resume = Some(last.key.clone()),
                _ => self.file += 1,
            }
            self.entries.extend(piece);
        }
    }
}

#[derive(Eq, PartialEq)]
struct HeapItem {
    key: Vec<u8>,
    rank: usize,
    op: Op,
    value: Vec<u8>,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.rank.cmp(&self.rank))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct StateRangeIter<'a> {
    ctx: &'a ReadCtx,
    sources: Vec<RangeSource>,
    heap: BinaryHeap<HeapItem>,
    skip_start: Option<Vec<u8>>,
    started: bool,
    cur_key: Vec<u8>,
    cur_val: Vec<u8>,
}

impl<'a> StateRangeIter<'a> {
    fn new(
        ctx: &'a ReadCtx,
        run_list: &RunList,
        start: Vec<u8>,
        skip_start: Option<Vec<u8>>,
        end: Option<Vec<u8>>,
    ) -> Self {
        let mut sources = Vec::new();
        let mut push_files =
            |files: &[FileMeta], clip_lo: Option<&[u8]>, clip_hi: Option<&[u8]>| {
                let lo = match clip_lo {
                    Some(c) if c > start.as_slice() => c.to_vec(),
                    _ => start.clone(),
                };
                let hi = match (&end, clip_hi) {
                    (Some(a), Some(b)) => Some(a.as_slice().min(b).to_vec()),
                    (Some(a), None) => Some(a.clone()),
                    (None, Some(b)) => Some(b.to_vec()),
                    (None, None) => None,
                };
                if let Some(ref h) = hi
                    && lo.as_slice() >= h.as_slice()
                {
                    return;
                }
                let matching: Vec<FileMeta> = files
                    .iter()
                    .filter(|f| {
                        let after_lo = if f.last_key_exclusive {
                            f.last_key.as_slice() > lo.as_slice()
                        } else {
                            f.last_key.as_slice() >= lo.as_slice()
                        };
                        let before_hi = hi.as_deref().is_none_or(|h| f.first_key.as_slice() < h);
                        after_lo && before_hi
                    })
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    return;
                }
                sources.push(RangeSource {
                    files: matching,
                    clip_start: lo,
                    clip_end: hi,
                    entries: VecDeque::new(),
                    file: 0,
                    resume: None,
                    piece: SCAN_PIECE_FIRST,
                });
            };
        for level in &run_list.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => push_files(&g.files, None, None),
                    LevelSlot::Merging(m) => {
                        if let Some(c) = &m.cursor {
                            push_files(&m.outputs, None, Some(c.as_slice()));
                        }
                        for g in &m.inputs {
                            push_files(&g.files, m.cursor.as_deref(), None);
                        }
                    }
                }
            }
        }
        Self {
            ctx,
            sources,
            heap: BinaryHeap::new(),
            skip_start,
            started: false,
            cur_key: Vec::new(),
            cur_val: Vec::new(),
        }
    }

    fn init(&mut self) -> Result<(), BackError> {
        self.started = true;
        for (rank, src) in self.sources.iter_mut().enumerate() {
            if let Some(entry) = src.next_entry(self.ctx)? {
                self.heap.push(HeapItem {
                    key: entry.key,
                    rank,
                    op: entry.op,
                    value: entry.value,
                });
            }
        }
        Ok(())
    }
}

impl ChangeIter for StateRangeIter<'_> {
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError> {
        if !self.started {
            self.init()?;
        }
        loop {
            let Some(first) = self.heap.pop() else {
                return Ok(None);
            };
            let key = first.key;
            let winner_op = first.op;
            let winner_val = first.value;
            let mut ranks = vec![first.rank];
            while self.heap.peek().is_some_and(|h| h.key == key) {
                ranks.push(self.heap.pop().expect("peeked").rank);
            }
            for rank in ranks {
                if let Some(next) = self.sources[rank].next_entry(self.ctx)? {
                    self.heap.push(HeapItem {
                        key: next.key,
                        rank,
                        op: next.op,
                        value: next.value,
                    });
                }
            }
            if self.skip_start.as_deref() == Some(key.as_slice()) {
                continue;
            }
            if winner_op != Op::Put {
                continue;
            }
            let Some(user_key) = decode_key(&key) else {
                continue;
            };
            self.cur_key.clear();
            self.cur_key.extend_from_slice(user_key);
            self.cur_val.clear();
            self.cur_val.extend_from_slice(&winner_val);
            return Ok(Some((&self.cur_key[..], Some(&self.cur_val[..]))));
        }
    }
}

/// Copies `src_name` from `from` into `to` atomically via `.tmp`, sync, rename.
fn copy_file_atomic(from: &dyn Dir, to: &dyn Dir, name: &str) -> Result<(), StoreError> {
    let tmp = format!("{name}.tmp");
    if to.exists(&tmp)? {
        remove_if_present(to, &tmp)?;
    }
    let src = from.open(name)?;
    let len = src.len()?;
    let mut dst = to.create(&tmp)?;
    let mut buf = vec![0u8; (64 << 10).min(len.max(1) as usize)];
    let mut off = 0u64;
    let res = (|| -> io::Result<()> {
        while off < len {
            let take = (len - off).min(buf.len() as u64) as usize;
            let n = src.read_at(off, &mut buf[..take])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("source file {name} ended early"),
                ));
            }
            dst.write_at(off, &buf[..n])?;
            off += n as u64;
        }
        dst.sync()
    })();
    drop(dst);
    drop(src);
    if let Err(e) = res {
        let _ = remove_if_present(to, &tmp);
        return Err(StoreError::Io(e));
    }
    if let Err(e) = to.rename(&tmp, name) {
        let _ = remove_if_present(to, &tmp);
        return Err(StoreError::Io(e));
    }
    Ok(())
}

fn encode_backup_record(
    generation: u64,
    replica: u64,
    position: Lsn,
    mark: JournalMark,
    anchor: Option<LogAnchor>,
    unit_bytes: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; unit_bytes.max(76)];
    out[..4].copy_from_slice(&BACKUP_MAGIC);
    out[4..8].copy_from_slice(&BACKUP_VERSION.to_le_bytes());
    out[8..16].copy_from_slice(&generation.to_le_bytes());
    out[16..24].copy_from_slice(&replica.to_le_bytes());
    out[24..32].copy_from_slice(&position.0.to_le_bytes());
    out[32..40].copy_from_slice(&mark.epoch.to_le_bytes());
    out[40..48].copy_from_slice(&mark.seq.to_le_bytes());
    if let Some(a) = anchor {
        out[48] = 1;
        out[52..60].copy_from_slice(&a.first.0.to_le_bytes());
        out[60..64].copy_from_slice(&a.count.to_le_bytes());
        out[64..72].copy_from_slice(&a.chain_hash.to_le_bytes());
    }
    let crc = crc32c(&out[..72]);
    out[72..76].copy_from_slice(&crc.to_le_bytes());
    out
}

fn write_backup_record(
    bk_dir: &dyn Dir,
    generation: u64,
    replica: u64,
    position: Lsn,
    mark: JournalMark,
    anchor: Option<LogAnchor>,
    unit_bytes: usize,
) -> Result<(), StoreError> {
    let bytes = encode_backup_record(generation, replica, position, mark, anchor, unit_bytes);
    if bk_dir.exists(BACKUP_RECORD_TMP)? {
        remove_if_present(bk_dir, BACKUP_RECORD_TMP)?;
    }
    let mut f = bk_dir.create(BACKUP_RECORD_TMP)?;
    let res = f.write_at(0, &bytes).and_then(|()| f.sync());
    drop(f);
    if let Err(e) = res {
        let _ = remove_if_present(bk_dir, BACKUP_RECORD_TMP);
        return Err(StoreError::Io(e));
    }
    bk_dir.rename(BACKUP_RECORD_TMP, BACKUP_RECORD_NAME)?;
    Ok(())
}

/// View backend over `zero-rs-state` sorted runs, checkpoints, shared
/// [`BlockCache`], 15+1 XOR parity repair, and `scrub_run` verification.
pub(crate) struct StateBack {
    dir: Arc<dyn Dir>,
    ctx: Arc<ReadCtx>,
    settings: Settings,
    resources: StateViewResources,
    l0_stop: usize,
    unit_bytes: usize,
    journal_secret: u64,
    identity: Identity,
    levels: Levels,
    current_seal: Seal,
    current_intent: Intent,
    position: (Lsn, JournalMark),
    published: Arc<StateBackVersion>,
    retired_versions: Vec<Weak<StateBackVersion>>,
    pending_flush: Option<PendingFlush>,
    awaiting_seals: BTreeMap<u64, (Lsn, JournalMark, StateMeta)>,
    pending_evicted_seals: Vec<u64>,
    has_unreaped_files: bool,
    file_blocks: HashMap<FileId, u32>,
    installs: u64,
    merges: u64,
    moves: u64,
    work_read_bytes: u64,
    work_written_bytes: u64,
    peak_cache_bytes: u64,
    created_fresh: bool,
    stopped: bool,
}

impl StateBack {
    fn pace_write(&self, bytes: u64) {
        let mut pacer = self
            .resources
            .merge_pacer
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if pacer.rate_bps() > 0 {
            let now = self.resources.clock.now();
            let _wait = pacer.reserve(now, bytes);
        }
    }

    fn note_cache_peak(&mut self) {
        let s = self.ctx.cache.stats();
        let total = s
            .part_bytes
            .saturating_add(s.data_bytes)
            .saturating_add(s.borrowed_bytes);
        self.peak_cache_bytes = self.peak_cache_bytes.max(total);
    }

    fn publish_version(&mut self) {
        let next = Arc::new(StateBackVersion::new(
            Arc::clone(&self.ctx),
            self.levels.installed(),
            self.position.0,
            self.position.1,
            self.current_seal.boundary,
            self.unit_bytes,
            self.journal_secret,
        ));
        let old = std::mem::replace(&mut self.published, next);
        self.retired_versions.push(Arc::downgrade(&old));
    }

    fn write_table_run(
        &mut self,
        id: FileId,
        changes: &Table,
        first_position: u64,
        last_position: u64,
    ) -> Result<(FileMeta, u64), BackError> {
        let spec = RunSpec {
            id,
            level: 0,
            last_level: false,
            last: true,
            first_position,
            last_position,
            inputs: Vec::new(),
        };
        let bs = self.settings.block_size as usize;
        let cap = (changes.bytes() as usize)
            .saturating_add(bs * 4)
            .min(MAX_BUILDER_CAPACITY);
        let mut builder = RunBuilder::with_capacity(spec, &self.settings, cap);
        for (key, change) in changes.range(Bound::Unbounded) {
            let ikey = encode_key(key);
            match change {
                Change::Put(v) => builder
                    .add(Op::Put, &ikey, v)
                    .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?,
                Change::Delete => builder
                    .add(Op::Delete, &ikey, b"")
                    .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?,
            }
        }
        let built = builder
            .finish()
            .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?;
        let meta = FileMeta::from_built(&built, Vec::new());
        let len = built.image.len() as u64;
        let blocks = built.layout.content();
        self.pace_write(len);
        write_run_sync(&*self.dir, &built, self.ctx.effective_reads())
            .map_err(|e| map_run_write_err(e, &mut self.stopped))?;
        if !built.pinned.is_empty() {
            self.ctx.cache.install(meta.id, built.pinned);
        }
        self.file_blocks.insert(meta.id, blocks);
        self.work_written_bytes = self.work_written_bytes.saturating_add(len);
        self.resources.counters.add_written(len);
        self.note_cache_peak();
        Ok((meta, len))
    }

    fn commit_seal(&mut self, seal: Seal, maybe_intent: Option<Intent>) -> Result<(), BackError> {
        checkpoint::write_seal(&*self.dir, &seal, self.ctx.effective_reads())
            .map_err(|e| map_cp_err(e, &mut self.stopped))?;
        if let Some(evicted) = self.levels.record_counted_seal(seal.clone()) {
            self.pending_evicted_seals.push(evicted.boundary);
            self.has_unreaped_files = true;
        }
        if let Some((upto, mark, _)) = self.awaiting_seals.remove(&seal.boundary) {
            self.position = (upto, mark);
            self.installs = self.installs.saturating_add(1);
        }
        self.current_seal = seal;
        if let Some(intent) = maybe_intent {
            self.current_intent = intent;
        }
        self.publish_version();
        Ok(())
    }

    fn flush_pending(&mut self) -> Result<u64, BackError> {
        let Some(flush) = self.pending_flush.take() else {
            return Ok(0);
        };
        let boundary = self.levels.latest_boundary() + 1;
        let (flushed_meta, spent) =
            if flush.bytes == 0 || flush.changes.range(Bound::Unbounded).next().is_none() {
                (None, 0)
            } else {
                let id = FileId::new(boundary, 0, 0)
                    .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?;
                match self.write_table_run(id, &flush.changes, self.position.0.0, flush.upto.0) {
                    Ok((meta, len)) => (Some(meta), len),
                    Err(err) => {
                        if !self.stopped {
                            self.pending_flush = Some(flush);
                        }
                        return Err(err);
                    }
                }
            };
        let meta_rec = StateMeta {
            identity: self.identity.clone(),
            journal_secret: self.journal_secret,
            mark: flush.mark,
            unit_bytes: self.unit_bytes as u32,
        };
        let flushed_bytes = flushed_meta.as_ref().map_or(0, FileMeta::logical_bytes);
        let res = self
            .levels
            .on_flush(
                boundary,
                flush.upto.0,
                flushed_meta,
                flushed_bytes,
                true,
                meta_rec.encode(),
            )
            .map_err(|e| {
                self.stopped = true;
                BackError::Store(StoreError::Corrupt(e.to_string()))
            })?;
        let intent = res.intent.ok_or_else(|| {
            self.stopped = true;
            BackError::Store(StoreError::Invalid(format!(
                "missing intent for checkpoint boundary {boundary}"
            )))
        })?;
        checkpoint::write_intent(&*self.dir, &intent, self.ctx.effective_reads())
            .map_err(|e| map_cp_err(e, &mut self.stopped))?;
        self.awaiting_seals
            .insert(boundary, (flush.upto, flush.mark, meta_rec));
        for seal in res.newly_sealed {
            let keep_intent = (seal.boundary == boundary).then(|| intent.clone());
            self.commit_seal(seal, keep_intent)?;
        }
        if !self.awaiting_seals.contains_key(&boundary) {
            self.current_intent = intent;
        }
        self.publish_version();
        Ok(spent)
    }

    fn execute_merge_piece_sync(
        &mut self,
        planned: &PlannedPiece,
    ) -> Result<(PieceOutput, u64), BackError> {
        let PieceKind::Merge {
            dst_level,
            last_level,
            bottommost,
            input_runs,
            inputs,
            erased,
            range,
            ..
        } = &planned.kind
        else {
            return Err(BackError::Store(StoreError::Invalid(
                "unexpected erase-cut piece in state-backed view".into(),
            )));
        };

        let (moved_raw, to_merge) =
            rule::partition_moved_inputs(inputs, range, *dst_level, *bottommost, erased);
        let moved: Vec<FileMeta> = moved_raw
            .into_iter()
            .map(|f| f.at_level(*dst_level))
            .collect();
        if to_merge.is_empty() {
            self.moves = self.moves.saturating_add(moved.len() as u64);
            let mut stats = PieceStats::default();
            stats.files_moved = moved.len() as u64;
            return Ok((
                PieceOutput {
                    piece: planned.id,
                    written: Vec::new(),
                    stats,
                    moved,
                },
                0,
            ));
        }

        let mut input_ids: Vec<FileId> = to_merge.iter().map(|f| f.id).collect();
        input_ids.sort_unstable();
        input_ids.dedup();
        let merge_set: BTreeSet<FileId> = input_ids.iter().copied().collect();
        let first_position = to_merge.iter().map(|f| f.first_position).min().unwrap_or(0);
        let last_position = to_merge
            .iter()
            .map(|f| f.last_position)
            .max()
            .unwrap_or(first_position);
        let cut_bytes = rule::file_cut_bytes(&self.settings);

        let mut sources = Vec::new();
        for group in input_runs {
            let mut files: Vec<FileMeta> = group
                .files
                .iter()
                .filter(|f| merge_set.contains(&f.id))
                .cloned()
                .collect();
            if files.is_empty() {
                continue;
            }
            files.sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            let lo = range.start.clone().unwrap_or_else(|| TABLE_PREFIX.to_vec());
            let hi = range.end.clone();
            sources.push(RangeSource {
                files,
                clip_start: lo,
                clip_end: hi,
                entries: VecDeque::new(),
                file: 0,
                resume: None,
                piece: SCAN_PIECE_FIRST,
            });
        }

        let mut heap = BinaryHeap::new();
        for (rank, src) in sources.iter_mut().enumerate() {
            if let Some(entry) = src.next_entry(&self.ctx)? {
                heap.push(HeapItem {
                    key: entry.key,
                    rank,
                    op: entry.op,
                    value: entry.value,
                });
            }
        }

        let mut written = Vec::new();
        let mut next_index = 0u32;
        let mut builder: Option<RunBuilder<'_>> = None;
        let mut bytes_read = 0u64;
        let mut bytes_written = 0u64;
        let mut entries_read = 0u64;
        let mut entries_written = 0u64;

        let flush_builder = |b_opt: &mut Option<RunBuilder<'_>>,
                             is_last: bool,
                             dir: &dyn Dir,
                             reads: Reads,
                             cache: &BlockCache,
                             counters: &DeviceCounters,
                             file_blocks: &mut HashMap<FileId, u32>,
                             written: &mut Vec<FileMeta>,
                             bytes_written: &mut u64,
                             stopped: &mut bool|
         -> Result<(), BackError> {
            let Some(mut b) = b_opt.take() else {
                return Ok(());
            };
            if b.is_empty() {
                return Ok(());
            }
            b.set_last(is_last);
            let built = b
                .finish()
                .map_err(|e| map_run_write_err(RunError::Format(e), stopped))?;
            let meta = FileMeta::from_built(&built, Vec::new());
            let len = built.image.len() as u64;
            let blocks = built.layout.content();
            write_run_sync(dir, &built, reads).map_err(|e| map_run_write_err(e, stopped))?;
            if !built.pinned.is_empty() {
                cache.install(meta.id, built.pinned);
            }
            file_blocks.insert(meta.id, blocks);
            *bytes_written = bytes_written.saturating_add(len);
            counters.add_written(len);
            written.push(meta);
            Ok(())
        };

        while let Some(first) = heap.pop() {
            let key = first.key;
            let winner_op = first.op;
            let winner_val = first.value;
            bytes_read = bytes_read.saturating_add((key.len() + winner_val.len()) as u64);
            entries_read = entries_read.saturating_add(1);
            let mut ranks = vec![first.rank];
            while heap.peek().is_some_and(|h| h.key == key) {
                let dup = heap.pop().expect("peeked");
                bytes_read = bytes_read.saturating_add((dup.key.len() + dup.value.len()) as u64);
                entries_read = entries_read.saturating_add(1);
                ranks.push(dup.rank);
            }
            for rank in ranks {
                if let Some(next) = sources[rank].next_entry(&self.ctx)? {
                    heap.push(HeapItem {
                        key: next.key,
                        rank,
                        op: next.op,
                        value: next.value,
                    });
                }
            }
            if *bottommost && winner_op == Op::Delete {
                continue;
            }
            if builder.is_none() {
                let id = FileId::new(planned.id.boundary, u32::from(planned.id.job), next_index)
                    .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?;
                next_index += 1;
                let spec = RunSpec {
                    id,
                    level: *dst_level,
                    last_level: *last_level,
                    last: false,
                    first_position,
                    last_position,
                    inputs: input_ids.clone(),
                };
                let cap = (cut_bytes as usize).min(MAX_BUILDER_CAPACITY);
                builder = Some(RunBuilder::with_capacity(spec, &self.settings, cap));
            }
            let val = if winner_op == Op::Delete {
                &[][..]
            } else {
                &winner_val[..]
            };
            builder
                .as_mut()
                .expect("initialized")
                .add(winner_op, &key, val)
                .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?;
            entries_written = entries_written.saturating_add(1);
            if builder
                .as_ref()
                .is_some_and(|b| b.data_bytes() >= cut_bytes)
            {
                let reads = self.ctx.effective_reads();
                flush_builder(
                    &mut builder,
                    false,
                    &*self.dir,
                    reads,
                    &self.ctx.cache,
                    &self.resources.counters,
                    &mut self.file_blocks,
                    &mut written,
                    &mut bytes_written,
                    &mut self.stopped,
                )?;
            }
        }
        let reads = self.ctx.effective_reads();
        flush_builder(
            &mut builder,
            true,
            &*self.dir,
            reads,
            &self.ctx.cache,
            &self.resources.counters,
            &mut self.file_blocks,
            &mut written,
            &mut bytes_written,
            &mut self.stopped,
        )?;
        self.pace_write(bytes_written);
        self.work_read_bytes = self.work_read_bytes.saturating_add(bytes_read);
        self.work_written_bytes = self.work_written_bytes.saturating_add(bytes_written);
        self.merges = self.merges.saturating_add(1);
        self.moves = self.moves.saturating_add(moved.len() as u64);
        self.note_cache_peak();
        let spent = bytes_read.saturating_add(bytes_written);
        let mut stats = PieceStats::default();
        stats.bytes_read = bytes_read;
        stats.bytes_written = bytes_written;
        stats.entries_read = entries_read;
        stats.entries_written = entries_written;
        stats.files_moved = moved.len() as u64;
        Ok((
            PieceOutput {
                piece: planned.id,
                written,
                stats,
                moved,
            },
            spent,
        ))
    }

    fn run_one_piece(&mut self) -> Result<u64, BackError> {
        let Some(planned) = self.levels.pending_pieces().into_iter().next() else {
            return Ok(0);
        };
        let (output, spent) = self.execute_merge_piece_sync(&planned)?;
        let res = self.levels.complete_piece(output).map_err(|e| {
            self.stopped = true;
            BackError::Store(StoreError::Corrupt(e.to_string()))
        })?;
        for seal in res.newly_sealed {
            self.commit_seal(seal, None)?;
        }
        self.publish_version();
        Ok(spent)
    }

    fn owed_estimate(&self) -> u64 {
        let flush = self.pending_flush.as_ref().map_or(0, |f| f.bytes.max(1));
        let pieces: u64 = self
            .levels
            .pending_pieces()
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.estimated_bytes.max(1)));
        flush.saturating_add(pieces)
    }

    #[cfg(any(test, feature = "simulator"))]
    fn finish_flush_only(&mut self) -> Result<(), BackError> {
        if self.pending_flush.is_some() {
            self.flush_pending()?;
        }
        while !self.awaiting_seals.is_empty() && self.levels.pending_piece_count() > 0 {
            self.run_one_piece()?;
        }
        Ok(())
    }

    fn copy_backup_inner(
        &self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
        write_record: bool,
    ) -> Result<BackupInfo, BackError> {
        let seal = &self.current_seal;
        let intent_name = intent_file_name(seal.boundary);
        let seal_name = seal_file_name(seal.boundary);
        for f in &seal.files {
            copy_file_atomic(&*self.dir, to, &f.id.file_name())?;
        }
        copy_file_atomic(&*self.dir, to, &intent_name)?;
        if write_record {
            write_backup_record(
                to,
                seal.boundary,
                replica,
                self.position.0,
                self.position.1,
                anchor,
                self.unit_bytes,
            )?;
        }
        to.sync()?;
        copy_file_atomic(&*self.dir, to, &seal_name)?;
        to.sync()?;

        let keep_runs: BTreeSet<String> = seal.files.iter().map(|f| f.id.file_name()).collect();
        for name in to.list()? {
            if let Some(b) = parse_seal_file_name(&name)
                && b != seal.boundary
            {
                let _ = remove_if_present(to, &name);
            } else if let Some(b) = parse_intent_file_name(&name)
                && b != seal.boundary
            {
                let _ = remove_if_present(to, &name);
            } else if FileId::parse_file_name(&name).is_some() && !keep_runs.contains(&name) {
                let _ = remove_if_present(to, &name);
            }
        }
        to.sync()?;
        Ok(BackupInfo {
            position: self.position.0,
            mark: self.position.1,
            generation: seal.boundary,
            runs: seal.files.len() as u64,
        })
    }
}

impl Back for StateBack {
    type Settings = StateBackSettings;

    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &Self::Settings,
    ) -> Result<Self, BackError> {
        let (dir_unit, state_settings) = settings.validate_and_build(&*dir)?;
        let names = dir.list()?;
        if names.iter().any(|n| is_map_view_file(n)) {
            return Err(StoreError::Invalid(
                "directory holds a FileViewStore, not a state-backed DiskViewStore".into(),
            )
            .into());
        }
        let has_seals = names.iter().any(|n| parse_seal_file_name(n).is_some());
        let has_intents = names.iter().any(|n| parse_intent_file_name(n).is_some());
        let has_runs = names.iter().any(|n| FileId::parse_file_name(n).is_some());
        let highest_seal = names.iter().filter_map(|n| parse_seal_file_name(n)).max();
        let cache = settings.resources.for_store_cache();

        if !has_seals {
            let has_journal = dir.open_subdir(JOURNAL_DIR)?.is_some();
            if has_runs || has_journal {
                return Err(BackError::Damage(open_damage_at(0, Lsn(0))));
            }
            if has_intents {
                let intents: Vec<u64> = names
                    .iter()
                    .filter_map(|n| parse_intent_file_name(n))
                    .collect();
                let is_empty_init_intent = intents == [1]
                    && checkpoint::read_intent(&*dir, 1, settings.resources.reads).is_ok_and(
                        |int| {
                            int.boundary == 1
                                && int.position == 0
                                && int.files.is_empty()
                                && int.merges.is_empty()
                                && int.pieces.is_empty()
                                && StateMeta::decode(&int.small).is_some_and(|m| m.mark.seq == 0)
                        },
                    );
                if !is_empty_init_intent {
                    return Err(BackError::Damage(open_damage_at(0, Lsn(0))));
                }
            }
            let mut levels = Levels::new(state_settings.clone())
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            let meta = StateMeta {
                identity: identity.clone(),
                journal_secret: settings.journal_secret,
                mark: JournalMark { epoch: 1, seq: 0 },
                unit_bytes: dir_unit as u32,
            };
            let res = levels
                .on_flush(1, 0, None, 0, true, meta.encode())
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            let intent = res
                .intent
                .ok_or_else(|| StoreError::Invalid("missing initial checkpoint intent".into()))?;
            let seal = res
                .newly_sealed
                .into_iter()
                .next()
                .ok_or_else(|| StoreError::Invalid("missing initial checkpoint seal".into()))?;
            let mut stopped = false;
            checkpoint::write_intent(&*dir, &intent, settings.resources.reads)
                .map_err(|e| map_cp_err(e, &mut stopped))?;
            checkpoint::write_seal(&*dir, &seal, settings.resources.reads)
                .map_err(|e| map_cp_err(e, &mut stopped))?;
            levels.record_counted_seal(seal.clone());
            let ctx = Arc::new(ReadCtx {
                dir: Arc::clone(&dir),
                settings: state_settings.clone(),
                cache,
                counters: Arc::clone(&settings.resources.counters),
                preferred_reads: settings.resources.reads,
                direct_unsupported: AtomicBool::new(false),
                runs: Mutex::new(HashMap::new()),
            });
            let published = Arc::new(StateBackVersion::new(
                Arc::clone(&ctx),
                levels.installed(),
                Lsn(0),
                meta.mark,
                seal.boundary,
                dir_unit,
                settings.journal_secret,
            ));
            return Ok(Self {
                dir,
                ctx,
                settings: state_settings,
                resources: settings.resources.clone(),
                l0_stop: settings.l0_stop,
                unit_bytes: dir_unit,
                journal_secret: settings.journal_secret,
                identity: identity.clone(),
                levels,
                current_seal: seal,
                current_intent: intent,
                position: (Lsn(0), meta.mark),
                published,
                retired_versions: Vec::new(),
                pending_flush: None,
                awaiting_seals: BTreeMap::new(),
                pending_evicted_seals: Vec::new(),
                has_unreaped_files: false,
                file_blocks: HashMap::new(),
                installs: 0,
                merges: 0,
                moves: 0,
                work_read_bytes: 0,
                work_written_bytes: 0,
                peak_cache_bytes: 0,
                created_fresh: true,
                stopped: false,
            });
        }

        let probe_name = seal_file_name(highest_seal.expect("has_seals"));
        let reads = probe_reads(&*dir, settings.resources.reads, &probe_name);
        let recovered = ladder::recover(
            &*dir,
            &state_settings,
            RecoveryOptions {
                reads,
                in_group: false,
                read_only: false,
                counters: Some(&settings.resources.counters),
            },
        )
        .map_err(|err| match err {
            LadderError::Io(e) => BackError::Store(StoreError::Io(e)),
            LadderError::SettingsMismatch(e) => {
                BackError::Store(StoreError::Invalid(e.to_string()))
            }
            LadderError::NeedsPeerRepair { boundary: _, files } => {
                let first = files.first();
                BackError::Damage(Damage {
                    found_by: FoundBy::Open,
                    file: first.map_or(0, |f| f.sealed.id.get()),
                    unit: first.map_or(0, |f| u64::from(f.block)),
                    first: Lsn(0),
                    last: Lsn(0),
                    expected: 0,
                    found: 0,
                })
            }
            LadderError::Unrecoverable { file, block, .. } => BackError::Damage(Damage {
                found_by: FoundBy::Open,
                file: file.map_or(0, FileId::get),
                unit: u64::from(block),
                first: Lsn(0),
                last: Lsn(0),
                expected: 0,
                found: 0,
            }),
        })?;
        let Some(cp) = recovered.checkpoint else {
            return Err(BackError::Damage(open_damage_at(0, Lsn(0))));
        };
        let Some(meta) = StateMeta::decode(&cp.intent.small) else {
            return Err(BackError::Damage(open_damage_at(
                cp.seal.boundary,
                Lsn(cp.seal.position),
            )));
        };
        check_identity(&meta, identity, settings.journal_secret)?;
        let unit_bytes = meta.unit_bytes as usize;
        let mut file_blocks = HashMap::new();
        for (id, layout) in &cp.layouts {
            file_blocks.insert(*id, layout.content());
        }
        let ctx = Arc::new(ReadCtx {
            dir: Arc::clone(&dir),
            settings: state_settings.clone(),
            cache,
            counters: Arc::clone(&settings.resources.counters),
            preferred_reads: reads,
            direct_unsupported: AtomicBool::new(reads == Reads::ThroughCache),
            runs: Mutex::new(HashMap::new()),
        });
        let position = (Lsn(cp.seal.position), meta.mark);
        let published = Arc::new(StateBackVersion::new(
            Arc::clone(&ctx),
            recovered.levels.installed(),
            position.0,
            position.1,
            cp.seal.boundary,
            unit_bytes,
            meta.journal_secret,
        ));
        Ok(Self {
            dir,
            ctx,
            settings: state_settings,
            resources: settings.resources.clone(),
            l0_stop: settings.l0_stop,
            unit_bytes,
            journal_secret: meta.journal_secret,
            identity: meta.identity,
            levels: recovered.levels,
            current_seal: cp.seal,
            current_intent: cp.intent,
            position,
            published,
            retired_versions: Vec::new(),
            pending_flush: None,
            awaiting_seals: BTreeMap::new(),
            pending_evicted_seals: Vec::new(),
            has_unreaped_files: false,
            file_blocks,
            installs: 0,
            merges: 0,
            moves: 0,
            work_read_bytes: 0,
            work_written_bytes: 0,
            peak_cache_bytes: 0,
            created_fresh: false,
            stopped: false,
        })
    }

    fn position(&self) -> (Lsn, JournalMark) {
        self.position
    }

    fn install(
        &mut self,
        changes: Arc<Table>,
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<(), BackError> {
        if self.stopped {
            return Err(stopped_err());
        }
        if !self.ready() {
            return Err(StoreError::Invalid(
                "cannot install a table while the state-backed store is not ready".into(),
            )
            .into());
        }
        let bytes = changes.bytes();
        self.pending_flush = Some(PendingFlush {
            changes,
            upto,
            mark,
            bytes,
        });
        Ok(())
    }

    fn step(&mut self, budget: u64) -> Result<Owed, BackError> {
        if self.stopped {
            return Err(stopped_err());
        }
        // Zero-I/O idle fast path so non-flushing commits only touch the journal.
        if self.pending_flush.is_none() && self.levels.pending_piece_count() == 0 {
            return Ok(Owed { bytes: 0, spent: 0 });
        }
        if budget == 0 {
            return Ok(Owed {
                bytes: self.owed_estimate(),
                spent: 0,
            });
        }
        let mut spent = 0u64;
        if self.pending_flush.is_some() {
            spent = spent.saturating_add(self.flush_pending()?);
        }
        while self.levels.pending_piece_count() > 0
            && (budget == u64::MAX || spent < budget || !self.awaiting_seals.is_empty())
        {
            let piece_spent = self.run_one_piece()?;
            spent = spent.saturating_add(piece_spent);
            if piece_spent == 0 && self.awaiting_seals.is_empty() {
                break;
            }
        }
        Ok(Owed {
            bytes: self.owed_estimate(),
            spent,
        })
    }

    fn ready(&self) -> bool {
        !self.stopped
            && self.pending_flush.is_none()
            && self.awaiting_seals.is_empty()
            && self.levels.runs_owed() < self.l0_stop as u64
    }

    fn wait(&mut self) -> Result<(), BackError> {
        if self.stopped {
            return Err(stopped_err());
        }
        while !self.ready() {
            self.step(u64::MAX)?;
        }
        Ok(())
    }

    fn version(&self) -> Arc<dyn BackVersion> {
        Arc::clone(&self.published) as Arc<dyn BackVersion>
    }

    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError> {
        self.copy_backup_inner(to, 0, anchor, false)
    }

    fn backup_linked(
        &self,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        let seal = &self.current_seal;
        let bk_name = format!("{BACKUP_DIR_PREFIX}{:020}", seal.boundary);
        let bk_dir = self.dir.subdir(&bk_name)?;
        self.dir.sync()?;
        for f in &seal.files {
            let name = f.id.file_name();
            if !bk_dir.exists(&name)? {
                self.dir.link_into(&name, &bk_name, &name)?;
            }
        }
        let intent_name = intent_file_name(seal.boundary);
        if !bk_dir.exists(&intent_name)? {
            self.dir.link_into(&intent_name, &bk_name, &intent_name)?;
        }
        write_backup_record(
            &*bk_dir,
            seal.boundary,
            replica,
            self.position.0,
            self.position.1,
            anchor,
            self.unit_bytes,
        )?;
        bk_dir.sync()?;
        let seal_name = seal_file_name(seal.boundary);
        if !bk_dir.exists(&seal_name)? {
            self.dir.link_into(&seal_name, &bk_name, &seal_name)?;
        }
        bk_dir.sync()?;
        let subdirs = match self.dir.list_subdirs() {
            Ok(subs) => subs,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => Vec::new(),
            Err(e) => return Err(BackError::Store(StoreError::Io(e))),
        };
        let mut removed_any = false;
        for sub in subdirs {
            let Some(rest) = sub.strip_prefix(BACKUP_DIR_PREFIX) else {
                continue;
            };
            let Ok(old_boundary) = rest.parse::<u64>() else {
                continue;
            };
            if old_boundary == seal.boundary || sub == bk_name {
                continue;
            }
            if let Some(old_dir) = self.dir.open_subdir(&sub)? {
                let mut seals = Vec::new();
                let mut others = Vec::new();
                for name in old_dir.list()? {
                    if parse_seal_file_name(&name).is_some() {
                        seals.push(name);
                    } else {
                        others.push(name);
                    }
                }
                if !seals.is_empty() {
                    for name in seals {
                        remove_if_present(&*old_dir, &name)?;
                    }
                    old_dir.sync()?;
                }
                if !others.is_empty() {
                    for name in others {
                        remove_if_present(&*old_dir, &name)?;
                    }
                    old_dir.sync()?;
                }
                drop(old_dir);
            }
            if super::backup::remove_empty_subdir_best_effort(&*self.dir, &sub)? {
                removed_any = true;
            }
        }
        if removed_any {
            self.dir.sync()?;
        }
        Ok(BackupInfo {
            position: self.position.0,
            mark: self.position.1,
            generation: seal.boundary,
            runs: seal.files.len() as u64,
        })
    }

    fn backup_copy(
        &self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        self.copy_backup_inner(to, replica, anchor, true)
    }

    fn manifest_generation(&self) -> Option<u64> {
        Some(self.current_seal.boundary)
    }

    fn stats(&self) -> BackStats {
        let mut level_runs = [0u64; MAX_LEVELS as usize];
        let mut level_bytes = [0u64; MAX_LEVELS as usize];
        let mut entries = 0u64;
        let mut bytes = 0u64;
        for f in &self.published.files {
            let lvl = usize::from(f.level).min(MAX_LEVELS as usize - 1);
            level_runs[lvl] = level_runs[lvl].saturating_add(1);
            level_bytes[lvl] = level_bytes[lvl].saturating_add(f.len);
            entries = entries.saturating_add(f.counts.entries);
            bytes = bytes
                .saturating_add(f.counts.entries.saturating_mul(8))
                .saturating_add(f.logical_bytes());
        }
        let cs = self.ctx.cache.stats();
        let data_bytes = cs.data_bytes.saturating_add(cs.borrowed_bytes);
        let cache_bytes = cs.part_bytes.saturating_add(data_bytes);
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
            owed_bytes: self.owed_estimate(),
            cache_bytes,
            cache_meta_bytes: cs.part_bytes,
            cache_data_bytes: data_bytes,
            peak_cache_bytes: self.peak_cache_bytes.max(cache_bytes),
            cache_hits: cs.part_hits.saturating_add(cs.data_hits),
            cache_misses: cs.part_reads.saturating_add(cs.data_reads),
            cache_meta_evictions: cs.parts_evicted,
            cache_data_evictions: cs.data_evicted,
            cache_bypasses: cs.refused,
            filter_rejects: 0,
            multi_read_lookups: 0,
            open_files: 0,
            open_file_evictions: 0,
        }
    }

    fn reap(&mut self) -> Result<(), BackError> {
        if self.stopped {
            return Ok(());
        }
        let mut extra_pinned: BTreeSet<FileId> = self.published.run_list.file_ids();
        self.retired_versions.retain(|weak| {
            if let Some(ver) = weak.upgrade() {
                extra_pinned.extend(ver.run_list.file_ids());
                true
            } else {
                false
            }
        });
        if self.pending_evicted_seals.is_empty() && !self.has_unreaped_files {
            return Ok(());
        }
        let retained = self.levels.retained_files(&extra_pinned);
        let obsolete: Vec<FileId> = self
            .dir
            .list()?
            .into_iter()
            .filter_map(|n| FileId::parse_file_name(&n))
            .filter(|id| !retained.contains(id))
            .collect();
        let evicted = std::mem::take(&mut self.pending_evicted_seals);
        for (idx, boundary) in evicted.iter().enumerate() {
            let runs = if idx + 1 == evicted.len() {
                &obsolete[..]
            } else {
                &[]
            };
            remove_seal_before_files(
                &*self.dir,
                &seal_file_name(*boundary),
                Some(&intent_file_name(*boundary)),
                runs,
            )?;
        }
        if evicted.is_empty() && !obsolete.is_empty() {
            for id in &obsolete {
                let name = id.file_name();
                if self.dir.exists(&name)? {
                    self.dir.remove(&name)?;
                }
            }
            self.dir.sync()?;
        }
        for id in obsolete {
            self.file_blocks.remove(&id);
            self.ctx.cache.forget_file(id);
            self.ctx
                .runs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
        }
        if self.retired_versions.is_empty() {
            self.has_unreaped_files = false;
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
        Some(self.unit_bytes)
    }

    fn max_key_bytes(&self) -> Option<usize> {
        Some(STATE_MAX_KEY_BYTES)
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<bool, BackError> {
        if self.stopped {
            return Err(stopped_err());
        }
        let boundary = self.levels.latest_boundary() + 1;
        let mut sorted: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for (k, v) in entries {
            sorted.insert(k.as_slice(), v.as_slice());
        }
        let mut table = Table::default();
        for (k, v) in sorted {
            table.put(k, v);
        }
        let (files, known, sealed_files) = if table.range(Bound::Unbounded).next().is_none() {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            let id = FileId::new(boundary, 0, 0)
                .map_err(|e| map_run_write_err(RunError::Format(e), &mut self.stopped))?;
            let (meta, _) = self.write_table_run(id, &table, upto.0, upto.0)?;
            let kf = KnownFile {
                id: meta.id,
                level: 0,
                len: meta.len,
                first_key: meta.first_key.clone(),
                last_key: meta.last_key.clone(),
                counts: meta.counts,
            };
            let sf = SealedFile {
                id: meta.id,
                level: 0,
                len: meta.len,
                footer_hash: meta.footer_hash,
            };
            (vec![meta], vec![kf], vec![sf])
        };
        let meta_rec = StateMeta {
            identity: self.identity.clone(),
            journal_secret: self.journal_secret,
            mark,
            unit_bytes: self.unit_bytes as u32,
        };
        let intent = Intent {
            settings: self.settings.clone(),
            boundary,
            position: upto.0,
            places: Vec::new(),
            merges: Vec::new(),
            files: known,
            pieces: Vec::new(),
            small: meta_rec.encode(),
        };
        let seal = Seal {
            settings: self.settings.clone(),
            boundary,
            position: upto.0,
            files: sealed_files,
        };
        let new_levels =
            Levels::from_seal(&seal, files, &self.settings).map_err(|e: FormatError| {
                self.stopped = true;
                BackError::Store(StoreError::Corrupt(e.to_string()))
            })?;
        checkpoint::write_intent(&*self.dir, &intent, self.ctx.effective_reads())
            .map_err(|e| map_cp_err(e, &mut self.stopped))?;
        checkpoint::write_seal(&*self.dir, &seal, self.ctx.effective_reads())
            .map_err(|e| map_cp_err(e, &mut self.stopped))?;
        for old_seal in self.levels.kept_seals() {
            self.pending_evicted_seals.push(old_seal.boundary);
        }
        self.has_unreaped_files = true;
        self.levels = new_levels;
        self.pending_flush = None;
        self.awaiting_seals.clear();
        self.position = (upto, mark);
        self.current_seal = seal;
        self.current_intent = intent;
        self.installs = self.installs.saturating_add(1);
        self.publish_version();
        Ok(true)
    }
}

/// Fault-injecting wrapper over `StateBack` implementing
/// `super::BackUnderTest` so the generic front test suites execute unchanged
/// against `zero-rs-state` sorted runs.
#[cfg(any(test, feature = "simulator"))]
#[derive(Clone)]
pub struct StateRunsUnderTest {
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
impl fmt::Debug for StateRunsUnderTest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateRunsUnderTest").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "simulator"))]
impl Default for StateRunsUnderTest {
    fn default() -> Self {
        Self::taking(1)
    }
}

#[cfg(any(test, feature = "simulator"))]
impl StateRunsUnderTest {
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
impl super::BackUnderTest for StateRunsUnderTest {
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
        DiskViewStore::open_state_under_test(dir, config, self)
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
        let highest = names.iter().filter_map(|n| parse_seal_file_name(n)).max()?;
        let (seal, _) = checkpoint::read_seal(to, highest, Reads::Direct).ok()?;
        checkpoint::read_intent(to, highest, Reads::Direct).ok()?;
        for f in &seal.files {
            let file = to.open(&f.id.file_name()).ok()?;
            if file.len().ok()? != f.len {
                return None;
            }
        }
        Some(Lsn(seal.position))
    }
}

#[cfg(any(test, feature = "simulator"))]
pub(crate) struct TestStateSettings {
    pub inner: StateBackSettings,
    pub hooks: StateRunsUnderTest,
}

#[cfg(any(test, feature = "simulator"))]
pub(crate) struct TestStateBack {
    inner: StateBack,
    hooks: StateRunsUnderTest,
    reported_position: (Lsn, JournalMark),
    cached_version: Arc<TestStateVersion>,
    pending_bytes: Option<u64>,
    steps_left: u32,
    stopped: bool,
}

#[cfg(any(test, feature = "simulator"))]
impl TestStateBack {
    fn wrap_version(
        inner: Arc<dyn BackVersion>,
        hooks: &StateRunsUnderTest,
    ) -> Arc<TestStateVersion> {
        Arc::new(TestStateVersion {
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
impl Back for TestStateBack {
    type Settings = TestStateSettings;

    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &TestStateSettings,
    ) -> Result<Self, BackError> {
        let hooks = settings.hooks.clone();
        {
            let h = hooks.lock();
            if h.spoiled_open {
                return Err(BackError::Damage(open_damage_at(0, h.position)));
            }
        }
        let inner = StateBack::open(dir, identity, &settings.inner)?;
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
            return Err(stopped_err());
        }
        let bytes = changes.bytes().max(1);
        self.inner.install(changes, upto, mark)?;
        self.pending_bytes = Some(bytes);
        self.steps_left = self.hooks.lock().steps;
        Ok(())
    }

    fn step(&mut self, budget: u64) -> Result<Owed, BackError> {
        if self.stopped {
            return Err(stopped_err());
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
                "a sync of the state-backed store was made to fail",
            ))
            .into());
        }
        let installs_before = self.inner.installs;
        let res = self.inner.step(budget);
        if self.inner.installs > installs_before
            || (res.is_ok()
                && self.inner.pending_flush.is_none()
                && self.inner.awaiting_seals.is_empty())
        {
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
            return Err(stopped_err());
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
        if std::mem::take(&mut self.hooks.lock().full_after_wait) {
            return Err(StoreError::Full(
                "the state-backed store was made to find no room after it made its set durable"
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
            (
                h.failing_backup.take(),
                std::mem::take(&mut h.misplaced_backup),
            )
        };
        if let Some(written) = failing {
            let payload = self
                .inner
                .current_seal
                .encode()
                .map_err(|e| BackError::Store(StoreError::Corrupt(e.to_string())))?;
            let bytes = zr_state::listing::file_bytes(self.inner.current_seal.position, &payload);
            let tmp = format!("{}.tmp", seal_file_name(self.inner.current_seal.boundary));
            if to.exists(&tmp)? {
                remove_if_present(to, &tmp)?;
            }
            let mut f = to.create(&tmp)?;
            f.write_at(0, &bytes[..written.min(bytes.len())])?;
            return Err(StoreError::Io(io::Error::other(
                "a write of a backup of the state-backed store was made to fail part way through",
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
        let misplaced = std::mem::take(&mut self.hooks.lock().misplaced_backup);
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
        let misplaced = std::mem::take(&mut self.hooks.lock().misplaced_backup);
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

    fn max_key_bytes(&self) -> Option<usize> {
        self.inner.max_key_bytes()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<bool, BackError> {
        if self.stopped {
            return Err(stopped_err());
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
struct TestStateVersion {
    inner: Arc<dyn BackVersion>,
    hooks: StateRunsUnderTest,
}

#[cfg(any(test, feature = "simulator"))]
impl BackVersion for TestStateVersion {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        self.hooks
            .check_spoiled(&*self.inner, Some(key), FoundBy::Lookup)?;
        self.inner.get(key)
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        Box::new(TestStateIter {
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
struct TestStateIter<'a> {
    inner: Box<dyn ChangeIter + 'a>,
    version: &'a dyn BackVersion,
    hooks: &'a StateRunsUnderTest,
    cur_key: Vec<u8>,
    cur_val: Option<Vec<u8>>,
}

#[cfg(any(test, feature = "simulator"))]
impl ChangeIter for TestStateIter<'_> {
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

/// Default [`StateViewResources`] factory used by `DiskViewStore::open_state`.
pub(crate) fn default_resources(config: &DiskViewConfig) -> StateViewResources {
    StateViewResources::new(config.cache_bytes, 0, Arc::new(SystemClock::new()))
}
