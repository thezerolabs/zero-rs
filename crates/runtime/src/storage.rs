//! Where a runtime keeps what must survive.

use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use zr_core::{Log, Lsn, PartitionId, PartitionRule, RoutingSeed, SnapshotStore, StoreError};
use zr_io::{Dir, DirLock, Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_store::FileSnapshotStore;
use zr_wal::{
    ArchiveReplaySpec, LogSecret, Wal, WalArchiveCallback, WalConfig, WormArchiveSink,
    restore_wal_dir_from_archive,
};

use crate::error::RuntimeError;

pub(crate) type WalArchiveCallbackMaker =
    Box<dyn FnMut(PartitionId) -> Option<Arc<dyn WalArchiveCallback>> + Send>;

/// Per-partition inputs for [`DirStorage::restore_from_worm_archive`] and
/// [`restore_dir_from_worm_archive`].
#[non_exhaustive]
pub struct PartitionWormRestore<'a> {
    /// Verified WORM archive sink holding sealed WAL segments for this partition.
    pub archive: &'a WormArchiveSink,
    /// Optional base snapshot `(lsn, bytes)` saved to `p<NNNN>/snap` before
    /// replaying post-snapshot WAL records. Required when archived WAL segments
    /// begin above `Lsn(1)` after log retention trimming.
    pub snapshot: Option<(Lsn, &'a [u8])>,
    /// Optional inclusive point-in-time recovery target LSN for this partition.
    pub target_lsn: Option<Lsn>,
}

impl<'a> PartitionWormRestore<'a> {
    /// Creates a restore specification from `archive` with no base snapshot and
    /// no PITR ceiling (replaying to the end of `archive`).
    pub fn new(archive: &'a WormArchiveSink) -> Self {
        Self {
            archive,
            snapshot: None,
            target_lsn: None,
        }
    }

    /// Attaches a base snapshot `(lsn, bytes)` written to `p<NNNN>/snap` before
    /// WAL recovery.
    pub fn with_snapshot(mut self, lsn: Lsn, bytes: &'a [u8]) -> Self {
        self.snapshot = Some((lsn, bytes));
        self
    }

    /// Sets an inclusive point-in-time recovery target LSN for this partition.
    pub fn with_target_lsn(mut self, target_lsn: Lsn) -> Self {
        self.target_lsn = Some(target_lsn);
        self
    }
}

/// Summary returned after seeding a fresh data directory from WORM archives.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WormRestoreReport {
    /// Number of partitions restored and recorded in `partitions`.
    pub partitions: u32,
    /// Highest recovered LSN per partition (`Lsn::ZERO` when empty).
    pub partition_lsns: Vec<Lsn>,
}

/// Seeds a fresh filesystem data directory at `path` from verified per-partition
/// [`WormArchiveSink`] streams (and optional base snapshots) so a single-node
/// [`crate::Runtime`] can open `path` directly into the recovered state.
pub fn restore_dir_from_worm_archive(
    path: impl AsRef<Path>,
    partitions: &[PartitionWormRestore<'_>],
    routing_seed: RoutingSeed,
    partition_rule: PartitionRule,
) -> Result<WormRestoreReport, RuntimeError> {
    let storage = DirStorage::open(path).map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
    storage.restore_from_worm_archive(partitions, routing_seed, partition_rule)
}

/// Maximum number of runs kept in a single-node run book.
pub const MAX_RUN_BOOK: usize = 256;

/// Where one partition's log stood when a single-node run opened, and which
/// earlier booked run it continues.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RunAt {
    /// Durable position where the run began.
    pub floor: Lsn,
    /// Chain hash of the batch ending at `floor`, or 0 when empty / unchained.
    pub hash: u64,
    /// Relative distance back in the book to the newest earlier run whose
    /// floor still held at this run's open, or 0 for none.
    pub back: u8,
}

/// One single-node run recorded in a [`RunBook`]: one shared nonce and one
/// [`RunAt`] per partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunEntry {
    /// Non-zero random nonce shared by all partitions in this run.
    pub nonce: u64,
    /// One entry per partition, ordered `0..partitions`.
    pub at: Vec<RunAt>,
}

/// Earlier single-node runs read from storage at open, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunBook {
    /// Booked runs read from storage, oldest first (at most [`MAX_RUN_BOOK`]).
    pub runs: Vec<RunEntry>,
    /// What was wrong if the book was missing, unreadable, or corrupt on an
    /// existing storage directory. Reported in [`Health::run_book`](crate::Health::run_book).
    pub lost: Option<String>,
}

/// Gives each partition its log and its snapshot store.
///
/// The runtime ships [`DirStorage`]. Implement this to put partitions
/// somewhere else.
pub trait Storage: Send + 'static {
    /// Takes the storage for one runtime: a lock that no other runtime, in
    /// this process or another, can take while it is held. The runtime asks
    /// for it as it starts, before it reads anything, does not wait for it,
    /// and refuses to start without it
    /// ([`RuntimeError::StorageInUse`]). Every thread the runtime starts
    /// holds the lock until it ends, a thread that a shutdown leaves running
    /// too: a runtime opened on the same storage after a shutdown that left
    /// one is refused until it ends, and never has its files written over by
    /// it.
    ///
    /// A storage that cannot be held alone, as one on a file system whose
    /// locks may not keep out a runtime on another machine, fails with
    /// [`RuntimeError::StorageNotLocal`]: the runtime does not start on it,
    /// unless the storage was allowed on it, as
    /// [`DirStorage::allow_not_local`](DirStorage::allow_not_local()) allows,
    /// and then says so in [`Storage::not_local`]. There the lock of a
    /// directory of the operating system keeps out another runtime of this
    /// process, and one of another process only as far as that file
    /// system's lock does.
    ///
    /// No default, so that no storage goes unlocked by leaving it out: a
    /// storage that wraps another passes it on; one that cannot be opened
    /// twice, as one in memory, has nothing to guard, returns `Ok(None)` and
    /// says why.
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError>;

    /// Once [`Storage::lock`] has taken the storage: the type of the file
    /// system it was taken on, where that file system's locks may not keep
    /// out a runtime on another machine and the storage was allowed on it
    /// all the same. The runtime names it in its health for as long as it
    /// runs ([`Health::storage_not_local`](crate::Health::storage_not_local)).
    ///
    /// The default is none: a storage that refuses such a file system, or
    /// is not on one.
    fn not_local(&self) -> Option<String> {
        None
    }

    /// Available free space in bytes on the device holding the partitions'
    /// logs, when known. Used at start to warn in health (without refusing
    /// startup) if configured view backup pins could exceed free device space.
    ///
    /// The default returns `None`.
    fn free_bytes(&self) -> Option<u64> {
        None
    }

    /// Filesystem root path backing this storage, when known. Used to derive an
    /// automatic [`crate::PathDiskUsage`] source when
    /// [`RuntimeConfig::storage_watermark`](crate::RuntimeConfig::storage_watermark)
    /// is enabled without an explicit [`Builder::disk_usage_source`](crate::Builder::disk_usage_source).
    ///
    /// The default returns `None`.
    fn filesystem_path(&self) -> Option<&Path> {
        None
    }

    /// Root directory handle backing this storage, when known. Used to read and
    /// validate [`crate::FleetBlock`] metadata at startup and persist throttled
    /// `fleet.hints` placement snapshots.
    ///
    /// The default returns `None`.
    fn root_dir(&self) -> Option<Arc<dyn Dir>> {
        None
    }

    /// Checks that this storage was made for `partitions` partitions, and
    /// records the number if the storage is new.
    ///
    /// A key belongs to a partition by a hash of the key and the number of
    /// partitions, so opening existing data with a different number would
    /// send keys to partitions that do not have their history.
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError>;

    /// Checks that this storage was made for `partitions` partitions, and
    /// returns the routing seed its keys are placed with; a new storage
    /// records both. The runtime calls this in place of
    /// [`check_partitions`](Self::check_partitions).
    ///
    /// `given` is the seed of the replication group this node is a member
    /// of, from the group's configuration, or `None` for a node on its own.
    /// A storage whose seed is not the one given is refused, by name: each
    /// key went where its own seed put it, and a group places every key
    /// with one seed. The seed is fixed for the life of the data, as the
    /// number of partitions is: another would move keys to partitions that
    /// do not have their history.
    ///
    /// The default keeps no seed: it checks the number with
    /// [`check_partitions`](Self::check_partitions) and places keys as a
    /// storage made before seeds, with [`RoutingSeed::NONE`]. It refuses any
    /// other seed given, by name.
    fn check_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<RoutingSeed, StoreError> {
        if let Some(seed) = given.filter(|seed| !seed.is_none()) {
            return Err(StoreError::Invalid(format!(
                "this storage keeps no routing seed, and the group's configuration gives one \
                 (fingerprint {:016x})",
                seed.fingerprint()
            )));
        }
        self.check_partitions(partitions)?;
        Ok(RoutingSeed::NONE)
    }

    /// Checks that this storage was made for `partitions` partitions and
    /// partition rule `rule`, and returns the routing seed and partition rule
    /// its keys are placed with; a new storage records all three. The runtime
    /// calls this in place of [`check_routing`](Self::check_routing).
    ///
    /// A storage opened with another `rule` than it recorded is refused, naming
    /// both rules. Directories created before partition rules existed default
    /// to [`PartitionRule::WholeKey`].
    ///
    /// The default delegates to [`check_routing`](Self::check_routing) and
    /// refuses any rule other than [`PartitionRule::WholeKey`].
    fn check_partition_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
        rule: PartitionRule,
    ) -> Result<(RoutingSeed, PartitionRule), StoreError> {
        rule.validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if rule != PartitionRule::WholeKey {
            return Err(StoreError::Invalid(format!(
                "this storage places keys with partition rule {}, and cannot be opened with {}",
                PartitionRule::WholeKey,
                rule
            )));
        }
        let seed = self.check_routing(partitions, given)?;
        Ok((seed, PartitionRule::WholeKey))
    }

    /// Opens the log of a partition.
    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError>;

    /// Opens the log of a partition, refusing with [`zr_core::LogError::Corrupt`]
    /// before
    /// settling or wiping tail bytes if the recovered log end lies below
    /// `floor` (the highest position already known to be durably acknowledged,
    /// such as a snapshot or disk-state checkpoint seal).
    ///
    /// The default delegates to [`Storage::log`] and checks `log.last() >= floor`.
    fn log_at_least(
        &mut self,
        partition: PartitionId,
        floor: Lsn,
    ) -> Result<Box<dyn Log>, RuntimeError> {
        let log = self.log(partition)?;
        if floor.0 > 0 && log.last() < floor {
            let found = log.last().0;
            return Err(RuntimeError::Log {
                partition,
                error: zr_core::LogError::Corrupt {
                    lsn: Lsn(found + 1),
                    detail: format!(
                        "the log ends at position {found} and was known to be durable through position {}",
                        floor.0
                    ),
                },
            });
        }
        Ok(log)
    }

    /// Opens the snapshot store of a partition. `None` means the partition
    /// takes no snapshots: it replays its whole log when it opens, and the
    /// log is never shortened.
    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError>;

    /// Opens what a partition keeps as a replica of a replication group
    /// ([`Builder::group`](crate::Builder::group)): the directory of its
    /// log, a file per batch, the directory of its superblock, and the
    /// directory of its snapshots. They are kept apart from the partition's
    /// log as a single node, which a replica never reads (D359).
    ///
    /// The default refuses: a storage that does not say where to keep them
    /// cannot run a group.
    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        Err(RuntimeError::Storage(StoreError::Invalid(format!(
            "this storage cannot keep partition {partition} as a replica of a group"
        ))))
    }

    /// Records this run, with the runs recorded before it, and returns those
    /// earlier runs. It returns `Ok(None)` if this storage keeps no record of
    /// runs, and then does not call `build`.
    ///
    /// - It reads the record, calls `build` with it to make this run's entry,
    ///   and saves the record with that entry as the newest, all in this one
    ///   call.
    /// - It is called once per single-node open, after every partition's log
    ///   is open and before any partition serves.
    /// - **A record that is damaged or missing** is read as a record with no
    ///   earlier runs, with what was wrong in [`RunBook::lost`]. The runtime
    ///   reports it in [`Health::run_book`](crate::Health::run_book). A resume
    ///   from an earlier run past where that run began is then answered
    ///   `Lagged` once; one at or before it is checked against the log.
    /// - **An error saving the new record** fails the open: no run may hand
    ///   out a position before it is recorded.
    /// - **A storage that wraps another must forward this method.** A run that
    ///   keeps no record between runs that do leaves a resume under relaxed
    ///   durability unchecked.
    fn runs(
        &mut self,
        build: &mut dyn FnMut(&RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, StoreError>;

    /// Opens the directory holding a partition's disk-backed table store when
    /// [`RuntimeConfig::disk_state`](crate::RuntimeConfig::disk_state) is set.
    ///
    /// The default returns `Ok(None)`, causing startup to refuse `disk_state`
    /// unless the storage supplies a directory.
    fn state_dir(&mut self, _partition: PartitionId) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        Ok(None)
    }

    /// Opens the shared node-wide directory holding the store device record
    /// when [`RuntimeConfig::disk_state`](crate::RuntimeConfig::disk_state) is set.
    ///
    /// The default returns `Ok(None)`.
    fn state_device_dir(&mut self) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        Ok(None)
    }

    /// Opens the directory holding a partition's immutable segment archive
    /// when archiving is configured on [`crate::GroupConfig`].
    ///
    /// The default returns `Ok(None)`.
    fn archive_dir(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        Ok(None)
    }

    /// Has the logs opened from now on write past the page cache, each
    /// write its own sync, where this storage can; otherwise says why not.
    /// The runtime asks it as it starts, before any log is opened, where
    /// [`RuntimeConfig::direct_io`](crate::RuntimeConfig::direct_io) is on,
    /// and names a refusal in [`Health::refused`](crate::Health::refused).
    ///
    /// The default refuses: a storage that does not say how cannot.
    fn write_direct(&mut self) -> Result<(), String> {
        Err("this storage does not write past the page cache".to_string())
    }

    /// Asks that logs opened from now on accept up to `k` writes in flight
    /// at once (`1..=16`), where this storage can; otherwise says why not.
    /// The runtime asks it as it starts, before any log is opened, when
    /// [`RuntimeConfig::log_writes_in_flight`](crate::RuntimeConfig::log_writes_in_flight)
    /// is greater than `1`, and names a refusal in
    /// [`Health::refused`](crate::Health::refused).
    ///
    /// The default refuses: a storage that does not say how cannot.
    fn log_writes_in_flight(&mut self, _k: usize) -> Result<(), String> {
        Err(
            "this storage does not say whether its logs can carry several writes at once"
                .to_string(),
        )
    }

    /// Asks that single-node logs opened from now on keep up to `n` released
    /// segments as `.pool` spares for format-5 reuse (`WalConfig::reuse_segments`);
    /// otherwise says why not. The runtime asks it as it starts, before any log
    /// is opened, when
    /// [`RuntimeConfig::log_reuse_segments`](crate::RuntimeConfig::log_reuse_segments)
    /// is greater than `0`, and names a refusal in
    /// [`Health::refused`](crate::Health::refused).
    ///
    /// The default refuses: a storage that does not say how cannot.
    fn log_reuse_segments(&mut self, _n: usize) -> Result<(), String> {
        Err("storage backend does not support single-node WAL segment reuse".to_string())
    }

    /// Registers a per-partition [`WalArchiveCallback`] factory invoked before
    /// each single-node partition WAL is opened.
    ///
    /// The default refuses: a storage that does not use [`zr_wal::Wal`] cannot
    /// attach a WAL segment archive callback.
    fn set_wal_archive_callback(
        &mut self,
        _make: Box<dyn FnMut(PartitionId) -> Option<Arc<dyn WalArchiveCallback>> + Send>,
    ) -> Result<(), String> {
        Err("this storage does not support WAL segment archive callbacks".to_string())
    }
}

/// Where a partition keeps what it holds as a replica of a group
/// ([`Storage::replica`]).
pub struct ReplicaDirs {
    /// The directory of its log: per-batch files or format-4 segment files.
    pub log: Arc<dyn Dir>,
    /// The directory of its superblock. Kept separate from the log directory.
    pub meta: Arc<dyn Dir>,
    /// The directory of its snapshots, which a [`FileSnapshotStore`] keeps:
    /// its standby saves them there, the replica reads them there for a
    /// peer that needs one, and installs there one a peer sent. `None`
    /// means the replica takes no snapshots: its log is never released,
    /// and it cannot take a snapshot from a peer either.
    pub snapshots: Option<Arc<dyn Dir>>,
    /// How many snapshots its standby keeps.
    pub keep_snapshots: usize,
}

/// Storage in a directory: one subdirectory per partition, holding the
/// partition's log and its snapshots.
pub struct DirStorage {
    root: Arc<dyn Dir>,
    /// `root`, its files asked to write past the page cache, once
    /// [`Storage::write_direct`] has found that they can. The logs are
    /// opened from it; the snapshots, from `root`.
    direct_root: Option<Arc<dyn Dir>>,
    /// `root` (or `direct_root`), asked to allow up to `writes_in_flight`
    /// concurrent writes once [`Storage::log_writes_in_flight`] succeeds.
    log_root: Option<Arc<dyn Dir>>,
    /// Approved log write concurrency (`1` by default).
    writes_in_flight: usize,
    /// Number of released single-node WAL segments pooled for reuse (`0` by default).
    reuse_segments: usize,
    /// The size of each log segment in bytes. A batch has to fit in one.
    pub segment_size: u64,
    /// How many snapshots are kept for each partition.
    pub keep_snapshots: usize,
    /// Whether the runtime may start on this storage where its directory is
    /// on a file system whose locks may not keep out a runtime on another
    /// machine: one of a network (NFS, SMB, 9p, Ceph and the like) or one
    /// in user space (FUSE), as a folder that Docker Desktop mounts into a
    /// container, or a virtual machine's shared folder, is (virtiofs tells
    /// itself as FUSE). Off by default: such a storage is refused with
    /// [`RuntimeError::StorageNotLocal`].
    ///
    /// On, the runtime takes the lock all the same, which keeps out every
    /// other runtime of this process (a directory of the operating system
    /// keeps a record of its own of the locks the process holds), and one
    /// of another process of this machine only as far as that file system's
    /// lock does, and names the file system in its health for as long as
    /// it runs
    /// ([`Health::storage_not_local`](crate::Health::storage_not_local)).
    /// The risk is the one the refusal keeps out: two machines, a virtual
    /// machine and its host among them, may both believe they hold the
    /// storage, and write over each other's files, losing what was
    /// acknowledged. Turn it on only where no runtime on another machine
    /// opens the directory.
    pub allow_not_local: bool,
    /// Once [`Storage::lock`] has taken the storage where
    /// `allow_not_local` let it: the type of the file system.
    not_local: Option<String>,
    /// The routing seed of a directory this storage makes, when no group
    /// gives one.
    new_seed: NewSeed,
    /// True when `check_routing` created the `partitions` file on this open,
    /// so an absent `runs` file is expected rather than lost.
    fresh: bool,
    /// Partition count verified by `check_routing`, if called.
    partitions: Option<u32>,
    /// Filesystem root path when opened via [`DirStorage::open`] or
    /// [`DirStorage::open_with`], used to query available free device bytes.
    path: Option<PathBuf>,
    /// Optional per-partition WAL segment archive callback factory.
    archive_callback: Option<WalArchiveCallbackMaker>,
}

/// The routing seed a storage gives a directory it makes.
#[derive(Clone, Copy, Debug)]
enum NewSeed {
    /// One drawn from the operating system's randomness when the directory
    /// is made.
    Drawn,
    /// This one.
    Fixed(RoutingSeed),
}

/// The file that records the number of partitions, optional routing seed, and
/// optional non-default partition rule:
/// `<count>\n`, optionally followed by `seed siphash-1-3 <32 hex digits>\n`,
/// optionally followed by `rule prefix <2 hex digits> <fields>\n`.
/// Directories made before seeds or partition rules existed omit the absent
/// lines and are left byte-for-byte unchanged on open.
const PARTITIONS: &str = "partitions";
const PARTITIONS_TMP: &str = "partitions.tmp";
/// The first word of the line that holds the seed.
const SEED_WORD: &str = "seed";
/// The routing scheme of that line: SipHash-1-3 keyed with a subkey of the
/// seed ([`RoutingSeed::routing_key`]).
const ROUTING_SCHEME: &str = "siphash-1-3";
/// The first word of the line that holds the partition rule.
const RULE_WORD: &str = "rule";
/// Keyword for [`PartitionRule::WholeKey`].
const RULE_WHOLE_KEY: &str = "whole-key";
/// Keyword for [`PartitionRule::Prefix`].
const RULE_PREFIX: &str = "prefix";
/// The longest the file of partitions can be: what this build writes is at
/// most 78 bytes.
const PARTITIONS_MAX: usize = 128;
/// The file whose lock a runtime holds while its threads run.
const LOCK: &str = "lock";
/// The file recording the last [`MAX_RUN_BOOK`] single-node runs.
pub(crate) const RUNS_FILE: &str = "runs";
pub(crate) const RUNS_TMP: &str = "runs.tmp";
const RUNS_MAGIC: [u8; 4] = *b"ZRUN";
const RUNS_VERSION: u8 = 1;
const RUNS_HEADER_LEN: usize = 16;
const RUNS_TRAILER_LEN: usize = 4;
const RUN_AT_LEN: usize = 17;
/// Safety ceiling on reading a damaged `runs` file (supports >4000 partitions).
const RUNS_MAX_BYTES: usize = 32 * 1024 * 1024;

/// A secret for a log this storage creates: 64 bits that no client can
/// learn or guess. They come from the operating system's source of
/// randomness by way of the keys the standard library draws from it for its
/// hash maps: what a keyed hash makes of the time under keys nobody else
/// holds. A log that exists keeps the secret it has, so drawing one at every
/// open costs nothing (DX11318).
pub(crate) fn fresh_secret() -> LogSecret {
    LogSecret::new(RandomState::new().hash_one(SystemTime::now()))
}

impl DirStorage {
    /// Storage in `root`.
    ///
    /// A directory it makes keeps no routing seed, unless it is given one
    /// with [`routing_seed`](Self::routing_seed) or by a group: its keys are
    /// placed as 0.2.0 placed them, so that a simulation places each key the
    /// same way on each run. [`open`](Self::open) draws a seed for a
    /// directory it makes.
    pub fn new(root: Arc<dyn Dir>) -> DirStorage {
        DirStorage {
            root,
            direct_root: None,
            log_root: None,
            writes_in_flight: 1,
            reuse_segments: 0,
            segment_size: WalConfig::default().segment_size,
            keep_snapshots: zr_store::DEFAULT_KEEP,
            allow_not_local: false,
            not_local: None,
            new_seed: NewSeed::Fixed(RoutingSeed::NONE),
            fresh: false,
            partitions: None,
            path: None,
            archive_callback: None,
        }
    }

    /// Storage in a directory of the operating system, created if it is not
    /// there, with the directories above it that are missing. Each
    /// directory made is on the disk before this returns, synced in its
    /// parent by [`StdDir::open`]. A directory it makes for partitions is
    /// given a routing seed drawn from the operating system's randomness,
    /// unless a group gives one; one that has partitions keeps the seed it
    /// has.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<DirStorage> {
        DirStorage::open_with(path, StdOptions::default())
    }

    /// Storage in a directory of the operating system, with options.
    pub fn open_with(path: impl AsRef<Path>, options: StdOptions) -> std::io::Result<DirStorage> {
        let root_path = path.as_ref().to_path_buf();
        let root = StdDir::open(&root_path, options)?;
        let mut storage = DirStorage::new(root);
        storage.new_seed = NewSeed::Drawn;
        storage.path = Some(root_path);
        Ok(storage)
    }

    /// Storage in memory that is gone when the process ends. For tests and
    /// for trying things out. Its keys are placed with no routing seed,
    /// unless it is given one, as with [`new`](Self::new).
    pub fn memory() -> DirStorage {
        let disk = SimDisk::new(0, SimClock::new(0));
        // A write completes at once and nothing ever fails.
        disk.set_faults(Faults {
            sync_fail: (0, 1),
            write_fail: (0, 1),
            latency: (0, 0),
            ..Faults::default()
        });
        let mut storage = DirStorage::new(disk.dir("zero-rs"));
        storage.segment_size = 4 << 20;
        storage
    }

    /// Sets the size of each log segment.
    pub fn segment_size(mut self, bytes: u64) -> DirStorage {
        self.segment_size = bytes;
        self
    }

    /// Sets whether the runtime may start where the storage's directory is
    /// on a file system whose locks may not keep out a runtime on another
    /// machine. The field of the same name says the risk: read it first.
    pub fn allow_not_local(mut self, allow: bool) -> DirStorage {
        self.allow_not_local = allow;
        self
    }

    /// Sets the routing seed that a directory this storage makes is given,
    /// when no group gives one. A directory that has partitions keeps the
    /// seed it has.
    pub fn routing_seed(mut self, seed: RoutingSeed) -> DirStorage {
        self.new_seed = NewSeed::Fixed(seed);
        self
    }

    /// Registers a per-partition [`WalArchiveCallback`] factory attached to each
    /// single-node partition [`Wal`] as it is opened, sealing rotated segments
    /// and the final active segment on clean shutdown.
    pub fn wal_archive_callback(
        mut self,
        make: impl FnMut(PartitionId) -> Option<Arc<dyn WalArchiveCallback>> + Send + 'static,
    ) -> DirStorage {
        self.archive_callback = Some(Box::new(make));
        self
    }

    /// Seeds this fresh storage directory from verified per-partition WORM
    /// archive streams (plus optional base snapshots and PITR target LSNs) so a
    /// single-node [`crate::Runtime`] can open it directly into the recovered
    /// state.
    pub fn restore_from_worm_archive(
        &self,
        partitions: &[PartitionWormRestore<'_>],
        routing_seed: RoutingSeed,
        partition_rule: PartitionRule,
    ) -> Result<WormRestoreReport, RuntimeError> {
        if partitions.is_empty() {
            return Err(RuntimeError::Config(
                "restore_from_worm_archive requires at least one partition".to_string(),
            ));
        }
        let count = u32::try_from(partitions.len())
            .map_err(|_| RuntimeError::Config("partition count exceeds u32::MAX".to_string()))?;
        partition_rule
            .validate()
            .map_err(|e| RuntimeError::Config(e.to_string()))?;
        if self.read_partitions()?.is_some() {
            return Err(RuntimeError::Storage(StoreError::Invalid(
                "cannot restore WORM archive into an already-initialized data directory"
                    .to_string(),
            )));
        }
        self.check_absent_partitions_is_fresh(count, None)?;

        let mut partition_lsns = Vec::with_capacity(partitions.len());
        for (idx, spec_in) in partitions.iter().enumerate() {
            let pid = idx as PartitionId;
            let seqs = spec_in
                .archive
                .list_sequences()
                .map_err(|e| RuntimeError::Log {
                    partition: pid,
                    error: zr_core::LogError::Io(std::io::Error::other(e)),
                })?;
            let first_archived_lsn = match seqs.first().copied() {
                Some(first_seq) => {
                    let seg = spec_in
                        .archive
                        .get(first_seq)
                        .map_err(|e| RuntimeError::Log {
                            partition: pid,
                            error: zr_core::LogError::Io(std::io::Error::other(e)),
                        })?;
                    Some(Lsn(seg.first_lsn))
                }
                None => None,
            };

            let start_lsn = if let Some((snap_lsn, snap_bytes)) = spec_in.snapshot {
                if snap_lsn == Lsn::ZERO {
                    return Err(RuntimeError::Config(format!(
                        "partition {pid} base snapshot LSN must be >= 1"
                    )));
                }
                if let Some(target) = spec_in.target_lsn
                    && target < snap_lsn
                {
                    return Err(RuntimeError::Config(format!(
                        "partition {pid} target_lsn {target} precedes base snapshot at {snap_lsn}"
                    )));
                }
                if let Some(first_lsn) = first_archived_lsn
                    && first_lsn > snap_lsn.next()
                {
                    return Err(RuntimeError::Log {
                        partition: pid,
                        error: zr_core::LogError::Corrupt {
                            lsn: snap_lsn.next(),
                            detail: format!(
                                "archived WAL segments start at {first_lsn}, leaving a gap after snapshot at {snap_lsn}"
                            ),
                        },
                    });
                }
                let snap_dir = self
                    .partition_dir(pid)
                    .and_then(|dir| made_in(&*dir, "snap"))
                    .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
                let mut snap_store = FileSnapshotStore::open(snap_dir, self.keep_snapshots)?;
                snap_store.save(snap_lsn, snap_bytes)?;
                first_archived_lsn.unwrap_or_else(|| snap_lsn.next())
            } else {
                Lsn(1)
            };

            let mut replay_spec = ArchiveReplaySpec::standalone().with_start_lsn(start_lsn);
            if let Some(target) = spec_in.target_lsn {
                replay_spec = replay_spec.with_target_lsn(target);
            }

            let log_dir = self
                .partition_dir(pid)
                .and_then(|dir| made_in(&*dir, "log"))
                .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
            let restored = restore_wal_dir_from_archive(
                log_dir,
                spec_in.archive,
                &replay_spec,
                self.segment_size,
            )
            .map_err(|e| RuntimeError::Log {
                partition: pid,
                error: zr_core::LogError::Corrupt {
                    lsn: start_lsn,
                    detail: e.to_string(),
                },
            })?;
            let high_lsn = restored.unwrap_or(Lsn::ZERO);
            if let Some((snap_lsn, _)) = spec_in.snapshot
                && high_lsn < snap_lsn
            {
                return Err(RuntimeError::Log {
                    partition: pid,
                    error: zr_core::LogError::Corrupt {
                        lsn: high_lsn.next(),
                        detail: format!(
                            "restored WAL ends at {high_lsn}, below base snapshot at {snap_lsn}"
                        ),
                    },
                });
            }
            partition_lsns.push(high_lsn);
        }

        self.record_partitions(count, routing_seed, partition_rule)?;
        Ok(WormRestoreReport {
            partitions: count,
            partition_lsns,
        })
    }

    /// Formats the two-copy [`crate::FleetBlock`] pair (`fleet.block` and
    /// `fleet.block.1`) at the root of this storage directory.
    pub fn format_fleet(
        &self,
        block: &crate::fleet::FleetBlock,
    ) -> Result<(), crate::fleet::FleetError> {
        crate::fleet::format_fleet_block(&*self.root, block)
    }

    /// The number of partitions, routing seed, and partition rule the
    /// directory records, or `None` if it records none.
    fn read_partitions(&self) -> Result<Option<(u32, RoutingSeed, PartitionRule)>, StoreError> {
        read_partitions_file(&*self.root)
    }

    /// Records the number of partitions, routing seed, and partition rule in
    /// one atomic write: to a temporary file, synced, and renamed over
    /// `partitions`, so that a crash leaves the file whole or absent.
    fn record_partitions(
        &self,
        partitions: u32,
        seed: RoutingSeed,
        rule: PartitionRule,
    ) -> Result<(), StoreError> {
        use std::fmt::Write as _;

        rule.validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let mut text = String::new();
        let _ = writeln!(text, "{partitions}");
        if !seed.is_none() {
            let _ = writeln!(text, "{SEED_WORD} {ROUTING_SCHEME} {}", seed_hex(seed));
        }
        match rule {
            PartitionRule::WholeKey => {}
            PartitionRule::Prefix { separator, fields } => {
                let _ = writeln!(text, "{RULE_WORD} {RULE_PREFIX} {separator:02x} {fields}");
            }
            other => {
                return Err(StoreError::Invalid(format!(
                    "unsupported partition rule {other}"
                )));
            }
        }
        if self.root.exists(PARTITIONS_TMP)? {
            self.root.remove(PARTITIONS_TMP)?;
        }
        let mut file = self.root.create(PARTITIONS_TMP)?;
        file.write_at(0, text.as_bytes())?;
        file.sync()?;
        drop(file);
        self.root.rename(PARTITIONS_TMP, PARTITIONS)?;
        self.root.sync()?;
        Ok(())
    }

    /// Ensures a directory without a `partitions` file is genuinely fresh before
    /// drawing a new routing seed or recording a partition count.
    ///
    /// Pre-created `lock`, `blobs`, `views`, `sink`, `fleet.*`, `partitions.tmp`,
    /// pre-calibrated `state-device`, an uninitialized `p<NNNN>/state/exports`
    /// directory, and (when a group supplies an explicit `given` seed) a
    /// pre-formatted `p<NNNN>/replica` directory (`id < requested_partitions`)
    /// holding a superblock with empty `batches/` and `snap/` may exist before
    /// first start; `runs`, `runs.tmp`, or any other `p<NNNN>` directory refuses
    /// startup without writing `partitions`.
    fn check_absent_partitions_is_fresh(
        &self,
        requested_partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<(), StoreError> {
        let allow_preformatted_replica = given.is_some();
        if let Some(path) = &self.path {
            match std::fs::symlink_metadata(path.join(PARTITIONS)) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(StoreError::Corrupt(
                        "the `partitions` metadata entry is not a regular file".to_string(),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::Io(e)),
            }
            let mut names = Vec::new();
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                if let Ok(name) = entry.file_name().into_string() {
                    names.push(name);
                }
            }
            names.sort();
            for name in names {
                if matches!(name.as_str(), RUNS_FILE | RUNS_TMP) {
                    return Err(StoreError::Corrupt(format!(
                        "missing `partitions` metadata file in existing data directory \
                         (found `{name}`); restore `partitions` from a backup"
                    )));
                }
                if let Some(pid) = parse_partition_dir_name(&name) {
                    let ppath = path.join(&name);
                    let allowed = is_uninitialized_exports_only_fs(&ppath)?
                        || (allow_preformatted_replica
                            && pid < requested_partitions
                            && is_preformatted_empty_replica_fs(&ppath)?);
                    if !allowed {
                        return Err(StoreError::Corrupt(format!(
                            "missing `partitions` metadata file in existing data directory \
                             (found `{name}`); restore `partitions` from a backup"
                        )));
                    }
                }
            }
            return Ok(());
        }

        for name in [RUNS_FILE, RUNS_TMP] {
            if self.root.exists(name)? {
                return Err(StoreError::Corrupt(format!(
                    "missing `partitions` metadata file in existing data directory \
                     (found `{name}`); restore `partitions` from a backup"
                )));
            }
        }
        match self.root.open_subdir(PARTITIONS) {
            Ok(Some(_)) => {
                return Err(StoreError::Corrupt(
                    "the `partitions` metadata entry is not a regular file".to_string(),
                ));
            }
            Ok(None) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(()),
            Err(e) => return Err(StoreError::Io(e)),
        }
        let probe_limit = requested_partitions.clamp(1, 4096).max(64);
        for id in 0..probe_limit {
            let name = format!("p{id:04}");
            match self.root.open_subdir(&name) {
                Ok(Some(pdir)) => {
                    let allowed = is_uninitialized_exports_only_dir(&*pdir)?
                        || (allow_preformatted_replica
                            && id < requested_partitions
                            && is_preformatted_empty_replica_dir(&*pdir)?);
                    if !allowed {
                        return Err(StoreError::Corrupt(format!(
                            "missing `partitions` metadata file in existing data directory \
                             (found `{name}`); restore `partitions` from a backup"
                        )));
                    }
                }
                Ok(None) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => break,
                Err(e) => return Err(StoreError::Io(e)),
            }
        }
        Ok(())
    }

    /// The directory of a partition, made if it is not there. The storage's
    /// own directory is synced once it is, so that a crash does not take the
    /// partition's directory and all that is in it.
    pub fn partition_dir(&self, partition: PartitionId) -> std::io::Result<Arc<dyn Dir>> {
        made_in(&*self.root, &format!("p{partition:04}"))
    }

    fn read_run_book(&self) -> RunBook {
        let lost = |why: String| RunBook {
            runs: Vec::new(),
            lost: Some(why),
        };
        let exists = match self.root.exists(RUNS_FILE) {
            Ok(yes) => yes,
            Err(e) => return lost(format!("could not check runs file: {e}")),
        };
        if !exists {
            return if self.fresh {
                RunBook::default()
            } else {
                lost("the record of runs is missing".to_string())
            };
        }
        let file = match self.root.open(RUNS_FILE) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return if self.fresh {
                    RunBook::default()
                } else {
                    lost("the record of runs is missing".to_string())
                };
            }
            Err(e) => return lost(format!("could not open runs file: {e}")),
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let off = buf.len() as u64;
            match file.read_at(off, &mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > RUNS_MAX_BYTES {
                        return lost("runs file exceeds maximum size".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return lost(format!("could not read runs file: {e}")),
            }
        }
        decode_run_book(&buf, self.partitions)
    }

    fn write_run_book(&self, partitions: u32, runs: &[RunEntry]) -> Result<(), StoreError> {
        let bytes = encode_run_book(partitions, runs);
        if self.root.exists(RUNS_TMP)? {
            self.root.remove(RUNS_TMP)?;
        }
        let mut file = self.root.create(RUNS_TMP)?;
        file.write_at(0, &bytes)?;
        file.sync()?;
        drop(file);
        self.root.rename(RUNS_TMP, RUNS_FILE)?;
        self.root.sync()?;
        Ok(())
    }
}

fn encode_run_book(partitions: u32, runs: &[RunEntry]) -> Vec<u8> {
    let entry_len = 8 + (partitions as usize) * RUN_AT_LEN;
    let mut out = Vec::with_capacity(RUNS_HEADER_LEN + runs.len() * entry_len + RUNS_TRAILER_LEN);
    out.extend_from_slice(&RUNS_MAGIC);
    out.push(RUNS_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&partitions.to_le_bytes());
    out.extend_from_slice(&(runs.len() as u32).to_le_bytes());
    for entry in runs {
        out.extend_from_slice(&entry.nonce.to_le_bytes());
        debug_assert_eq!(entry.at.len(), partitions as usize);
        for at in &entry.at {
            out.extend_from_slice(&at.floor.0.to_le_bytes());
            out.extend_from_slice(&at.hash.to_le_bytes());
            out.push(at.back);
        }
    }
    let crc = zr_base::crc::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_run_book(buf: &[u8], expected_partitions: Option<u32>) -> RunBook {
    let lost = |why: &str| RunBook {
        runs: Vec::new(),
        lost: Some(why.to_string()),
    };
    if buf.len() < RUNS_HEADER_LEN + RUNS_TRAILER_LEN {
        return lost("runs file is truncated");
    }
    let body = &buf[..buf.len() - RUNS_TRAILER_LEN];
    let stored_crc = u32::from_le_bytes(
        buf[buf.len() - RUNS_TRAILER_LEN..]
            .try_into()
            .expect("4 bytes"),
    );
    if zr_base::crc::crc32c(body) != stored_crc {
        return lost("runs file failed its checksum");
    }
    if body[0..4] != RUNS_MAGIC {
        return lost("runs file has an invalid header");
    }
    if body[4] != RUNS_VERSION || body[5..8] != [0, 0, 0] {
        return lost("runs file has an unsupported version");
    }
    let partitions = u32::from_le_bytes(body[8..12].try_into().expect("4 bytes"));
    let count = u32::from_le_bytes(body[12..16].try_into().expect("4 bytes")) as usize;
    if count > MAX_RUN_BOOK {
        return lost("runs file holds too many entries");
    }
    let Some(entry_len) = (partitions as usize)
        .checked_mul(RUN_AT_LEN)
        .and_then(|n| n.checked_add(8))
    else {
        return lost("runs file partition count overflows");
    };
    let Some(want_len) = count
        .checked_mul(entry_len)
        .and_then(|n| n.checked_add(RUNS_HEADER_LEN))
    else {
        return lost("runs file length overflows");
    };
    if body.len() != want_len {
        return lost("runs file length does not match its header");
    }
    if expected_partitions.is_some_and(|want| want != partitions) {
        return lost("runs file partition count does not match this directory");
    }
    let mut runs = Vec::with_capacity(count);
    let mut off = RUNS_HEADER_LEN;
    for _ in 0..count {
        let nonce = u64::from_le_bytes(body[off..off + 8].try_into().expect("8 bytes"));
        off += 8;
        let mut at = Vec::with_capacity(partitions as usize);
        for _ in 0..partitions {
            let floor = Lsn(u64::from_le_bytes(
                body[off..off + 8].try_into().expect("8 bytes"),
            ));
            let hash = u64::from_le_bytes(body[off + 8..off + 16].try_into().expect("8 bytes"));
            let back = body[off + 16];
            off += RUN_AT_LEN;
            at.push(RunAt { floor, hash, back });
        }
        runs.push(RunEntry { nonce, at });
    }
    RunBook { runs, lost: None }
}

/// Validates `<root>/runs` without modifying `root`. Returns `Ok(None)` when
/// the file is absent or decodes cleanly (matching `expected_partitions` when
/// given), or `Ok(Some(reason))` when it is oversized, corrupt, unsupported,
/// or mismatches the directory's partition count.
pub(crate) fn verify_runs_file(
    root: &dyn Dir,
    expected_partitions: Option<u32>,
) -> std::io::Result<Option<String>> {
    if !root.exists(RUNS_FILE)? {
        return Ok(None);
    }
    let file = match root.open(RUNS_FILE) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Ok(Some(format!("could not open runs file: {e}"))),
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let off = buf.len() as u64;
        match file.read_at(off, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > RUNS_MAX_BYTES {
                    return Ok(Some("runs file exceeds maximum size".to_string()));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Ok(Some(format!("could not read runs file: {e}"))),
        }
    }
    Ok(decode_run_book(&buf, expected_partitions).lost)
}

/// Draws one non-zero 64-bit run nonce from `fill`.
pub fn draw_run_nonce_from(
    fill: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>,
) -> std::io::Result<u64> {
    const MAX_ATTEMPTS: usize = 64;
    let mut bytes = [0u8; 8];
    for _ in 0..MAX_ATTEMPTS {
        fill(&mut bytes)?;
        let n = u64::from_le_bytes(bytes);
        if n != 0 {
            return Ok(n);
        }
    }
    Err(std::io::Error::other(
        "randomness source returned zero for every run nonce attempt",
    ))
}

/// Draws one non-zero 64-bit run nonce from the operating system's source of
/// randomness. Fails if the operating system gives none.
pub fn draw_run_nonce() -> std::io::Result<u64> {
    draw_run_nonce_from(&mut |buf| getrandom::fill(buf).map_err(std::io::Error::other))
}

/// Reads the `partitions` file in `root` strictly read-only, returning
/// `(count, seed, rule)` or `None` if absent.
pub(crate) fn read_partitions_file(
    root: &dyn Dir,
) -> Result<Option<(u32, RoutingSeed, PartitionRule)>, StoreError> {
    if !root.exists(PARTITIONS)? {
        return Ok(None);
    }
    let file = root.open(PARTITIONS)?;
    let mut buf = [0u8; PARTITIONS_MAX + 1];
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(n as u64, &mut buf[n..])? {
            0 => break,
            read => n += read,
        }
    }
    let damaged =
        || StoreError::Corrupt("the file that records the number of partitions".to_string());
    if n > PARTITIONS_MAX {
        return Err(damaged());
    }
    let text = std::str::from_utf8(&buf[..n]).map_err(|_| damaged())?;
    let (count, rest) = text.split_once('\n').unwrap_or((text, ""));
    let count: u32 = count.trim().parse().map_err(|_| damaged())?;
    if rest.trim().is_empty() {
        return Ok(Some((count, RoutingSeed::NONE, PartitionRule::WholeKey)));
    }
    let body = rest.strip_suffix('\n').ok_or_else(damaged)?;
    let mut seed = RoutingSeed::NONE;
    let mut saw_seed = false;
    let mut rule = PartitionRule::WholeKey;
    let mut saw_rule = false;
    for line in body.split('\n') {
        let mut words = line.split(' ');
        match words.next() {
            Some(SEED_WORD) if !saw_seed && !saw_rule => {
                let (Some(scheme), Some(hex), None) = (words.next(), words.next(), words.next())
                else {
                    return Err(damaged());
                };
                if scheme != ROUTING_SCHEME {
                    return Err(StoreError::Invalid(format!(
                        "the file that records the number of partitions places keys by {scheme:?}, \
                         which this build does not know: a later build made it"
                    )));
                }
                seed = seed_from_hex(hex).ok_or_else(damaged)?;
                saw_seed = true;
            }
            Some(RULE_WORD) if !saw_rule => {
                let Some(kind) = words.next() else {
                    return Err(damaged());
                };
                rule = match kind {
                    RULE_WHOLE_KEY => {
                        if words.next().is_some() {
                            return Err(damaged());
                        }
                        PartitionRule::WholeKey
                    }
                    RULE_PREFIX => {
                        let (Some(sep_hex), Some(fields_str), None) =
                            (words.next(), words.next(), words.next())
                        else {
                            return Err(damaged());
                        };
                        let separator = byte_from_hex(sep_hex).ok_or_else(damaged)?;
                        if fields_str.len() != 1 || !fields_str.as_bytes()[0].is_ascii_digit() {
                            return Err(damaged());
                        }
                        let fields: u8 = fields_str.parse().map_err(|_| damaged())?;
                        PartitionRule::prefix(separator, fields).map_err(|_| damaged())?
                    }
                    "" => return Err(damaged()),
                    other => {
                        return Err(StoreError::Invalid(format!(
                            "the file that records the number of partitions uses partition rule \
                             {other:?}, which this build does not know: a later build made it"
                        )));
                    }
                };
                saw_rule = true;
            }
            _ => return Err(damaged()),
        }
    }
    Ok(Some((count, seed, rule)))
}

/// Parses a canonical partition directory name (`p0000`, `p0001`, ..., `p10000`).
pub(crate) fn parse_partition_dir_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('p')?;
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = digits.parse().ok()?;
    (format!("p{id:04}") == name).then_some(id)
}

/// Parses one byte encoded as exactly two lowercase ASCII hex digits.
fn byte_from_hex(hex: &str) -> Option<u8> {
    if hex.len() != 2 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u8::from_str_radix(hex, 16).ok()
}

/// A routing seed for a new directory or a new group: 128 bits from the
/// operating system's source of randomness, never all zero. Fails if the
/// operating system gives none: nothing then falls back to no seed.
pub fn draw_routing_seed() -> std::io::Result<RoutingSeed> {
    let mut bytes = [0u8; 16];
    loop {
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        let seed = RoutingSeed::from_bytes(bytes);
        if !seed.is_none() {
            return Ok(seed);
        }
    }
}

/// A seed's bytes in hex, as the file of partitions holds them.
fn seed_hex(seed: RoutingSeed) -> String {
    seed.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// The seed of 32 hex digits, if it is one and not all zero.
fn seed_from_hex(hex: &str) -> Option<RoutingSeed> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(RoutingSeed::from_bytes(bytes)).filter(|seed| !seed.is_none())
}

/// A seed as a message names it: by its fingerprint, never itself.
fn named(seed: RoutingSeed) -> String {
    if seed.is_none() {
        "no routing seed".to_string()
    } else {
        format!(
            "the routing seed of fingerprint {:016x}",
            seed.fingerprint()
        )
    }
}

/// The directory `name` in `parent`, made if it is not there, with `parent`
/// synced after it.
///
/// A new directory is on the disk only once the directory it was made in has
/// been synced. Until then a crash of the machine takes it, and every file
/// in it with it, however well those files were synced themselves. [`Dir`]
/// does not say whether the directory was there before, so the sync is made
/// every time (DX11703).
fn made_in(parent: &dyn Dir, name: &str) -> std::io::Result<Arc<dyn Dir>> {
    let dir = parent.subdir(name)?;
    parent.sync()?;
    Ok(dir)
}

/// Returns `true` only when `pdir` on the OS filesystem is a pre-startup
/// `p<NNNN>/state/exports` directory containing zero log, replica, snapshot, or
/// state checkpoint/run files.
fn is_uninitialized_exports_only_fs(pdir: &Path) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(pdir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_dir() {
        return Ok(false);
    }
    let mut saw_state = false;
    for entry in std::fs::read_dir(pdir)? {
        let entry = entry?;
        if entry.file_name().to_str() == Some("state") && entry.file_type()?.is_dir() {
            saw_state = true;
        } else {
            return Ok(false);
        }
    }
    if !saw_state {
        return Ok(false);
    }
    let mut saw_exports = false;
    for entry in std::fs::read_dir(pdir.join("state"))? {
        let entry = entry?;
        if entry.file_name().to_str() == Some("exports") && entry.file_type()?.is_dir() {
            saw_exports = true;
        } else {
            return Ok(false);
        }
    }
    Ok(saw_exports)
}

/// Returns `true` only when `pdir` on a `Dir` is a pre-startup
/// `p<NNNN>/state/exports` directory containing zero log, replica, snapshot, or
/// state checkpoint/run files.
fn is_uninitialized_exports_only_dir(pdir: &dyn Dir) -> std::io::Result<bool> {
    if !pdir.list()?.is_empty() {
        return Ok(false);
    }
    for sub in ["log", "replica", "snap"] {
        match pdir.open_subdir(sub) {
            Ok(Some(_)) => return Ok(false),
            Ok(None) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    let st = match pdir.open_subdir("state") {
        Ok(Some(st)) => st,
        Ok(None) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(false),
        Err(e) => return Err(e),
    };
    if !st.list()?.is_empty() {
        return Ok(false);
    }
    if matches!(st.open_subdir("incoming"), Ok(Some(_))) {
        return Ok(false);
    }
    Ok(matches!(st.open_subdir("exports"), Ok(Some(_))))
}

/// Returns `true` only when `pdir` on the OS filesystem was pre-formatted by
/// `zr-ctl format` / `Superblock::format` (`p<NNNN>/replica/meta` holds a
/// superblock while `batches/` and `snap/` hold zero files or subdirectories and
/// no `log`, `snap`, or `state` exists under `p<NNNN>`).
fn is_preformatted_empty_replica_fs(pdir: &Path) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(pdir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_dir() {
        return Ok(false);
    }
    let mut saw_replica = false;
    for entry in std::fs::read_dir(pdir)? {
        let entry = entry?;
        if entry.file_name().to_str() == Some("replica") && entry.file_type()?.is_dir() {
            saw_replica = true;
        } else {
            return Ok(false);
        }
    }
    if !saw_replica {
        return Ok(false);
    }
    let rpath = pdir.join("replica");
    let mut saw_meta = false;
    for entry in std::fs::read_dir(&rpath)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            return Ok(false);
        }
        match entry.file_name().to_str() {
            Some("meta") => saw_meta = true,
            Some("batches" | "snap") => {
                if std::fs::read_dir(entry.path())?.next().is_some() {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    if !saw_meta {
        return Ok(false);
    }
    let mut saw_superblock = false;
    for entry in std::fs::read_dir(rpath.join("meta"))? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Ok(false);
        }
        match entry.file_name().to_str() {
            Some(zr_wal::SUPERBLOCK_NAME | zr_wal::SUPERBLOCK_TWIN_NAME) => {
                saw_superblock = true;
            }
            Some(zr_wal::SUPERBLOCK_MARK_NAME | "superblock.new") => {}
            _ => return Ok(false),
        }
    }
    Ok(saw_superblock)
}

/// Returns `true` only when `pdir` on a `Dir` was pre-formatted via
/// `Superblock::format` (`p<NNNN>/replica/meta` holds a superblock while
/// `batches/` and `snap/` hold zero files and no `log`, `snap`, `state`, or
/// `archive` exists).
fn is_preformatted_empty_replica_dir(pdir: &dyn Dir) -> std::io::Result<bool> {
    if !pdir.list()?.is_empty() {
        return Ok(false);
    }
    for sub in ["log", "snap", "state"] {
        match pdir.open_subdir(sub) {
            Ok(Some(_)) => return Ok(false),
            Ok(None) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    let rdir = match pdir.open_subdir("replica") {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(false),
        Err(e) => return Err(e),
    };
    if !rdir.list()?.is_empty() {
        return Ok(false);
    }
    if matches!(rdir.open_subdir("archive"), Ok(Some(_))) {
        return Ok(false);
    }
    for empty_sub in ["batches", "snap"] {
        if let Some(sub) = rdir.open_subdir(empty_sub)? {
            if !sub.list()?.is_empty() {
                return Ok(false);
            }
            if empty_sub == "batches" && matches!(sub.open_subdir("park"), Ok(Some(_))) {
                return Ok(false);
            }
        }
    }
    let Some(mdir) = rdir.open_subdir("meta")? else {
        return Ok(false);
    };
    let mut saw_superblock = false;
    for name in mdir.list()? {
        match name.as_str() {
            zr_wal::SUPERBLOCK_NAME | zr_wal::SUPERBLOCK_TWIN_NAME => saw_superblock = true,
            zr_wal::SUPERBLOCK_MARK_NAME | "superblock.new" => {}
            _ => return Ok(false),
        }
    }
    Ok(saw_superblock)
}

impl Storage for DirStorage {
    /// The lock of the file `lock` in the storage's directory, where the
    /// directory can lock a file: a directory of the operating system can,
    /// one of a simulated disk cannot. A directory that says its locks may
    /// not keep out another machine ([`std::io::ErrorKind::Unsupported`]),
    /// as a directory of the operating system on a network file system
    /// does, is refused ([`RuntimeError::StorageNotLocal`]), unless
    /// `allow_not_local` is on: then the lock is taken there all the same
    /// ([`Dir::lock_anywhere`]), and the type of the file system is kept
    /// for [`Storage::not_local`].
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        let taken = if self.allow_not_local {
            self.root.lock_anywhere(LOCK).map(|(lock, kind)| {
                self.not_local = kind;
                lock
            })
        } else {
            self.root.lock(LOCK)
        };
        match taken {
            Ok(lock) => Ok(lock),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                Err(RuntimeError::StorageInUse(format!(
                    "another runtime holds it, or a thread a shutdown left running ({e})"
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                Err(RuntimeError::StorageNotLocal(if self.allow_not_local {
                    format!("{e}; the directory takes no lock there, allowed or not")
                } else {
                    format!(
                        "{e}; DirStorage::allow_not_local starts on it all the same, where no \
                         runtime on another machine opens it"
                    )
                }))
            }
            Err(e) => Err(RuntimeError::Storage(StoreError::Io(e))),
        }
    }

    fn not_local(&self) -> Option<String> {
        self.not_local.clone()
    }

    fn free_bytes(&self) -> Option<u64> {
        self.root.free_bytes().or_else(|| {
            self.path
                .as_deref()
                .and_then(|path| zr_io::system::free_bytes(path).ok())
        })
    }

    fn filesystem_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn root_dir(&self) -> Option<Arc<dyn Dir>> {
        Some(self.root.clone())
    }

    /// Refuses a directory that keeps a routing seed: its keys are placed
    /// with it, which [`check_routing`](Storage::check_routing) returns. A
    /// directory it makes keeps none.
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.check_routing(partitions, Some(RoutingSeed::NONE))
            .map(drop)
    }

    fn check_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<RoutingSeed, StoreError> {
        self.check_partition_routing(partitions, given, PartitionRule::WholeKey)
            .map(|(seed, _)| seed)
    }

    fn check_partition_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
        rule: PartitionRule,
    ) -> Result<(RoutingSeed, PartitionRule), StoreError> {
        rule.validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        self.partitions = Some(partitions);
        let Some((found, seed, stored_rule)) = self.read_partitions()? else {
            self.check_absent_partitions_is_fresh(partitions, given)?;
            // A new directory: a group's seed, or else this storage's.
            let seed = match (given, self.new_seed) {
                (Some(seed), _) | (None, NewSeed::Fixed(seed)) => seed,
                (None, NewSeed::Drawn) => draw_routing_seed()?,
            };
            self.record_partitions(partitions, seed, rule)?;
            self.fresh = true;
            return Ok((seed, rule));
        };
        self.fresh = false;
        if found != partitions {
            return Err(StoreError::Invalid(format!(
                "this storage was made for {found} partitions and cannot be opened with {partitions}"
            )));
        }
        if stored_rule != rule {
            return Err(StoreError::Invalid(format!(
                "this storage places keys with partition rule {stored_rule}, and cannot be opened \
                 with {rule}: each key is in the partition its own rule chose, so a storage keeps \
                 one rule for its life"
            )));
        }
        match given {
            Some(given) if given != seed => Err(StoreError::Invalid(format!(
                "this storage places keys with {}, and is given {}: each key is in the \
                 partition its own seed chose, so a storage keeps one seed for its life",
                named(seed),
                named(given)
            ))),
            _ => Ok((seed, stored_rule)),
        }
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        self.log_at_least(partition, Lsn::ZERO)
    }

    fn log_at_least(
        &mut self,
        partition: PartitionId,
        floor: Lsn,
    ) -> Result<Box<dyn Log>, RuntimeError> {
        let root = self
            .log_root
            .as_ref()
            .or(self.direct_root.as_ref())
            .unwrap_or(&self.root);
        let dir =
            made_in(&**root, &format!("p{partition:04}")).and_then(|dir| made_in(&*dir, "log"));
        let dir = dir.map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        // Damage in the segment before the last is kept, for the start to
        // weigh against the snapshot it reads.
        let mut wal = Wal::open_deferring_at_least(
            dir,
            WalConfig {
                segment_size: self.segment_size,
                writes_in_flight: self.writes_in_flight,
                reuse_segments: self.reuse_segments,
            },
            fresh_secret(),
            floor,
        )
        .map_err(|e| RuntimeError::Log {
            partition,
            error: e,
        })?;
        if let Some(make) = &mut self.archive_callback {
            wal.set_archive_callback(make(partition));
        }
        Ok(Box::new(wal))
    }

    fn runs(
        &mut self,
        build: &mut dyn FnMut(&RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, StoreError> {
        let read = self.read_run_book();
        let entry = build(&read);
        let partitions = entry.at.len() as u32;
        let mut next = if read
            .runs
            .first()
            .is_some_and(|first| first.at.len() != entry.at.len())
        {
            Vec::with_capacity(1)
        } else {
            let mut v = read.runs.clone();
            v.reserve(1);
            v
        };
        next.push(entry);
        if next.len() > MAX_RUN_BOOK {
            next.drain(..next.len() - MAX_RUN_BOOK);
        }
        self.write_run_book(partitions, &next)?;
        Ok(Some(read))
    }

    /// Tries a direct write in the storage's directory ([`Dir::direct`]);
    /// where it works, the logs are opened from the directory as it gives
    /// it back.
    fn write_direct(&mut self) -> Result<(), String> {
        let direct = self.root.direct().map_err(|e| e.to_string())?;
        if self.writes_in_flight > 1 {
            self.log_root = Some(
                direct
                    .writes_in_flight(self.writes_in_flight)
                    .map_err(|e| e.to_string())?,
            );
        }
        self.direct_root = Some(direct);
        Ok(())
    }

    /// Asks the log root directory (or the direct-write root when enabled) to
    /// accept up to `k` concurrent writes ([`Dir::writes_in_flight`]).
    fn log_writes_in_flight(&mut self, k: usize) -> Result<(), String> {
        let base = self.direct_root.as_ref().unwrap_or(&self.root);
        let dir = base.writes_in_flight(k).map_err(|e| e.to_string())?;
        self.log_root = Some(dir);
        self.writes_in_flight = k;
        Ok(())
    }

    fn log_reuse_segments(&mut self, n: usize) -> Result<(), String> {
        self.reuse_segments = n;
        Ok(())
    }

    fn set_wal_archive_callback(
        &mut self,
        make: Box<dyn FnMut(PartitionId) -> Option<Arc<dyn WalArchiveCallback>> + Send>,
    ) -> Result<(), String> {
        self.archive_callback = Some(make);
        Ok(())
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| made_in(&*dir, "snap"));
        let dir = dir.map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        let store = FileSnapshotStore::open(dir, self.keep_snapshots)?;
        Ok(Some(Box::new(store)))
    }

    fn state_dir(&mut self, partition: PartitionId) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| made_in(&*dir, "state"))
            .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        Ok(Some(dir))
    }

    fn state_device_dir(&mut self) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        let dir = made_in(&*self.root, "state-device")
            .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        Ok(Some(dir))
    }

    fn archive_dir(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Arc<dyn Dir>>, RuntimeError> {
        let io = |e| RuntimeError::Storage(StoreError::Io(e));
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| made_in(&*dir, "replica"))
            .and_then(|dir| made_in(&*dir, "archive"))
            .map_err(io)?;
        Ok(Some(dir))
    }

    /// The partition's directory gets one called `replica`, holding
    /// `batches`, `meta` and `snap`.
    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        let io = |e| RuntimeError::Storage(StoreError::Io(e));
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| made_in(&*dir, "replica"))
            .map_err(io)?;
        let log = dir.subdir("batches").map_err(io)?;
        let meta = dir.subdir("meta").map_err(io)?;
        let snap = dir.subdir("snap").map_err(io)?;
        // One sync for the three made in it.
        dir.sync().map_err(io)?;
        Ok(ReplicaDirs {
            log,
            meta,
            snapshots: Some(snap),
            keep_snapshots: self.keep_snapshots,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use zr_io::SyncMode;

    /// A disk in memory on which a write completes at once and nothing fails.
    fn sim_disk() -> SimDisk {
        let disk = SimDisk::new(0, SimClock::new(0));
        disk.set_faults(Faults {
            sync_fail: (0, 1),
            write_fail: (0, 1),
            latency: (0, 0),
            ..Faults::default()
        });
        disk
    }

    fn read_file(dir: &dyn Dir, name: &str) -> Vec<u8> {
        let file = dir.open(name).unwrap();
        let mut buf = vec![0u8; 4096];
        let n = file.read_at(0, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    fn write_file(dir: &dyn Dir, name: &str, bytes: &[u8]) {
        let mut file = dir.create(name).unwrap();
        file.write_at(0, bytes).unwrap();
        file.sync().unwrap();
    }

    fn hex(bytes: [u8; 16]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const SEED: RoutingSeed = RoutingSeed::from_bytes([7; 16]);
    const OTHER: RoutingSeed = RoutingSeed::from_bytes([9; 16]);

    #[test]
    fn a_new_directory_of_the_operating_system_gets_a_drawn_seed_written_with_its_count() {
        let base = temp_dir("seed");
        std::fs::create_dir_all(&base).unwrap();
        let options = StdOptions {
            sync: SyncMode::Os,
            ..StdOptions::default()
        };
        let mut storage = DirStorage::open_with(base.join("a"), options).unwrap();
        let seed = storage.check_routing(4, None).unwrap();
        assert!(!seed.is_none(), "a new directory is given a seed");
        let text = std::fs::read_to_string(base.join("a").join(PARTITIONS)).unwrap();
        assert_eq!(
            text,
            format!("4\nseed siphash-1-3 {}\n", hex(seed.to_bytes()))
        );
        assert!(!base.join("a").join(PARTITIONS_TMP).exists());
        drop(storage);
        // Opened again, it keeps its seed, given or not.
        let mut again = DirStorage::open_with(base.join("a"), options).unwrap();
        assert_eq!(again.check_routing(4, None).unwrap(), seed);
        assert_eq!(again.check_routing(4, Some(seed)).unwrap(), seed);
        let why = again.check_routing(5, None).unwrap_err().to_string();
        assert!(why.contains("4 partitions"), "{why}");
        // Asked for the number alone, it refuses: its keys need their seed.
        let why = again.check_partitions(4).unwrap_err().to_string();
        assert!(
            why.contains(&format!("{:016x}", seed.fingerprint())),
            "{why}"
        );
        drop(again);
        // Another new directory is given another seed.
        let mut other = DirStorage::open_with(base.join("b"), options).unwrap();
        assert_ne!(other.check_routing(4, None).unwrap(), seed);
        drop(other);
        std::fs::remove_dir_all(&base).unwrap();
        let (one, two) = (draw_routing_seed().unwrap(), draw_routing_seed().unwrap());
        assert!(!one.is_none() && !two.is_none() && one != two);
    }

    #[test]
    fn a_storage_in_a_directory_it_is_given_keeps_no_seed_unless_given_one() {
        // So that a simulation places each key the same way on each run.
        let disk = sim_disk();
        let mut plain = DirStorage::new(disk.dir("plain"));
        assert_eq!(plain.check_routing(4, None).unwrap(), RoutingSeed::NONE);
        assert_eq!(read_file(&*disk.dir("plain"), PARTITIONS), b"4\n");
        let mut seeded = DirStorage::new(disk.dir("seeded")).routing_seed(SEED);
        assert_eq!(seeded.check_routing(4, None).unwrap(), SEED);
        let text = String::from_utf8(read_file(&*disk.dir("seeded"), PARTITIONS)).unwrap();
        assert_eq!(
            text,
            format!("4\nseed siphash-1-3 {}\n", hex(SEED.to_bytes()))
        );
        drop(seeded);
        let mut again = DirStorage::new(disk.dir("seeded"));
        assert_eq!(again.check_routing(4, None).unwrap(), SEED);
        // The seed a group gives comes before the storage's own.
        let mut given = DirStorage::new(disk.dir("given")).routing_seed(SEED);
        assert_eq!(given.check_routing(4, Some(OTHER)).unwrap(), OTHER);
    }

    #[test]
    fn a_directory_made_before_seeds_keeps_no_seed_and_its_file() {
        let disk = sim_disk();
        let dir = disk.dir("zero-rs");
        write_file(&*dir, PARTITIONS, b"2\n");
        // However the storage would seed a directory it made.
        let mut storage = DirStorage::new(dir.clone()).routing_seed(SEED);
        assert_eq!(storage.check_routing(2, None).unwrap(), RoutingSeed::NONE);
        assert_eq!(
            storage.check_routing(2, Some(RoutingSeed::NONE)).unwrap(),
            RoutingSeed::NONE
        );
        storage.check_partitions(2).unwrap();
        assert_eq!(read_file(&*dir, PARTITIONS), b"2\n");
    }

    #[test]
    fn a_seed_given_that_is_not_the_directorys_is_refused_by_name() {
        // A new directory takes the seed it is given.
        let disk = sim_disk();
        let dir = disk.dir("zero-rs");
        let mut storage = DirStorage::new(dir.clone());
        assert_eq!(storage.check_routing(3, Some(SEED)).unwrap(), SEED);
        let text = String::from_utf8(read_file(&*dir, PARTITIONS)).unwrap();
        assert_eq!(
            text,
            format!("3\nseed siphash-1-3 {}\n", hex(SEED.to_bytes()))
        );
        let why = storage
            .check_routing(3, Some(OTHER))
            .unwrap_err()
            .to_string();
        assert!(
            why.contains(&format!("{:016x}", SEED.fingerprint())),
            "{why}"
        );
        assert!(
            why.contains(&format!("{:016x}", OTHER.fingerprint())),
            "{why}"
        );
        let why = storage
            .check_routing(3, Some(RoutingSeed::NONE))
            .unwrap_err()
            .to_string();
        assert!(why.contains("routing seed"), "{why}");
        // A directory made before seeds is refused a seed, and left as it was.
        let old = sim_disk().dir("zero-rs");
        write_file(&*old, PARTITIONS, b"3\n");
        let why = DirStorage::new(old.clone())
            .check_routing(3, Some(SEED))
            .unwrap_err()
            .to_string();
        assert!(why.contains("routing seed"), "{why}");
        assert_eq!(read_file(&*old, PARTITIONS), b"3\n");
    }

    #[test]
    fn a_seed_line_this_build_cannot_read_is_refused() {
        let disk = sim_disk();
        let dir = disk.dir("zero-rs");
        // A scheme of a later build is named.
        write_file(
            &*dir,
            PARTITIONS,
            b"2\nseed siphash-2-4 000102030405060708090a0b0c0d0e0f\n",
        );
        let why = DirStorage::new(dir.clone())
            .check_routing(2, None)
            .unwrap_err()
            .to_string();
        assert!(why.contains("siphash-2-4"), "{why}");
        // Anything else that is not a count and one seed line is damage.
        for text in [
            "2\nseed siphash-1-3 00000000000000000000000000000000\n",
            "2\nseed siphash-1-3 000102030405060708090a0b0c0d0e\n",
            "2\nseed siphash-1-3 000102030405060708090a0b0c0d0e0g\n",
            "2\nseed siphash-1-3 000102030405060708090a0b0c0d0e0f\nmore\n",
            "2\nkey siphash-1-3 000102030405060708090a0b0c0d0e0f\n",
        ] {
            let dir = sim_disk().dir("zero-rs");
            write_file(&*dir, PARTITIONS, text.as_bytes());
            match DirStorage::new(dir).check_routing(2, None) {
                Err(StoreError::Corrupt(_)) => {}
                other => panic!("{text:?}: {other:?}"),
            }
        }
        let dir = sim_disk().dir("zero-rs");
        write_file(
            &*dir,
            PARTITIONS,
            format!("2\n{}\n", " ".repeat(200)).as_bytes(),
        );
        assert!(DirStorage::new(dir).check_routing(2, None).is_err());
    }

    #[test]
    fn the_memory_storage_keeps_no_seed_unless_given_one() {
        let mut memory = DirStorage::memory();
        assert_eq!(memory.check_routing(2, None).unwrap(), RoutingSeed::NONE);
        assert_eq!(memory.check_routing(2, None).unwrap(), RoutingSeed::NONE);
        let mut memory = DirStorage::memory();
        assert_eq!(memory.check_routing(2, Some(SEED)).unwrap(), SEED);
        assert_eq!(memory.check_routing(2, None).unwrap(), SEED);
        let mut memory = DirStorage::memory().routing_seed(OTHER);
        assert_eq!(memory.check_routing(2, None).unwrap(), OTHER);
    }

    /// A directory of the operating system for one test, not made yet.
    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("zr-storage-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn a_storage_opens_in_a_directory_that_is_not_there_under_others_that_are_not() {
        let base = temp_dir("open");
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("a").join("b").join("c");
        let options = StdOptions {
            sync: SyncMode::Os,
            ..StdOptions::default()
        };
        let mut storage = DirStorage::open_with(&root, options).unwrap();
        assert!(base.join("a").is_dir());
        assert!(base.join("a").join("b").is_dir());
        assert!(root.is_dir());
        storage.check_partitions(2).unwrap();
        drop(storage.partition_dir(1).unwrap());
        drop(storage.snapshots(1).unwrap());
        assert!(root.join("p0001").join("snap").is_dir());
        drop(storage);
        // Opened again, it is the storage it was.
        let mut storage = DirStorage::open_with(&root, options).unwrap();
        storage.check_partitions(2).unwrap();
        assert!(storage.check_partitions(3).is_err());
        drop(storage);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn partition_rule_persists_and_refuses_mismatch_naming_both_rules() {
        let rule_a = PartitionRule::prefix(0x1F, 2).unwrap();
        let rule_b = PartitionRule::prefix(0x1F, 1).unwrap();

        // Pre-existing unseeded and seeded directories default to WholeKey,
        // stay byte-for-byte unchanged, and refuse Prefix naming both rules.
        for (name, initial, expected_seed) in [
            ("legacy-plain", "4\n".to_string(), RoutingSeed::NONE),
            (
                "legacy-seeded",
                format!("4\nseed siphash-1-3 {}\n", hex(SEED.to_bytes())),
                SEED,
            ),
        ] {
            let disk = sim_disk();
            let dir = disk.dir(name);
            write_file(&*dir, PARTITIONS, initial.as_bytes());
            let mut storage = DirStorage::new(dir.clone());
            assert_eq!(
                storage
                    .check_partition_routing(4, None, PartitionRule::WholeKey)
                    .unwrap(),
                (expected_seed, PartitionRule::WholeKey)
            );
            assert_eq!(read_file(&*dir, PARTITIONS), initial.as_bytes());
            let why = storage
                .check_partition_routing(4, None, rule_a)
                .unwrap_err()
                .to_string();
            assert!(why.contains("whole-key"), "{why}");
            assert!(why.contains("prefix 0x1f 2"), "{why}");
            assert_eq!(read_file(&*dir, PARTITIONS), initial.as_bytes());
        }

        // Fresh unseeded directory with Prefix writes canonical rule line.
        let disk = sim_disk();
        let plain_dir = disk.dir("prefix-plain");
        let mut plain = DirStorage::new(plain_dir.clone());
        assert_eq!(
            plain.check_partition_routing(4, None, rule_a).unwrap(),
            (RoutingSeed::NONE, rule_a)
        );
        assert_eq!(read_file(&*plain_dir, PARTITIONS), b"4\nrule prefix 1f 2\n");
        assert_eq!(
            DirStorage::new(plain_dir.clone())
                .check_partition_routing(4, None, rule_a)
                .unwrap(),
            (RoutingSeed::NONE, rule_a)
        );

        // Fresh seeded directory with Prefix writes both seed and rule lines.
        let seeded_dir = disk.dir("prefix-seeded");
        let mut seeded = DirStorage::new(seeded_dir.clone()).routing_seed(SEED);
        assert_eq!(
            seeded.check_partition_routing(4, None, rule_a).unwrap(),
            (SEED, rule_a)
        );
        assert_eq!(
            String::from_utf8(read_file(&*seeded_dir, PARTITIONS)).unwrap(),
            format!(
                "4\nseed siphash-1-3 {}\nrule prefix 1f 2\n",
                hex(SEED.to_bytes())
            )
        );

        // Reopening under WholeKey, different Prefix, or legacy check_routing fails naming both.
        let why = DirStorage::new(seeded_dir.clone())
            .check_partition_routing(4, None, PartitionRule::WholeKey)
            .unwrap_err()
            .to_string();
        assert!(why.contains("prefix 0x1f 2"), "{why}");
        assert!(why.contains("whole-key"), "{why}");

        let why = DirStorage::new(seeded_dir.clone())
            .check_partition_routing(4, None, rule_b)
            .unwrap_err()
            .to_string();
        assert!(why.contains("prefix 0x1f 2"), "{why}");
        assert!(why.contains("prefix 0x1f 1"), "{why}");

        let why = DirStorage::new(seeded_dir.clone())
            .check_routing(4, None)
            .unwrap_err()
            .to_string();
        assert!(why.contains("prefix 0x1f 2"), "{why}");
        assert!(why.contains("whole-key"), "{why}");

        // Invalid fields count refused before touching the directory.
        let bad_dir = disk.dir("bad-fields");
        for bad in [0u8, 5, 255] {
            let err = DirStorage::new(bad_dir.clone())
                .check_partition_routing(
                    4,
                    None,
                    PartitionRule::Prefix {
                        separator: 0x1F,
                        fields: bad,
                    },
                )
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{bad}: {err:?}");
            assert!(!bad_dir.exists(PARTITIONS).unwrap());
        }
    }

    #[test]
    fn corrupt_or_unknown_rule_lines_are_refused() {
        // Explicit `rule whole-key` parses as WholeKey.
        let dir = sim_disk().dir("whole");
        write_file(&*dir, PARTITIONS, b"2\nrule whole-key\n");
        assert_eq!(
            read_partitions_file(&*dir).unwrap(),
            Some((2, RoutingSeed::NONE, PartitionRule::WholeKey))
        );

        // Unknown rule kind names the kind as Invalid (later build).
        let dir = sim_disk().dir("future");
        write_file(&*dir, PARTITIONS, b"2\nrule regex foo\n");
        match read_partitions_file(&*dir) {
            Err(StoreError::Invalid(why)) => assert!(why.contains("regex"), "{why}"),
            other => panic!("expected Invalid, got {other:?}"),
        }

        // Malformed rule lines are Corrupt.
        for bad in [
            "2\nrule\n",
            "2\nrule \n",
            "2\nrule  prefix 1f 2\n",
            "2\nrule whole-key extra\n",
            "2\nrule prefix\n",
            "2\nrule prefix 1f\n",
            "2\nrule prefix 1f 0\n",
            "2\nrule prefix 1f 5\n",
            "2\nrule prefix 1f +2\n",
            "2\nrule prefix 1F 2\n",
            "2\nrule prefix f 2\n",
            "2\nrule prefix 1g 2\n",
            "2\nrule prefix 1f 2 extra\n",
            "2\nrule prefix 1f 2\nrule prefix 1f 2\n",
            "2\nrule prefix 1f 2\nseed siphash-1-3 000102030405060708090a0b0c0d0e0f\n",
            "2\nrule prefix 1f 2",
        ] {
            let dir = sim_disk().dir("bad");
            write_file(&*dir, PARTITIONS, bad.as_bytes());
            match read_partitions_file(&*dir) {
                Err(StoreError::Corrupt(_)) => {}
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_missing_partitions_file_beside_existing_data_is_refused_without_writing_a_new_one() {
        for existing_subdir in ["p0000", "p0012", "p0063"] {
            let disk = sim_disk();
            let dir = disk.dir("existing-sub");
            let _ = dir.subdir(existing_subdir).unwrap();
            dir.sync().unwrap();
            for requested in [1u32, 4] {
                match DirStorage::new(dir.clone()).check_routing(requested, None) {
                    Err(StoreError::Corrupt(why)) => {
                        assert!(why.contains("partitions"), "{why}");
                        assert!(why.contains(existing_subdir), "{why}");
                    }
                    other => panic!(
                        "{existing_subdir} (requested {requested}): expected Corrupt, got {other:?}"
                    ),
                }
                assert!(!dir.exists(PARTITIONS).unwrap());
            }
        }

        for existing_file in [RUNS_FILE, RUNS_TMP] {
            let disk = sim_disk();
            let dir = disk.dir("existing-file");
            write_file(&*dir, existing_file, b"present");
            match DirStorage::new(dir.clone()).check_routing(2, None) {
                Err(StoreError::Corrupt(why)) => {
                    assert!(why.contains("partitions"), "{why}");
                    assert!(why.contains(existing_file), "{why}");
                }
                other => panic!("{existing_file}: expected Corrupt, got {other:?}"),
            }
            assert!(!dir.exists(PARTITIONS).unwrap());
        }
    }
}
