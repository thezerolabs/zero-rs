//! Where a runtime keeps what must survive.

use std::hash::{BuildHasher, RandomState};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_io::{Dir, Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_store::FileSnapshotStore;
use zr_wal::{LogSecret, Wal, WalConfig};

use crate::error::RuntimeError;

/// Gives each partition its log and its snapshot store.
///
/// The runtime ships [`DirStorage`]. Implement this to put partitions
/// somewhere else.
pub trait Storage: Send + 'static {
    /// Checks that this storage was made for `partitions` partitions, and
    /// records the number if the storage is new.
    ///
    /// A key belongs to a partition by a hash of the key and the number of
    /// partitions, so opening existing data with a different number would
    /// send keys to partitions that do not have their history.
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError>;

    /// Opens the log of a partition.
    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError>;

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
}

/// Where a partition keeps what it holds as a replica of a group
/// ([`Storage::replica`]).
pub struct ReplicaDirs {
    /// The directory of its log: a file per batch.
    pub log: Arc<dyn Dir>,
    /// The directory of its superblock. Not the log's: the log's files are
    /// listed as batches.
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
    /// The size of each log segment in bytes. A batch has to fit in one.
    pub segment_size: u64,
    /// How many snapshots are kept for each partition.
    pub keep_snapshots: usize,
}

const PARTITIONS: &str = "partitions";
const PARTITIONS_TMP: &str = "partitions.tmp";

/// A secret for a log this storage creates: 64 bits that no client can
/// learn or guess. They come from the operating system's source of
/// randomness by way of the keys the standard library draws from it for its
/// hash maps: what a keyed hash makes of the time under keys nobody else
/// holds. A log that exists keeps the secret it has, so drawing one at every
/// open costs nothing (DX11318).
fn fresh_secret() -> LogSecret {
    LogSecret::new(RandomState::new().hash_one(SystemTime::now()))
}

impl DirStorage {
    /// Storage in `root`.
    pub fn new(root: Arc<dyn Dir>) -> DirStorage {
        DirStorage {
            root,
            segment_size: WalConfig::default().segment_size,
            keep_snapshots: zr_store::DEFAULT_KEEP,
        }
    }

    /// Storage in a directory of the operating system, created if it is not
    /// there.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<DirStorage> {
        DirStorage::open_with(path, StdOptions::default())
    }

    /// Storage in a directory of the operating system, with options.
    pub fn open_with(path: impl AsRef<Path>, options: StdOptions) -> std::io::Result<DirStorage> {
        Ok(DirStorage::new(StdDir::open(path, options)?))
    }

    /// Storage in memory that is gone when the process ends. For tests and
    /// for trying things out.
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

    /// The directory of a partition.
    pub fn partition_dir(&self, partition: PartitionId) -> std::io::Result<Arc<dyn Dir>> {
        self.root.subdir(&format!("p{partition:04}"))
    }
}

impl Storage for DirStorage {
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        if self.root.exists(PARTITIONS)? {
            let file = self.root.open(PARTITIONS)?;
            let mut buf = [0u8; 32];
            let n = file.read_at(0, &mut buf)?;
            let text = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
            let found: u32 = text.parse().map_err(|_| {
                StoreError::Corrupt("the file that records the number of partitions".to_string())
            })?;
            if found != partitions {
                return Err(StoreError::Invalid(format!(
                    "this storage was made for {found} partitions and cannot be opened with {partitions}"
                )));
            }
            return Ok(());
        }
        if self.root.exists(PARTITIONS_TMP)? {
            self.root.remove(PARTITIONS_TMP)?;
        }
        let mut file = self.root.create(PARTITIONS_TMP)?;
        file.write_at(0, format!("{partitions}\n").as_bytes())?;
        file.sync()?;
        drop(file);
        self.root.rename(PARTITIONS_TMP, PARTITIONS)?;
        self.root.sync()?;
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| dir.subdir("log"));
        let dir = dir.map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        let wal = Wal::open_with_secret(
            dir,
            WalConfig {
                segment_size: self.segment_size,
            },
            fresh_secret(),
        )
        .map_err(|e| RuntimeError::Log {
            partition,
            error: e,
        })?;
        Ok(Box::new(wal))
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| dir.subdir("snap"));
        let dir = dir.map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        let store = FileSnapshotStore::open(dir, self.keep_snapshots)?;
        Ok(Some(Box::new(store)))
    }

    /// The partition's directory gets one called `replica`, holding
    /// `batches`, `meta` and `snap`.
    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        let io = |e| RuntimeError::Storage(StoreError::Io(e));
        let dir = self
            .partition_dir(partition)
            .and_then(|dir| dir.subdir("replica"))
            .map_err(io)?;
        let log = dir.subdir("batches").map_err(io)?;
        let meta = dir.subdir("meta").map_err(io)?;
        let snap = dir.subdir("snap").map_err(io)?;
        Ok(ReplicaDirs {
            log,
            meta,
            snapshots: Some(snap),
            keep_snapshots: self.keep_snapshots,
        })
    }
}
