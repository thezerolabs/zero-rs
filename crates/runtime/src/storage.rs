//! Where a runtime keeps what must survive.

use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_io::{Dir, DirLock, Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_store::FileSnapshotStore;
use zr_wal::{LogSecret, Wal, WalConfig};

use crate::error::RuntimeError;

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
    /// `root`, its files asked to write past the page cache, once
    /// [`Storage::write_direct`] has found that they can. The logs are
    /// opened from it; the snapshots, from `root`.
    direct_root: Option<Arc<dyn Dir>>,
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
}

const PARTITIONS: &str = "partitions";
const PARTITIONS_TMP: &str = "partitions.tmp";
/// The file whose lock a runtime holds while its threads run.
const LOCK: &str = "lock";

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
            direct_root: None,
            segment_size: WalConfig::default().segment_size,
            keep_snapshots: zr_store::DEFAULT_KEEP,
            allow_not_local: false,
            not_local: None,
        }
    }

    /// Storage in a directory of the operating system, created if it is not
    /// there, with the directories above it that are missing. Each
    /// directory made is on the disk before this returns: the one it was
    /// made in is synced.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<DirStorage> {
        DirStorage::open_with(path, StdOptions::default())
    }

    /// Storage in a directory of the operating system, with options.
    pub fn open_with(path: impl AsRef<Path>, options: StdOptions) -> std::io::Result<DirStorage> {
        let path = path.as_ref();
        let above = parents_of_missing(path);
        let root = StdDir::open(path, options)?;
        // Only the sync is wanted of these, so they are opened with nothing
        // that costs anything to set up.
        let plain = StdOptions {
            uring: false,
            shared_full_flush: false,
            ..options
        };
        for parent in above {
            StdDir::open(parent, plain)?.sync()?;
        }
        Ok(DirStorage::new(root))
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

    /// Sets whether the runtime may start where the storage's directory is
    /// on a file system whose locks may not keep out a runtime on another
    /// machine. The field of the same name says the risk: read it first.
    pub fn allow_not_local(mut self, allow: bool) -> DirStorage {
        self.allow_not_local = allow;
        self
    }

    /// The directory of a partition, made if it is not there. The storage's
    /// own directory is synced once it is, so that a crash does not take the
    /// partition's directory and all that is in it.
    pub fn partition_dir(&self, partition: PartitionId) -> std::io::Result<Arc<dyn Dir>> {
        made_in(&*self.root, &format!("p{partition:04}"))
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

/// The directories to sync once `path` has been made with every directory
/// above it that is missing: for each directory that is not there, the one
/// it will be made in, from `path`'s upwards. It ends at the first directory
/// that is there. A relative path that is missing from its first name on
/// ends at the current directory.
fn parents_of_missing(path: &Path) -> Vec<PathBuf> {
    let mut parents = Vec::new();
    let mut at = path;
    while !at.as_os_str().is_empty() && !at.exists() {
        let Some(parent) = at.parent() else {
            break;
        };
        parents.push(if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        });
        at = parent;
    }
    parents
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
        let root = self.direct_root.as_ref().unwrap_or(&self.root);
        let dir =
            made_in(&**root, &format!("p{partition:04}")).and_then(|dir| made_in(&*dir, "log"));
        let dir = dir.map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        // Damage in the segment before the last is kept, for the start to
        // weigh against the snapshot it reads.
        let wal = Wal::open_deferring(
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

    /// Tries a direct write in the storage's directory ([`Dir::direct`]);
    /// where it works, the logs are opened from the directory as it gives
    /// it back.
    fn write_direct(&mut self) -> Result<(), String> {
        let direct = self.root.direct().map_err(|e| e.to_string())?;
        self.direct_root = Some(direct);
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
    use super::*;
    use zr_io::SyncMode;

    /// A directory of the operating system for one test, not made yet.
    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("zr-storage-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn the_directories_to_sync_are_those_above_each_directory_that_is_not_there() {
        let base = temp_dir("above");
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("a").join("b").join("c");
        assert_eq!(
            parents_of_missing(&root),
            vec![base.join("a").join("b"), base.join("a"), base.clone()],
            "from the root's upwards, ending at the first that is there"
        );
        assert_eq!(
            parents_of_missing(&base),
            Vec::<PathBuf>::new(),
            "a directory that is there needs none"
        );
        // A relative path with nothing of it there ends at the current
        // directory.
        let missing = format!("zr-storage-none-{}", std::process::id());
        assert_eq!(
            parents_of_missing(&Path::new(&missing).join("x")),
            vec![PathBuf::from(&missing), PathBuf::from(".")]
        );
        std::fs::remove_dir_all(&base).unwrap();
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
        assert!(root.is_dir());
        assert_eq!(parents_of_missing(&root), Vec::<PathBuf>::new());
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
}
