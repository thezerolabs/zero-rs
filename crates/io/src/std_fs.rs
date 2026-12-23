//! Files of the operating system.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, Thread};
use std::time::Duration;

use crate::direct_read::DirectReader;
use crate::flush::FlushCoordinator;
use crate::fs::{Dir, File, IoBuf, Pending, Ready, check_name, check_read_ranges, read_whole};
use crate::thread::CoreSet;

/// How hard a sync pushes data towards the medium.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum SyncMode {
    /// Ask the device to flush its own cache too: `fdatasync` on Linux and
    /// `F_FULLFSYNC` on macOS. This is the only mode that survives power
    /// loss, and it is the default.
    #[default]
    Full,
    /// Hand the data to the device without asking it to flush its cache. The
    /// same as `Full` on Linux; much faster and weaker on macOS. For tests
    /// and development.
    Os,
}

/// How a file's io_uring is set up for the one thread that uses it (Linux).
///
/// Each level asks the kernel for more than the one below it. A kernel that
/// does not know what a level asks for refuses it, and the ring is made with
/// the level below, and so on down to [`RingSetup::Plain`] (D405).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum RingSetup {
    /// Nothing asked for: the kernel interrupts the thread to finish the
    /// work of each completion.
    Plain,
    /// The kernel leaves the work of finishing completions until the thread
    /// next enters it, instead of interrupting it, and flags that there is
    /// some (`COOP_TASKRUN`, `TASKRUN_FLAG`; Linux 5.19).
    Cooperative,
    /// As [`RingSetup::Cooperative`], and the kernel is told that one
    /// thread alone uses the ring (`SINGLE_ISSUER`; Linux 6.0).
    SingleIssuer,
    /// As [`RingSetup::SingleIssuer`], and the work of finishing completions
    /// waits until the thread asks for completions (`DEFER_TASKRUN`;
    /// Linux 6.1). The default.
    #[default]
    Deferred,
}

impl RingSetup {
    /// The level below this one.
    #[cfg(target_os = "linux")]
    pub(crate) fn lower(self) -> Option<RingSetup> {
        match self {
            RingSetup::Plain => None,
            RingSetup::Cooperative => Some(RingSetup::Plain),
            RingSetup::SingleIssuer => Some(RingSetup::Cooperative),
            RingSetup::Deferred => Some(RingSetup::SingleIssuer),
        }
    }
}

/// Options for [`StdDir`].
#[derive(Copy, Clone, Debug)]
pub struct StdOptions {
    /// How hard a sync pushes.
    pub sync: SyncMode,
    /// Use io_uring for asynchronous write-and-sync where the kernel allows
    /// it. Ignored outside Linux. When io_uring is unavailable, a helper
    /// thread per file does the work instead.
    pub uring: bool,
    /// How each file's io_uring is set up: as this asks, or with the most
    /// below it that the kernel takes. Ignored without io_uring.
    pub ring: RingSetup,
    /// Write past the page cache where the file system says how (Linux,
    /// with io_uring; ignored otherwise). Each asynchronous write whose
    /// offset and length are on the alignment the file system reports goes
    /// to the device directly and is its own sync, and a log pads its
    /// batches to that alignment. Where the file system reports none, as
    /// tmpfs does, files write through the page cache as they do without
    /// this (D404). Off by default.
    pub direct_io: bool,
    /// Share full flushes between the asynchronous write-and-syncs of the
    /// files of this directory, and of the directories made from it, that
    /// are on one device (macOS, with [`SyncMode::Full`]; ignored
    /// otherwise). Each writes, syncs its own file with a plain `fsync`, and
    /// waits for a full flush (`F_FULLFSYNC`) that began after that, which
    /// the first of them to find none on its way makes for everyone
    /// waiting. Before it begins the flush, that one waits a little, a
    /// quarter of the time a flush takes at most, for the write-and-syncs
    /// still writing or syncing, and for those the last flush served to come
    /// back with their next write, so that one flush serves them all
    /// (D413). A flush that fails fails every write-and-sync it was made
    /// for, and every one that was on its way while it was made; so does a
    /// full sync of one of the files that fails (D407). Off by default.
    pub shared_full_flush: bool,
    /// How many asynchronous write-and-syncs each file can have in flight
    /// at once, 1 to [`MAX_WRITES_IN_FLIGHT`] ([`File::writes_in_flight`]);
    /// [`StdDir::open`] refuses anything else. Only files on io_uring carry
    /// more than 1: each opens itself again by its name, through a
    /// descriptor of its directory, once for each write in flight past the
    /// first, at its first asynchronous write, and writes and syncs each
    /// through a description of its own. A file that cannot carries 1, and
    /// is counted ([`StdStats::in_flight_refused`]). Without io_uring each
    /// carries 1: the directory's helper thread runs a file's writes and
    /// syncs one after another. [`Dir::writes_in_flight`] tries it first,
    /// and says why not. 1 by default.
    ///
    /// [`MAX_WRITES_IN_FLIGHT`]: crate::MAX_WRITES_IN_FLIGHT
    pub writes_in_flight: usize,
}

impl Default for StdOptions {
    fn default() -> StdOptions {
        StdOptions {
            sync: SyncMode::Full,
            uring: true,
            ring: RingSetup::default(),
            direct_io: false,
            shared_full_flush: false,
            writes_in_flight: 1,
        }
    }
}

/// Fails unless `k` is a number of writes in flight a file can carry.
fn check_writes_in_flight(k: usize) -> io::Result<()> {
    if (1..=crate::MAX_WRITES_IN_FLIGHT).contains(&k) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "writes_in_flight is {k}; a file carries 1 to {} writes in flight",
            crate::MAX_WRITES_IN_FLIGHT
        ),
    ))
}

/// What holds back the next directory sync this thread begins, in the
/// tests: the sync starts once the other end of the socket is given a
/// byte, so a test sees it still on its way when `Dir::begin_sync`
/// returns, whatever the machine's speed.
#[cfg(test)]
pub(crate) type DirSyncGate = Arc<std::os::unix::net::UnixStream>;

#[cfg(test)]
thread_local! {
    static DIR_SYNC_GATE: std::cell::RefCell<Option<DirSyncGate>> =
        const { std::cell::RefCell::new(None) };
}

/// Holds back the next directory sync this thread begins behind `gate`.
#[cfg(test)]
pub(crate) fn gate_next_dir_sync(gate: DirSyncGate) {
    DIR_SYNC_GATE.with(|next| *next.borrow_mut() = Some(gate));
}

/// The gate set for the next directory sync this thread begins, if any.
#[cfg(test)]
pub(crate) fn take_dir_sync_gate() -> Option<DirSyncGate> {
    DIR_SYNC_GATE.with(|next| next.borrow_mut().take())
}

thread_local! {
    /// Where the kernel's threads that work for this thread's rings are
    /// kept, if anywhere ([`keep_ring_workers_on`]).
    static RING_WORKERS: Cell<Option<CoreSet>> = const { Cell::new(None) };
    /// What this thread's rings entered again ([`resubmits`]).
    static RESUBMITS: Cell<Resubmits> = const {
        Cell::new(Resubmits {
            count: 0,
            paused: Duration::ZERO,
        })
    };
}

/// The submissions that the io_uring rings of a thread entered again after
/// the kernel refused them whole, for want of memory (`EAGAIN`) or of room
/// for completions (`EBUSY`), since the thread started ([`resubmits`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Resubmits {
    /// The submissions entered again.
    pub count: u64,
    /// The time the thread paused before them, in all: only a refusal for
    /// want of memory is paused for.
    pub paused: Duration,
}

/// What the io_uring rings of the calling thread entered again, since the
/// thread started. A ring is used by the thread that made it, so a thread
/// that writes a log alone sees what its log's rings did. Always none
/// elsewhere than on Linux, and for files not written through io_uring.
pub fn resubmits() -> Resubmits {
    RESUBMITS.get()
}

/// Counts a submission the calling thread's ring enters again, after
/// pausing `paused` for it.
#[cfg(target_os = "linux")]
pub(crate) fn note_resubmit(paused: Duration) {
    let Resubmits {
        count,
        paused: before,
    } = RESUBMITS.get();
    RESUBMITS.set(Resubmits {
        count: count + 1,
        paused: before.saturating_add(paused),
    });
}

/// Keeps the kernel's threads that work for the io_uring rings the calling
/// thread makes from now on on `cores` (Linux). They run each data sync of
/// a ring, and the write linked before it. Left alone, they may run where
/// the thread may: a thread pinned to a processor it never leaves makes them
/// wait for it. With `None`, or an empty set, they are left alone.
///
/// Each ring asks the kernel once, as it is made, and counts in
/// [`StdStats::ring_workers_kept`], or in [`StdStats::ring_workers_refused`]
/// where the kernel refuses; nothing is asked for a write. Elsewhere than on
/// Linux, and for files not written through io_uring, it does nothing.
pub fn keep_ring_workers_on(cores: Option<CoreSet>) {
    RING_WORKERS.with(|kept| kept.set(cores.filter(|cores| !cores.is_empty())));
}

/// Where the calling thread asked its rings' kernel threads to be kept.
#[cfg(target_os = "linux")]
pub(crate) fn ring_workers_kept_on() -> Option<CoreSet> {
    RING_WORKERS.with(Cell::get)
}

/// What the files of a directory, and of the directories made from it, have
/// done so far ([`StdDir::stats`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StdStats {
    /// Asynchronous writes that went past the page cache, each its own sync.
    pub direct_writes: u64,
    /// Of `direct_writes`, those made from a copy of the buffer, in memory
    /// of the file's own on the alignment such a write needs.
    pub direct_staged: u64,
    /// Bytes of padding in the asynchronous writes, through io_uring or the
    /// helper thread, as the writers said: a log pads its batches to its
    /// files' write unit ([`File::write_unit`](crate::File::write_unit)),
    /// whether the writes go past the page cache or through it.
    pub padding_bytes: u64,
    /// Asynchronous writes through io_uring as a write with a sync after it.
    pub paired_writes: u64,
    /// Asynchronous writes made by a helper thread.
    pub thread_writes: u64,
    /// The io_uring instances made, by what they got, indexed by
    /// [`RingSetup`] as a number: `rings[RingSetup::Deferred as usize]`.
    pub rings: [u64; 4],
    /// Files asked to write past the page cache whose file system says
    /// nothing of how, and that write through it instead.
    pub direct_refused: u64,
    /// Reads past the page cache ([`File::read_direct`]).
    pub direct_reads: u64,
    /// Of `direct_reads`, those off the alignment of such a read, made by
    /// reading the blocks around them into memory of the file's own and
    /// copying out what was asked.
    pub direct_reads_staged: u64,
    /// Full flushes made for asynchronous write-and-syncs that share them
    /// ([`StdOptions::shared_full_flush`]).
    pub shared_flushes: u64,
    /// Asynchronous write-and-syncs that waited for a shared full flush.
    /// Over `shared_flushes`, how many each flush served.
    pub shared_flush_waits: u64,
    /// Shared full flushes whose maker first waited for other
    /// write-and-syncs: those still writing or syncing, and those the last
    /// flush served, to come back with their next write (D413).
    pub shared_flush_gathers: u64,
    /// Of `shared_flush_gathers`, those begun when the wait ran out, before
    /// everyone it waited for had come.
    pub shared_flush_gather_timeouts: u64,
    /// The io_uring instances whose kernel threads were kept where their
    /// thread asked ([`keep_ring_workers_on`]).
    pub ring_workers_kept: u64,
    /// The io_uring instances whose kernel refused to keep their threads
    /// where their thread asked: those run where the thread may.
    pub ring_workers_refused: u64,
    /// The most asynchronous write-and-syncs through io_uring that one file
    /// had in flight at once, counted as each began
    /// ([`File::writes_in_flight`]).
    pub most_writes_in_flight: u64,
    /// Files asked to carry more than one asynchronous write-and-sync at
    /// once ([`StdOptions::writes_in_flight`]) that carry one: opened again
    /// by their name, at their first asynchronous write, they were not
    /// there, or another file was.
    pub in_flight_refused: u64,
    /// Directory syncs begun away from the calling thread through an
    /// io_uring of their own ([`Dir::begin_sync`]).
    pub ring_dir_syncs: u64,
    /// Directory syncs begun away from the calling thread on the
    /// directory's helper thread ([`Dir::begin_sync`]).
    pub thread_dir_syncs: u64,
    /// Multi-range read calls submitted in a batch through io_uring.
    pub ring_read_batches: u64,
    /// Individual byte ranges submitted inside batched io_uring read calls.
    pub ring_read_ranges: u64,
}

/// The counts behind [`StdStats`], shared by a directory, the directories
/// made from it and their files.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) direct_writes: AtomicU64,
    pub(crate) direct_staged: AtomicU64,
    pub(crate) padding_bytes: AtomicU64,
    pub(crate) paired_writes: AtomicU64,
    pub(crate) thread_writes: AtomicU64,
    pub(crate) rings: [AtomicU64; 4],
    pub(crate) direct_refused: AtomicU64,
    pub(crate) direct_reads: AtomicU64,
    pub(crate) direct_reads_staged: AtomicU64,
    pub(crate) shared_flushes: AtomicU64,
    pub(crate) shared_flush_waits: AtomicU64,
    pub(crate) shared_flush_gathers: AtomicU64,
    pub(crate) shared_flush_gather_timeouts: AtomicU64,
    pub(crate) ring_workers_kept: AtomicU64,
    pub(crate) ring_workers_refused: AtomicU64,
    pub(crate) most_writes_in_flight: AtomicU64,
    pub(crate) in_flight_refused: AtomicU64,
    pub(crate) ring_dir_syncs: AtomicU64,
    pub(crate) thread_dir_syncs: AtomicU64,
    pub(crate) ring_read_batches: AtomicU64,
    pub(crate) ring_read_ranges: AtomicU64,
}

impl Counters {
    pub(crate) fn snapshot(&self) -> StdStats {
        StdStats {
            direct_writes: self.direct_writes.load(Relaxed),
            direct_staged: self.direct_staged.load(Relaxed),
            padding_bytes: self.padding_bytes.load(Relaxed),
            paired_writes: self.paired_writes.load(Relaxed),
            thread_writes: self.thread_writes.load(Relaxed),
            rings: std::array::from_fn(|i| self.rings[i].load(Relaxed)),
            direct_refused: self.direct_refused.load(Relaxed),
            direct_reads: self.direct_reads.load(Relaxed),
            direct_reads_staged: self.direct_reads_staged.load(Relaxed),
            shared_flushes: self.shared_flushes.load(Relaxed),
            shared_flush_waits: self.shared_flush_waits.load(Relaxed),
            shared_flush_gathers: self.shared_flush_gathers.load(Relaxed),
            shared_flush_gather_timeouts: self.shared_flush_gather_timeouts.load(Relaxed),
            ring_workers_kept: self.ring_workers_kept.load(Relaxed),
            ring_workers_refused: self.ring_workers_refused.load(Relaxed),
            most_writes_in_flight: self.most_writes_in_flight.load(Relaxed),
            in_flight_refused: self.in_flight_refused.load(Relaxed),
            ring_dir_syncs: self.ring_dir_syncs.load(Relaxed),
            thread_dir_syncs: self.thread_dir_syncs.load(Relaxed),
            ring_read_batches: self.ring_read_batches.load(Relaxed),
            ring_read_ranges: self.ring_read_ranges.load(Relaxed),
        }
    }
}

/// The full flushes shared by the write-and-syncs of the files of one
/// device (D407).
#[derive(Debug)]
pub(crate) struct DeviceFlush {
    /// The device, as `stat` names it.
    dev: u64,
    coordinator: FlushCoordinator,
    /// Flushes still to be made to fail, without being made.
    #[cfg(test)]
    fail_next: std::sync::atomic::AtomicU32,
    /// How long each flush is made to take at least, in milliseconds.
    #[cfg(test)]
    slow_ms: AtomicU64,
}

impl DeviceFlush {
    /// The shared flushes of the device that holds `path`.
    fn of(path: &Path) -> io::Result<Arc<DeviceFlush>> {
        Ok(Arc::new(DeviceFlush {
            dev: fs::metadata(path)?.dev(),
            coordinator: FlushCoordinator::default(),
            #[cfg(test)]
            fail_next: Default::default(),
            #[cfg(test)]
            slow_ms: AtomicU64::new(0),
        }))
    }

    /// Makes a full flush of the device through `file`.
    fn full_flush(&self, file: &fs::File) -> io::Result<()> {
        #[cfg(test)]
        {
            std::thread::sleep(Duration::from_millis(self.slow_ms.load(Relaxed)));
            if self
                .fail_next
                .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::Error::other("an injected full flush failure"));
            }
        }
        sync_file(file, SyncMode::Full)
    }
}

/// Whether the files of a directory opened with `opts` share their full
/// flushes. Only macOS has a full flush apart from a sync; this crate's own
/// tests take the option elsewhere too, so that the path runs on Linux,
/// where a full flush is an `fdatasync`.
fn shares_full_flushes(opts: &StdOptions) -> bool {
    (cfg!(target_os = "macos") || cfg!(test))
        && opts.shared_full_flush
        && opts.sync == SyncMode::Full
}

/// A directory of the operating system.
#[derive(Debug)]
pub struct StdDir {
    path: PathBuf,
    opts: StdOptions,
    uring: bool,
    counters: Arc<Counters>,
    /// The full flushes its files share with the others of their device,
    /// when they do.
    flush: Option<Arc<DeviceFlush>>,
    /// The thread that prepares files, started by the first prepare and
    /// ended when the directory is dropped (D202).
    preparer: Mutex<Option<Preparer>>,
    /// The thread that does its files' asynchronous write-and-syncs where
    /// io_uring is not used.
    syncer: Arc<Syncer>,
    /// The write unit of its files but for their direct writes: 4 KiB, the
    /// page size and the device's physical block, the largest (D501).
    unit: usize,
    /// The directory, open as one, through which its files that carry more
    /// than one write in flight open themselves again by their names: made
    /// at the first such file, `None` inside if it could not be.
    #[cfg(target_os = "linux")]
    dir_fd: std::sync::OnceLock<Option<Arc<fs::File>>>,
}

/// The thread that prepares a directory's files, one after another.
#[derive(Debug)]
struct Preparer {
    jobs: mpsc::Sender<PrepareJob>,
    thread: JoinHandle<()>,
}

/// Work handed to the directory's preparing thread.
enum PrepareTask {
    Zero { path: PathBuf, len: u64 },
    Rename { from: PathBuf, to: PathBuf },
}

/// A file task to run off the caller's thread, and where its outcome goes.
struct PrepareJob {
    task: PrepareTask,
    done: mpsc::Sender<io::Result<()>>,
}

/// Syncs, from `path` upwards, the directory each level of it is a name in,
/// while the level holds nothing but directories; see [`StdDir::open`].
fn sync_levels_without_a_file(
    path: &Path,
    mut sync: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut level = path;
    let mut looked_at = None;
    while let Some(above) = directory_above(level) {
        let holds = match holds_more_than_directories(level, looked_at) {
            Ok(holds) => holds,
            // Only the path's own listing failing fails the opening; a level
            // above it that cannot be read counts as holding something.
            Err(e) if level == path => return Err(e),
            Err(_) => true,
        };
        if holds {
            break;
        }
        sync(above)?;
        looked_at = level.file_name();
        level = above;
    }
    Ok(())
}

/// The directory that `level` is a name in, as far as the path says: its
/// parent, or "." for a relative path of one name. None for the root, for
/// the current directory, and for a path that ends in "..".
fn directory_above(level: &Path) -> Option<&Path> {
    level.file_name()?;
    match level.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Some(Path::new(".")),
        parent => parent,
    }
}

/// Whether `dir`, or a directory below it however deep, holds anything but
/// directories (a file, a link, anything else). The directory named `skip`
/// in `dir` is the level the walk comes from, whose subtree was looked at
/// already: its kind is looked at, its subtree not read again. The names
/// of a directory are all looked at before any directory
/// below it is read, so one that holds a file costs one read, ended at that
/// file. A directory below `dir` that cannot be read counts as holding
/// something; an error reading `dir` itself is returned.
fn holds_more_than_directories(dir: &Path, skip: Option<&std::ffi::OsStr>) -> io::Result<bool> {
    let mut below = Vec::new();
    if lists_more_than_directories(dir, skip, &mut below)? {
        return Ok(true);
    }
    while let Some(next) = below.pop() {
        if lists_more_than_directories(&next, None, &mut below).unwrap_or(true) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the names in `dir` include anything but a directory, links not
/// followed; the directories among them go on `below`, but for `skip`. A
/// name whose kind cannot be told counts as something else.
fn lists_more_than_directories(
    dir: &Path,
    skip: Option<&std::ffi::OsStr>,
    below: &mut Vec<PathBuf>,
) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => {
                if skip != Some(entry.file_name().as_os_str()) {
                    below.push(entry.path());
                }
            }
            _ => return Ok(true),
        }
    }
    Ok(false)
}

/// Creates `path` and any missing parent directories with owner-only mode
/// `0o700` on Unix.
#[cfg(unix)]
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

impl StdDir {
    /// Opens `path` as a directory, creating it and its parents if needed.
    ///
    /// A directory is on the disk only once the directory it is a name in
    /// has been synced: until then a crash of the machine can take it, and
    /// every file in it with it, however well those were synced. So once
    /// the path is there, this goes up from it level by level: while a
    /// level holds nothing but directories, however deep (it is empty, or
    /// the directories in it hold no file), it syncs the directory the
    /// level is in and goes on to that one. It stops at the first level
    /// that holds anything else (a file, a link), at the root, and at the
    /// current directory of a relative path. A directory below a level that
    /// cannot be read counts as holding something. If the path itself
    /// cannot be read, or a sync fails, so does the opening; the
    /// directories made are left, and the next opening, finding them
    /// without a file, syncs them again.
    ///
    /// Why that is enough: a file comes into the directories of a path only
    /// after an opening of one of them has returned (into a directory made
    /// with [`Dir::subdir`], after the caller has synced the directory it
    /// was made in). When the first file below a level came, every level
    /// from that opening's path up to that one held no file, so the opening
    /// synced each of them in the directory it is in and went on above. A
    /// level that holds a file is therefore on the disk in the directory it
    /// is in, and so is every level above it, which holds the same file. A
    /// directory made by an opening whose process died before its syncs
    /// holds no file yet, so the next opening syncs it. Not covered: a file
    /// put in the directories by other means, which stops the walk at a
    /// level nothing may have synced; and a directory whose sync failed,
    /// since a later sync that succeeds says nothing of the change a failed
    /// one covered.
    ///
    /// What it costs, at an opening only: for a path that holds a file, the
    /// reads of its directories it takes to find one (one read, ended at
    /// the file, when the path holds one itself) and no sync; for a path
    /// that holds none (an opening before the first file, or after all were
    /// removed), a read of every directory below it and a sync for each
    /// level up to the first that holds a file, at every such opening.
    pub fn open(path: impl AsRef<Path>, opts: StdOptions) -> io::Result<Arc<StdDir>> {
        StdDir::open_syncing(path.as_ref(), opts, |dir| sync_dir(dir, opts.sync))
    }

    /// [`StdDir::open`], with `sync` for the syncs of the directories the
    /// levels of the path are in.
    fn open_syncing(
        path: &Path,
        opts: StdOptions,
        sync: impl FnMut(&Path) -> io::Result<()>,
    ) -> io::Result<Arc<StdDir>> {
        check_writes_in_flight(opts.writes_in_flight)?;
        let path = path.to_path_buf();
        create_private_dir_all(&path)?;
        sync_levels_without_a_file(&path, sync)?;
        let uring = opts.uring && uring_available();
        let flush = match shares_full_flushes(&opts) {
            true => Some(DeviceFlush::of(&path)?),
            false => None,
        };
        let unit = crate::unit::unit_of_dir(&path);
        Ok(Arc::new(StdDir::new(
            path,
            opts,
            uring,
            Arc::default(),
            flush,
            unit,
        )))
    }

    fn new(
        path: PathBuf,
        opts: StdOptions,
        uring: bool,
        counters: Arc<Counters>,
        flush: Option<Arc<DeviceFlush>>,
        unit: usize,
    ) -> StdDir {
        StdDir {
            path,
            opts,
            uring,
            counters,
            flush,
            preparer: Mutex::new(None),
            syncer: Arc::default(),
            unit,
            #[cfg(target_os = "linux")]
            dir_fd: std::sync::OnceLock::new(),
        }
    }

    /// The directory `name` in this one, created if needed. Its files share
    /// full flushes with this directory's if they are on the same device.
    fn child(&self, name: &str) -> io::Result<StdDir> {
        check_name(name)?;
        let path = self.path.join(name);
        create_private_dir_all(&path)?;
        let flush = match &self.flush {
            Some(shared) if fs::metadata(&path)?.dev() == shared.dev => Some(shared.clone()),
            Some(_) => Some(DeviceFlush::of(&path)?),
            None => None,
        };
        // Another file system may be mounted on it.
        let unit = crate::unit::unit_of_dir(&path);
        Ok(StdDir::new(
            path,
            self.opts,
            self.uring,
            self.counters.clone(),
            flush,
            unit,
        ))
    }

    /// Hands `job` to the preparing thread, starting one if there is none or
    /// if the last one is gone.
    fn submit(&self, job: PrepareJob) -> io::Result<()> {
        let mut slot = self
            .preparer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let job = match slot.as_ref() {
            Some(preparer) => match preparer.jobs.send(job) {
                Ok(()) => return Ok(()),
                Err(mpsc::SendError(job)) => job,
            },
            None => job,
        };
        if let Some(gone) = slot.take() {
            let _ = gone.thread.join();
        }
        let (jobs, queue) = mpsc::channel::<PrepareJob>();
        let dir = self.path.clone();
        let mode = self.opts.sync;
        let flush = self.flush.clone();
        // Kept where the starting thread keeps the threads it starts, off
        // the processors partitions are pinned to.
        let thread = crate::thread::spawn("zr-prepare", None, move || {
            for job in queue {
                let outcome = match job.task {
                    PrepareTask::Zero { path, len } => {
                        prepare(&path, &dir, len, mode, flush.as_deref())
                    }
                    PrepareTask::Rename { from, to } => fs::rename(&from, &to).and_then(|()| {
                        if let Err(e) = sync_dir(&dir, mode) {
                            let _ = fs::remove_file(&to);
                            return Err(e);
                        }
                        Ok(())
                    }),
                };
                let _ = job.done.send(outcome);
            }
        })?;
        let sent = jobs.send(job);
        *slot = Some(Preparer { jobs, thread });
        sent.map_err(|_| preparer_died())
    }

    /// The directory's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The most byte ranges accepted by one multi-range read call.
    pub const MAX_READ_RANGES: usize = crate::fs::MAX_READ_RANGES;

    /// Whether asynchronous writes on this directory's files go through
    /// io_uring.
    pub fn uses_uring(&self) -> bool {
        self.uring
    }

    /// What the files of this directory, and of every directory made from
    /// it with [`Dir::subdir`], have done so far.
    pub fn stats(&self) -> StdStats {
        self.counters.snapshot()
    }

    /// The file `file`, open at `path` as `name`, as this directory's
    /// options have it. Each can be read past the page cache where its file
    /// system says how ([`File::read_direct`]), whatever the options.
    fn wrap(&self, file: fs::File, path: PathBuf, name: &str) -> io::Result<Box<dyn File>> {
        let reader = DirectReader::new(path.clone(), self.unit);
        #[cfg(target_os = "linux")]
        if self.uring {
            let direct = self.opts.direct_io.then(|| path.clone());
            let mut uring = crate::uring::UringFile::new(
                file,
                self.opts.ring,
                direct,
                self.counters.clone(),
                self.unit,
            );
            uring.read_direct_with(reader);
            uring.set_direct_read_path(path);
            if self.opts.writes_in_flight > 1 {
                match self.reopen(name) {
                    Some(reopen) => uring.carry_with(reopen),
                    None => {
                        self.counters.in_flight_refused.fetch_add(1, Relaxed);
                    }
                }
            }
            return Ok(Box::new(uring));
        }
        let _ = (path, name);
        let mut plain = StdFile::new(
            file,
            self.opts.sync,
            self.counters.clone(),
            self.flush.clone(),
            self.syncer.clone(),
            self.unit,
        );
        plain.direct_read = Some(reader);
        Ok(Box::new(plain))
    }

    /// How the file `name` of this directory opens itself again for each
    /// write in flight past the first: through the directory's descriptor,
    /// opened at the first such file. `None` where it cannot be opened.
    #[cfg(target_os = "linux")]
    fn reopen(&self, name: &str) -> Option<crate::uring::Reopen> {
        let dir = self
            .dir_fd
            .get_or_init(|| crate::uring::open_dir(&self.path).ok().map(Arc::new))
            .clone()?;
        crate::uring::Reopen::new(dir, name, self.opts.writes_in_flight)
    }
}

#[cfg(target_os = "linux")]
fn uring_available() -> bool {
    crate::uring::available()
}

#[cfg(not(target_os = "linux"))]
fn uring_available() -> bool {
    false
}

/// Syncs a file as `mode` says. Where the device's full flushes are shared,
/// a full sync that fails fails, too, every write-and-sync waiting for a
/// shared flush or on its way to one: it flushes the drive's cache as a
/// shared flush does, and what they handed to the drive may have gone with
/// it (D407).
fn sync_sharing(file: &fs::File, mode: SyncMode, flush: Option<&DeviceFlush>) -> io::Result<()> {
    let result = sync_file(file, mode);
    if let (Err(e), Some(device)) = (&result, flush) {
        device.coordinator.fail(e);
    }
    result
}

/// Syncs a file's content according to `mode`.
pub(crate) fn sync_file(file: &fs::File, mode: SyncMode) -> io::Result<()> {
    match mode {
        SyncMode::Full => file.sync_data(),
        SyncMode::Os => os_sync(file),
    }
}

#[cfg(target_os = "macos")]
fn os_sync(file: &fs::File) -> io::Result<()> {
    // SAFETY: `fsync` takes a file descriptor, which is valid for as long as
    // `file` is borrowed, and touches no memory of ours.
    if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn os_sync(file: &fs::File) -> io::Result<()> {
    file.sync_data()
}

fn sync_dir(path: &Path, mode: SyncMode) -> io::Result<()> {
    sync_dir_file(&fs::File::open(path)?, mode)
}

/// Syncs the directory open as `dir` as `mode` says.
fn sync_dir_file(dir: &fs::File, mode: SyncMode) -> io::Result<()> {
    sync_dir_with_fallback(
        mode,
        || dir.sync_all(),
        || {
            // SAFETY: `fsync` takes a file descriptor, which is valid for as
            // long as `dir` is borrowed, and touches no memory of ours.
            if unsafe { libc::fsync(dir.as_raw_fd()) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        },
    )
}

/// Syncs a directory with the two syncs there are for it: `full`, which asks
/// the device to flush its cache too, and `plain`, which does not.
///
/// The plain sync stands in for the full one only where the system refuses a
/// full flush on a directory ([`refuses_full_flush`]). Any other error of
/// the full sync is the failure of the sync: it is returned, and the
/// directory is not synced again, because a sync made after one that failed
/// can succeed without the changes the failed one was for (D30, DX11702).
pub(crate) fn sync_dir_with_fallback(
    mode: SyncMode,
    full: impl FnOnce() -> io::Result<()>,
    plain: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if mode == SyncMode::Full {
        match full() {
            Ok(()) => return Ok(()),
            Err(e) if refuses_full_flush(&e) => {}
            Err(e) => return Err(e),
        }
    }
    plain()
}

/// Whether the error of a directory's full sync says that the system does
/// not make a full flush on a directory, and so made no attempt at one:
/// `EINVAL`, `ENOTSUP` or `ENOTTY`. Everything else, an error without a
/// number of the system's included, is a sync that failed.
fn refuses_full_flush(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOTSUP | libc::ENOTTY)
    )
}

impl Dir for StdDir {
    /// 4 KiB, the page size and the physical block of its device, the
    /// largest, found when the directory was opened. A file that writes
    /// past the page cache reports the same: one whose file system asks for
    /// direct writes aligned to more writes through the page cache instead.
    fn write_unit(&self) -> usize {
        self.unit
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(target_os = "linux")]
        if self.uring
            && let Some(results) =
                crate::uring::read_dir_ranges_batch(&self.path, ranges, &self.counters)
        {
            return Ok(results);
        }
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = check_name(name).and_then(|()| {
                let file = fs::OpenOptions::new()
                    .read(true)
                    .open(self.path.join(*name))?;
                read_whole(*offset, buf, |at, part| file.read_at(part, at))
            });
            out.push(res);
        }
        Ok(out)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(target_os = "linux")]
        if self.uring
            && let Some(results) = crate::uring::read_dir_direct_ranges_batch(
                &self.path,
                self.unit,
                ranges,
                &self.counters,
            )
        {
            return Ok(results);
        }
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = self
                .open(name)
                .and_then(|file| file.read_direct(*offset, buf));
            out.push(res);
        }
        Ok(out)
    }

    fn list(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Ok(name) = entry.file_name().into_string()
            {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        check_name(name)?;
        match fs::metadata(self.path.join(name)) {
            Ok(m) => Ok(m.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        let path = self.path.join(name);
        let file = fs::OpenOptions::new().read(true).write(true).open(&path)?;
        self.wrap(file, path, name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        let path = self.path.join(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        self.wrap(file, path, name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        check_name(name)?;
        fs::remove_file(self.path.join(name))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        fs::rename(self.path.join(from), self.path.join(to))
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        check_name(name)?;
        check_name(subdir)?;
        check_name(to)?;
        fs::hard_link(self.path.join(name), self.path.join(subdir).join(to))
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        check_name(subdir)?;
        check_name(from)?;
        check_name(to)?;
        fs::rename(self.path.join(subdir).join(from), self.path.join(to))
    }

    fn free_bytes(&self) -> Option<u64> {
        crate::system::free_bytes(&self.path).ok()
    }

    fn sync(&self) -> io::Result<()> {
        sync_dir(&self.path, self.opts.sync)
    }

    /// Syncs the directory away from the calling thread, as `sync` does:
    /// through an io_uring of its own, an fsync of the directory, where the
    /// directory's files use io_uring and a ring can be made; on the
    /// directory's helper thread otherwise, which unparks the thread that
    /// began the sync once it is done. Only opening the directory happens
    /// on the calling thread.
    fn begin_sync(&self) -> Box<dyn Pending> {
        let dir = match fs::File::open(&self.path) {
            Ok(dir) => dir,
            Err(e) => return Box::new(Ready(Some(Err(e)))),
        };
        #[cfg(target_os = "linux")]
        let dir = if self.uring {
            // A ring that cannot be made, or that takes nothing, started
            // nothing: the helper thread syncs instead.
            match crate::uring::DirSync::begin(dir) {
                Ok(sync) => {
                    self.counters.ring_dir_syncs.fetch_add(1, Relaxed);
                    return Box::new(sync);
                }
                Err(dir) => dir,
            }
        } else {
            dir
        };
        match self.begin_thread_sync(dir) {
            Ok(sync) => Box::new(sync),
            Err(e) => Box::new(Ready(Some(Err(e)))),
        }
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(self.child(name)?))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        check_name(name)?;
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_dir() => Ok(Some(Arc::new(self.child(name)?))),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        check_name(name)?;
        fs::remove_dir(self.path.join(name))
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Ok(name) = entry.file_name().into_string()
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        if let Err(e) = check_name(name) {
            return Box::new(Ready(Some(Err(e))));
        }
        let (done, outcome) = mpsc::channel();
        let job = PrepareJob {
            task: PrepareTask::Zero {
                path: self.path.join(name),
                len,
            },
            done,
        };
        match self.submit(job) {
            Ok(()) => Box::new(Preparing {
                outcome,
                early: None,
                told: false,
            }),
            Err(e) => Box::new(Ready(Some(Err(e)))),
        }
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
        if let Err(e) = check_name(from).and_then(|()| check_name(to)) {
            return Box::new(Ready(Some(Err(e))));
        }
        let (done, outcome) = mpsc::channel();
        let job = PrepareJob {
            task: PrepareTask::Rename {
                from: self.path.join(from),
                to: self.path.join(to),
            },
            done,
        };
        match self.submit(job) {
            Ok(()) => Box::new(Preparing {
                outcome,
                early: None,
                told: false,
            }),
            Err(e) => Box::new(Ready(Some(Err(e)))),
        }
    }

    fn shares_full_flushes(&self) -> bool {
        // The files of a directory on io_uring sync on the ring, each on
        // its own.
        self.flush.is_some() && !self.uring
    }

    /// The same directory, its files asked to write past the page cache,
    /// once a direct write to a file of its own has worked. It shares this
    /// one's counts. Its subdirectories are asked the same.
    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        if !self.uring {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "its files write past the page cache only through io_uring, which they do not \
                 use",
            ));
        }
        // Tried even where this directory's files are opened past the page
        // cache already: each falls back on its own where its file system
        // says nothing of how, and only the try says why.
        #[cfg(target_os = "linux")]
        crate::uring::try_direct(&self.path, self.unit)?;
        let opts = StdOptions {
            direct_io: true,
            ..self.opts
        };
        Ok(Arc::new(StdDir::new(
            self.path.clone(),
            opts,
            self.uring,
            self.counters.clone(),
            self.flush.clone(),
            self.unit,
        )))
    }

    /// The same directory, its files able to have `k` asynchronous
    /// write-and-syncs in flight at once ([`StdOptions::writes_in_flight`]),
    /// for more than 1 once a file of its own, opened again `k - 1` times
    /// by its name as such a file opens itself, has been written and synced
    /// through each description. It shares this one's counts and keeps its
    /// other options. Its subdirectories are asked the same.
    ///
    /// More than 1 is refused without io_uring: the directory's helper
    /// thread runs a file's writes and syncs one after another, and the
    /// syncs of two would share the file's description.
    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        check_writes_in_flight(k)?;
        if k > 1 && !self.uring {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "without io_uring, a file's writes and syncs run one after another on its \
                 directory's helper thread",
            ));
        }
        #[cfg(target_os = "linux")]
        if k > 1 {
            crate::uring::try_writes_in_flight(&self.path, k)?;
        }
        let opts = StdOptions {
            writes_in_flight: k,
            ..self.opts
        };
        Ok(Arc::new(StdDir::new(
            self.path.clone(),
            opts,
            self.uring,
            self.counters.clone(),
            self.flush.clone(),
            self.unit,
        )))
    }

    /// An exclusive `flock` of the file, whose open file description is
    /// its own: it conflicts with every other open of the file, this
    /// process's included, on Linux and on macOS. It is held while any
    /// handle of that description is open: one a child process got by
    /// `fork`, until the child closes it, execs or ends, so that the lock
    /// is let go only when no process can still write through it. The
    /// kernel lets it go when the last is closed, as when the process ends.
    ///
    /// In this process the lock is kept by a record of its own as well, by
    /// the directory's device and inode and the file's name, which is looked
    /// at before the file is opened: a second taker of this process is
    /// refused even where the file's lock would let it in, as on a file
    /// system that takes `flock` as a lock of the process (Linux's NFS) or
    /// with the file removed under the lock. Let go, the file is closed
    /// before the record is.
    ///
    /// A directory on a file system whose locks may not keep out a process
    /// on another machine, one of a network (NFS, SMB, 9p, Ceph, BeeGFS and
    /// the like), a virtual machine's shared folder (vboxsf) or one in user
    /// space (FUSE, which virtiofs reports), is refused with
    /// [`io::ErrorKind::Unsupported`], before the file is opened: such a
    /// lock may be kept only by this machine's kernel, or be lost and taken
    /// by another while the holder goes on writing.
    /// [`lock_anywhere`](Dir::lock_anywhere) takes it there all the same.
    ///
    /// The file system is told by its type, from a list of those to refuse:
    /// a type not on it is taken as local, on purpose, so that a local file
    /// system the list does not know (ZFS, bcachefs, one newer than the
    /// list) is never refused. A cluster file system whose locks hold
    /// across its machines (GFS2, OCFS2, GPFS) is not on it either.
    fn lock(&self, name: &str) -> io::Result<Option<crate::fs::DirLock>> {
        check_name(name)?;
        if let Some(kind) = crate::system::remote_file_system(&self.path)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "{} is on {kind}, whose locks may not keep out a process on another machine",
                    self.path.display()
                ),
            ));
        }
        self.flock(name)
    }

    /// The lock as [`lock`](Dir::lock) takes it, also on a file system
    /// `lock` refuses, whose type it then names. There it keeps out another
    /// taker of this process by this process's record, and one of another
    /// process of this machine only as far as that file system's lock does.
    fn lock_anywhere(
        &self,
        name: &str,
    ) -> io::Result<(Option<crate::fs::DirLock>, Option<String>)> {
        check_name(name)?;
        let kind = crate::system::remote_file_system(&self.path)?;
        Ok((self.flock(name)?, kind.map(str::to_string)))
    }
}

impl StdDir {
    /// Opens an existing regular file strictly read-only without following a
    /// final-component symbolic link.
    pub fn open_readonly_nofollow(path: impl AsRef<Path>) -> io::Result<fs::File> {
        let path = path.as_ref();
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }

    /// Opens an existing regular file strictly read-only, following symbolic
    /// links while never blocking on special files such as FIFOs.
    pub fn open_readonly_regular(path: impl AsRef<Path>) -> io::Result<fs::File> {
        let path = path.as_ref();
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }

    /// Opens an existing directory strictly read-only without following a
    /// final-component symbolic link.
    pub fn open_dir_nofollow(path: impl AsRef<Path>) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path.as_ref())
    }

    /// Whether the exclusive lock file `name` in `path` is currently held by
    /// this process or another. Never creates the file or directory, and probes
    /// with a shared lock so concurrent read-only checks do not contend with
    /// each other.
    pub fn is_locked(path: impl AsRef<Path>, name: &str) -> io::Result<bool> {
        check_name(name)?;
        let path = path.as_ref();
        let dir = fs::metadata(path)?;
        let place = (dir.dev(), dir.ino(), name.to_string());
        if matches!(held_locks().get(&place), Some(LockMode::Exclusive)) {
            return Ok(true);
        }
        let lock_path = path.join(name);
        let file = match Self::open_readonly_nofollow(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(fs::TryLockError::WouldBlock) => Ok(true),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }

    /// Acquires and holds a non-blocking shared lock on an existing lock file
    /// `name` in `path` without ever creating it.
    ///
    /// Returns `Ok(None)` when `name` does not exist, or
    /// [`io::ErrorKind::WouldBlock`] if an exclusive lock is held.
    pub fn try_lock_shared_existing(
        path: impl AsRef<Path>,
        name: &str,
    ) -> io::Result<Option<crate::fs::DirLock>> {
        check_name(name)?;
        let path = path.as_ref();
        let dir = fs::metadata(path)?;
        let place = (dir.dev(), dir.ino(), name.to_string());
        {
            let mut held = held_locks();
            match held.get_mut(&place) {
                Some(LockMode::Exclusive) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!("{} is locked by this process", path.join(name).display()),
                    ));
                }
                Some(LockMode::Shared(count)) => *count += 1,
                None => {
                    held.insert(place.clone(), LockMode::Shared(1));
                }
            }
        }
        let mut held = HeldLock {
            file: None,
            place,
            shared: true,
        };
        let lock_path = path.join(name);
        let file = match Self::open_readonly_nofollow(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        match file.try_lock_shared() {
            Ok(()) => {
                held.file = Some(file);
                Ok(Some(crate::fs::DirLock::new(Box::new(held))))
            }
            Err(fs::TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} is locked", lock_path.display()),
            )),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }

    /// The exclusive `flock` of the file `name`, created empty if it is not
    /// there, without waiting ([`Dir::lock`]), once this process's record of
    /// the locks it holds ([`HELD`]) has taken its place: a lock of this
    /// process is refused there before the file is opened.
    fn flock(&self, name: &str) -> io::Result<Option<crate::fs::DirLock>> {
        let dir = fs::metadata(&self.path)?;
        let place = (dir.dev(), dir.ino(), name.to_string());
        {
            let mut held = held_locks();
            if held.contains_key(&place) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{} is locked by this process",
                        self.path.join(name).display()
                    ),
                ));
            }
            held.insert(place.clone(), LockMode::Exclusive);
        }
        // Gives the place back as it drops, whatever ends the try: declared
        // before the file, so that it drops after the file is closed.
        let mut held = HeldLock {
            file: None,
            place,
            shared: false,
        };
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.path.join(name))?;
        match file.try_lock() {
            Ok(()) => {
                held.file = Some(file);
                Ok(Some(crate::fs::DirLock::new(Box::new(held))))
            }
            Err(fs::TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} is locked", self.path.join(name).display()),
            )),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }
}

enum LockMode {
    Exclusive,
    Shared(usize),
}

/// The places of the locks this process holds through [`StdDir::flock`] or
/// [`StdDir::try_lock_shared_existing`]: the device and inode of the directory
/// and the name of the file. A lock is kept out of this process by this record,
/// not only by the file's `flock`, which on some file systems keeps out no
/// other open of this process (Linux takes it on NFS as a lock of the process's
/// own, and drops that at any close of the file), and which a file removed
/// under it no longer guards.
static HELD: Mutex<BTreeMap<(u64, u64, String), LockMode>> = Mutex::new(BTreeMap::new());

/// The record of this process's locks: a panic of another holder of it
/// left it whole, since each change is one call.
fn held_locks() -> MutexGuard<'static, BTreeMap<(u64, u64, String), LockMode>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A lock [`StdDir::flock`] or [`StdDir::try_lock_shared_existing`] took, or is
/// taking: its file, and its place in [`HELD`], given back only once the file
/// is closed, so that the next taker of this process opens the file only then,
/// and no close of the file drops a lock of the next.
struct HeldLock {
    file: Option<fs::File>,
    place: (u64, u64, String),
    shared: bool,
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        drop(self.file.take());
        let mut held = held_locks();
        if self.shared {
            if let Some(LockMode::Shared(count)) = held.get_mut(&self.place) {
                if *count <= 1 {
                    held.remove(&self.place);
                } else {
                    *count -= 1;
                }
            }
        } else {
            held.remove(&self.place);
        }
    }
}

fn prepare(
    path: &Path,
    dir: &Path,
    len: u64,
    mode: SyncMode,
    flush: Option<&DeviceFlush>,
) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let result = (|| {
        // Writing the zeros, instead of only reserving the space, means that
        // later writes into the file change no metadata, so their syncs have
        // less to do.
        let zeros = vec![0u8; (1 << 20).min(len.max(1) as usize)];
        let mut at = 0;
        while at < len {
            let n = zeros.len().min((len - at) as usize);
            file.write_all_at(&zeros[..n], at)?;
            at += n as u64;
        }
        file.set_len(len)?;
        sync_sharing(&file, mode, flush)?;
        sync_dir(dir, mode)
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

/// A file being prepared by the directory's preparing thread.
struct Preparing {
    outcome: mpsc::Receiver<io::Result<()>>,
    /// An outcome that arrived during [`Pending::wait`].
    early: Option<io::Result<()>>,
    /// Whether the outcome has been given.
    told: bool,
}

impl Pending for Preparing {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.told {
            return None;
        }
        let outcome = match self.early.take() {
            Some(outcome) => outcome,
            None => match self.outcome.try_recv() {
                Ok(outcome) => outcome,
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(mpsc::TryRecvError::Disconnected) => Err(preparer_died()),
            },
        };
        self.told = true;
        Some(outcome)
    }

    fn wait(&mut self, timeout: Duration) {
        if self.told || self.early.is_some() {
            return;
        }
        match self.outcome.recv_timeout(timeout) {
            Ok(outcome) => self.early = Some(outcome),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => self.early = Some(Err(preparer_died())),
        }
    }
}

fn preparer_died() -> io::Error {
    io::Error::other("the preparing thread died")
}

impl StdDir {
    /// Hands the sync of the directory, open as `dir`, to the directory's
    /// helper thread.
    fn begin_thread_sync(&self, dir: fs::File) -> io::Result<DirSyncing> {
        let jobs = self
            .syncer
            .jobs(self.opts.sync, &self.counters, &self.flush)?;
        // The sync's own channel: one outcome, so the helper never waits on
        // it.
        let (reply, done) = mpsc::sync_channel(1);
        let job = Job {
            file: Arc::new(dir),
            offset: 0,
            buf: IoBuf::new(),
            owner: std::thread::current(),
            wake: None,
            reply,
            dir: true,
            #[cfg(test)]
            gate: take_dir_sync_gate(),
        };
        if jobs.send(job).is_err() {
            return Err(sync_thread_died());
        }
        self.counters.thread_dir_syncs.fetch_add(1, Relaxed);
        Ok(DirSyncing {
            done,
            early: None,
            told: false,
        })
    }
}

/// A directory's sync on its helper thread, which unparks the thread that
/// began it once it is done.
struct DirSyncing {
    done: mpsc::Receiver<Done>,
    /// An outcome found by [`Pending::wait`].
    early: Option<io::Result<()>>,
    /// Whether the outcome has been given.
    told: bool,
}

impl DirSyncing {
    /// The outcome, if the helper has sent it.
    fn take(&mut self) -> Option<io::Result<()>> {
        match self.done.try_recv() {
            Ok(done) => Some(done.result),
            Err(mpsc::TryRecvError::Empty) => None,
            // The helper died with the sync.
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(sync_thread_died())),
        }
    }
}

impl Pending for DirSyncing {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.told {
            return None;
        }
        let outcome = match self.early.take() {
            Some(outcome) => outcome,
            None => self.take()?,
        };
        self.told = true;
        Some(outcome)
    }

    /// Parks the thread until the helper unparks it with the outcome, or
    /// anything else does, or for `timeout`: the thread that began the sync
    /// is woken when it is done, as by a write-and-sync of a file.
    fn wait(&mut self, timeout: Duration) {
        if self.told || self.early.is_some() {
            return;
        }
        match self.take() {
            Some(outcome) => self.early = Some(outcome),
            None => std::thread::park_timeout(timeout),
        }
    }
}

fn sync_thread_died() -> io::Error {
    io::Error::other("the sync thread died")
}

impl Drop for StdDir {
    fn drop(&mut self) {
        // The thread finishes what it was given and ends; nothing it writes
        // outlives the directory.
        let preparer = self
            .preparer
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(Preparer { jobs, thread }) = preparer {
            drop(jobs);
            let _ = thread.join();
        }
    }
}

/// A write-and-sync for a directory's helper thread, or a sync of the
/// directory.
struct Job {
    file: Arc<fs::File>,
    offset: u64,
    buf: IoBuf,
    /// The thread to unpark when it is done.
    owner: Thread,
    /// Optional wake callback called after unparking `owner` (for example,
    /// to wake a partition resident's poller when the owner does not park).
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Where the outcome goes: the file's own channel, whose one sender
    /// travels with the write and comes back with its outcome. While it is
    /// away the file holds none, so a helper that dies with the write
    /// leaves the channel with no sender, and the file sees that.
    reply: mpsc::SyncSender<Done>,
    /// Whether `file` is the directory, to be synced as `Dir::sync` does,
    /// with nothing written: `offset` and `buf` are then unused.
    dir: bool,
    /// What holds the job back, in the tests.
    #[cfg(test)]
    gate: Option<DirSyncGate>,
}

/// The outcome of a [`Job`], with the buffer and the sender it took.
struct Done {
    buf: IoBuf,
    result: io::Result<()>,
    reply: mpsc::SyncSender<Done>,
}

/// How many write-and-syncs may wait for a directory's helper thread. Each
/// file has one on its way at most, so a send waits only when this many of
/// the directory's files write at once.
const SYNC_QUEUE: usize = 64;

/// The thread that does the asynchronous write-and-syncs of a directory's
/// files where io_uring is not used, one after another (D27). One for the
/// directory, shared by its files, so that a log that rolls on to a new
/// file starts no thread. It is started by the first such write, so a
/// directory whose files are only read or written directly costs none, and
/// it ends once the directory and every file that used it are gone.
#[derive(Debug, Default)]
pub(crate) struct Syncer {
    running: Mutex<Option<SyncThread>>,
}

#[derive(Debug)]
struct SyncThread {
    jobs: mpsc::SyncSender<Job>,
    thread: JoinHandle<()>,
}

impl Syncer {
    /// Where a file of the directory sends its write-and-syncs, starting
    /// the thread if there is none or if the last one is gone. Taken once
    /// by each file, at its first; not on the way of a write after that.
    fn jobs(
        &self,
        mode: SyncMode,
        counters: &Arc<Counters>,
        flush: &Option<Arc<DeviceFlush>>,
    ) -> io::Result<mpsc::SyncSender<Job>> {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(sync) = running.as_ref()
            && !sync.thread.is_finished()
        {
            return Ok(sync.jobs.clone());
        }
        if let Some(gone) = running.take() {
            drop(gone.jobs);
            let _ = gone.thread.join();
        }
        // Bounded, a channel makes its slots once; unbounded, it took a new
        // block every 31 messages (D489).
        let (jobs, queue) = mpsc::sync_channel::<Job>(SYNC_QUEUE);
        let counters = counters.clone();
        let flush = flush.clone();
        // Kept where the starting thread keeps the threads it starts: a
        // partition's thread, pinned, keeps them off every partition's
        // processor.
        let thread = crate::thread::spawn("zr-sync", None, move || {
            for job in queue {
                let Job {
                    file,
                    offset,
                    buf,
                    owner,
                    wake,
                    reply,
                    dir,
                    #[cfg(test)]
                    gate,
                } = job;
                #[cfg(test)]
                if let Some(gate) = gate {
                    use std::io::Read as _;
                    let _ = (&*gate).read_exact(&mut [0u8; 1]);
                }
                let result = match &flush {
                    _ if dir => sync_dir_file(&file, mode),
                    Some(device) => write_and_share(&file, offset, &buf, device, &counters),
                    None => file
                        .write_all_at(&buf, offset)
                        .and_then(|()| sync_file(&file, mode)),
                };
                let back = reply.clone();
                // The file waits for its write before it goes, so it is
                // there to be told.
                if reply
                    .send(Done {
                        buf,
                        result,
                        reply: back,
                    })
                    .is_ok()
                {
                    owner.unpark();
                    if let Some(wake) = wake {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake()));
                    }
                }
            }
        })?;
        *running = Some(SyncThread {
            jobs: jobs.clone(),
            thread,
        });
        Ok(jobs)
    }
}

impl Drop for Syncer {
    fn drop(&mut self) {
        // The last file that used the thread is gone, and so are the
        // senders of every file: once this one is dropped the thread
        // finishes what it was given and ends.
        let running = self
            .running
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(SyncThread { jobs, thread }) = running {
            drop(jobs);
            let _ = thread.join();
        }
    }
}

/// A file's way to its directory's helper thread, once it has written
/// through it.
struct Worker {
    jobs: mpsc::SyncSender<Job>,
    /// The sender of `done`, here while no write is on its way.
    reply: Option<mpsc::SyncSender<Done>>,
    done: mpsc::Receiver<Done>,
}

/// A file whose asynchronous write-and-sync runs on its directory's helper
/// thread, which unparks the thread that started the write when it is
/// done.
pub(crate) struct StdFile {
    file: Arc<fs::File>,
    mode: SyncMode,
    worker: Option<Worker>,
    in_flight: bool,
    counters: Arc<Counters>,
    /// The full flushes the file's write-and-syncs share, if they do.
    flush: Option<Arc<DeviceFlush>>,
    /// The directory's helper thread. After `worker`, so that the file's
    /// senders are gone when the last handle onto it is.
    syncer: Arc<Syncer>,
    /// Its reads past the page cache, where it was given its path.
    direct_read: Option<DirectReader>,
    /// Optional wake callback invoked by the helper thread after unparking.
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Its write unit, its directory's.
    unit: usize,
}

impl StdFile {
    pub(crate) fn new(
        file: fs::File,
        mode: SyncMode,
        counters: Arc<Counters>,
        flush: Option<Arc<DeviceFlush>>,
        syncer: Arc<Syncer>,
        unit: usize,
    ) -> StdFile {
        StdFile {
            file: Arc::new(file),
            mode,
            worker: None,
            in_flight: false,
            counters,
            flush,
            syncer,
            direct_read: None,
            wake: None,
            unit,
        }
    }

    /// The file's way to the helper thread, made at its first write, and
    /// made again after a helper died with a write of the file's on it.
    fn worker(&mut self) -> io::Result<&mut Worker> {
        if self
            .worker
            .as_ref()
            .is_none_or(|worker| worker.reply.is_none())
        {
            self.worker = None;
            let jobs = self.syncer.jobs(self.mode, &self.counters, &self.flush)?;
            // A file has one write on its way at most, so its channel holds
            // one outcome at most and no send waits.
            let (reply, done) = mpsc::sync_channel(1);
            self.worker = Some(Worker {
                jobs,
                reply: Some(reply),
                done,
            });
        }
        Ok(self.worker.as_mut().expect("just set"))
    }
}

/// Writes `data` at `offset`, hands it to the drive with a plain `fsync` of
/// the file, and waits for a full flush of the device that began after
/// that, made by this writer or another (D407, D413).
fn write_and_share(
    file: &fs::File,
    offset: u64,
    data: &[u8],
    device: &DeviceFlush,
    counters: &Counters,
) -> io::Result<()> {
    // Taken before the write: a flush that fails from here on may have lost
    // what this write hands to the drive. Until the writer waits for a flush
    // with it, the writer is on its way, and the one about to make a flush
    // waits for it a little; a write or sync that fails drops it.
    let ticket = device.coordinator.ticket();
    file.write_all_at(data, offset)?;
    os_sync(file)?;
    counters.shared_flush_waits.fetch_add(1, Relaxed);
    let shared = device.coordinator.share(ticket, || device.full_flush(file));
    if shared.made {
        counters.shared_flushes.fetch_add(1, Relaxed);
    }
    if shared.gathered {
        counters.shared_flush_gathers.fetch_add(1, Relaxed);
    }
    if shared.ran_out {
        counters.shared_flush_gather_timeouts.fetch_add(1, Relaxed);
    }
    shared.result
}

impl File for StdFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn write_unit(&self) -> usize {
        self.unit
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        read_whole(offset, buf, |at, part| self.file.read_at(part, at))
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.direct_read {
            Some(reader) => reader.read(&self.file, offset, buf, &self.counters),
            None => Err(crate::direct_read::no_path()),
        }
    }

    fn read_ranges(&self, ranges: &mut [(u64, &mut [u8])]) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        Ok(ranges
            .iter_mut()
            .map(|(offset, buf)| self.read_at(*offset, buf))
            .collect())
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        Ok(ranges
            .iter_mut()
            .map(|(offset, buf)| self.read_direct(*offset, buf))
            .collect())
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        match &self.direct_read {
            Some(reader) => reader.align(&self.file),
            None => Err(crate::direct_read::no_path()),
        }
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_all_at(data, offset)
    }

    fn sync(&mut self) -> io::Result<()> {
        sync_sharing(&self.file, self.mode, self.flush.as_deref())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.in_flight {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let file = self.file.clone();
        let wake = self.wake.clone();
        let worker = self.worker()?;
        let job = Job {
            file,
            offset,
            buf,
            owner: std::thread::current(),
            wake,
            reply: worker
                .reply
                .take()
                .expect("a file with no write on its way has its sender"),
            dir: false,
            #[cfg(test)]
            gate: None,
        };
        if let Err(mpsc::SendError(job)) = worker.jobs.send(job) {
            // The next write starts the helper again.
            drop(job);
            self.worker = None;
            return Err(sync_thread_died());
        }
        self.in_flight = true;
        self.counters.thread_writes.fetch_add(1, Relaxed);
        Ok(())
    }

    /// As the default, and counts `pad` as padding, as a file through
    /// io_uring does.
    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        mut buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        if from > buf.len() || pad > buf.len() - from {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a write that starts, or has its padding start, past the end of its buffer",
            ));
        }
        buf.drain(..from);
        self.begin_write_sync(offset, buf)?;
        self.counters.padding_bytes.fetch_add(pad as u64, Relaxed);
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        if !self.in_flight {
            return None;
        }
        let worker = self.worker.as_mut()?;
        match worker.done.try_recv() {
            Ok(Done { buf, result, reply }) => {
                worker.reply = Some(reply);
                self.in_flight = false;
                Some((buf, result))
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                // The helper died with the write; the next one starts it
                // again.
                self.in_flight = false;
                Some((IoBuf::new(), Err(io::Error::other("the sync thread died"))))
            }
        }
    }

    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.wake = wake;
    }
}

impl Drop for StdFile {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Nothing the helper writes outlives the file: a write on its
            // way is waited for. The helper itself goes on for the
            // directory's other files.
            if self.in_flight {
                let _ = worker.done.recv();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        p.push(format!("zr-io-{tag}-{}-{nanos}", std::process::id()));
        p
    }

    fn opts() -> StdOptions {
        StdOptions {
            sync: SyncMode::Os,
            uring: true,
            ..StdOptions::default()
        }
    }

    fn wait(file: &mut dyn File) -> (IoBuf, io::Result<()>) {
        let start = Instant::now();
        loop {
            if let Some(done) = file.poll_write_sync() {
                return done;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "write never completed"
            );
            std::thread::park_timeout(Duration::from_millis(1));
        }
    }

    /// The lock of a directory's file is held by one at a time, in this
    /// process as in any other: a second open of the same directory cannot
    /// take it until the first lets it go, and the file is kept.
    #[test]
    fn a_file_of_a_directory_is_locked_by_one_holder_at_a_time() {
        let root = temp_dir("lock");
        let dir = StdDir::open(&root, opts()).unwrap();
        let again = StdDir::open(&root, opts()).unwrap();
        let held = dir.lock("lock").unwrap();
        assert!(held.is_some(), "a directory of the system takes the lock");
        for second in [&dir, &again] {
            match second.lock("lock") {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
                Ok(_) => panic!("the lock was taken twice"),
            }
        }
        // Held from another thread: a lock goes with what holds it.
        let held = std::thread::spawn(move || held).join().unwrap();
        assert!(again.lock("lock").is_err());
        drop(held);
        let taken = again.lock("lock").unwrap();
        assert!(taken.is_some());
        assert!(dir.lock("lock").is_err());
        drop(taken);
        assert_eq!(dir.list().unwrap(), vec!["lock".to_string()]);
        assert!(dir.lock("../lock").is_err());
        drop((dir, again));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Taken where it may not keep out another machine too, the lock is the
    /// same lock: held against `lock` and against itself, and on a local
    /// file system it names none.
    #[test]
    fn a_lock_taken_anywhere_is_the_one_lock_and_names_no_file_system_on_a_local_one() {
        let root = temp_dir("lock-anywhere");
        let dir = StdDir::open(&root, opts()).unwrap();
        let (held, kind) = dir.lock_anywhere("lock").unwrap();
        assert!(held.is_some(), "a directory of the system takes the lock");
        assert_eq!(kind, None, "{} is on a local file system", root.display());
        match dir.lock("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken twice"),
        }
        match dir.lock_anywhere("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken twice"),
        }
        drop(held);
        let taken = dir.lock("lock").unwrap();
        assert!(dir.lock_anywhere("lock").is_err());
        drop(taken);
        assert!(dir.lock_anywhere("../lock").is_err());
        drop(dir);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A lock this process holds keeps out its other takers by the process's
    /// own record, not only by the file's lock, which a file system that
    /// lets any close of the file drop it may not keep: with the file
    /// removed under it, the lock is still refused, by either way of taking
    /// it and through another path to the same directory, before a file is
    /// opened. Let go, it is taken again; a lock of another name is its own.
    #[test]
    fn a_lock_held_in_this_process_is_kept_by_the_process_not_only_by_its_file() {
        let root = temp_dir("lock-own");
        let dir = StdDir::open(&root, opts()).unwrap();
        let held = dir.lock("lock").unwrap();
        assert!(held.is_some(), "a directory of the system takes the lock");
        fs::remove_file(root.join("lock")).unwrap();
        match dir.lock("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken twice in one process once its file was removed"),
        }
        match dir.lock_anywhere("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken twice in one process once its file was removed"),
        }
        let link = root.with_extension("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let other = StdDir::open(&link, opts()).unwrap();
        match other.lock("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken twice in one process through another path"),
        }
        assert!(
            !root.join("lock").exists(),
            "a refused lock opened its file"
        );
        let another = dir.lock("another").unwrap();
        assert!(another.is_some(), "a lock of another name is its own");
        drop(held);
        let taken = other.lock("lock").unwrap();
        assert!(taken.is_some(), "a lock let go is taken again");
        assert!(dir.lock("lock").is_err());
        drop((taken, another, other, dir));
        fs::remove_file(&link).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// A lock belongs to the open file it was taken on, and is held while
    /// any handle of that open file is: a copy of the handle, such as a
    /// process forked without `exec` holds of each of its parent's, keeps
    /// the lock once the first is closed, and no other open of the file
    /// takes it until the copy is closed too.
    #[test]
    fn a_lock_is_held_while_any_handle_of_the_open_file_it_was_taken_on_is() {
        let root = temp_dir("lock-copy");
        let dir = StdDir::open(&root, opts()).unwrap();
        drop(dir.lock("lock").unwrap());
        let first = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("lock"))
            .unwrap();
        first.try_lock().unwrap();
        let copy = first.try_clone().unwrap();
        drop(first);
        match dir.lock("lock") {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}"),
            Ok(_) => panic!("the lock was taken while a copy of the handle that holds it was open"),
        }
        drop(copy);
        assert!(dir.lock("lock").unwrap().is_some());
        drop(dir);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn files_and_directory_operations() {
        let root = temp_dir("ops");
        let dir = StdDir::open(&root, opts()).unwrap();
        assert!(dir.list().unwrap().is_empty());
        assert!(!dir.exists("a").unwrap());
        let mut a = dir.create("a").unwrap();
        assert!(dir.create("a").is_err(), "create must not replace");
        a.write_at(3, b"hello").unwrap();
        assert_eq!(a.len().unwrap(), 8);
        let mut buf = [9u8; 16];
        assert_eq!(a.read_at(0, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"\0\0\0hello");
        assert_eq!(a.read_at(8, &mut buf).unwrap(), 0);
        a.set_len(4).unwrap();
        assert_eq!(a.len().unwrap(), 4);
        a.sync().unwrap();
        dir.sync().unwrap();
        dir.rename("a", "b").unwrap();
        assert!(dir.exists("b").unwrap() && !dir.exists("a").unwrap());
        let b = dir.open("b").unwrap();
        assert_eq!(b.len().unwrap(), 4);
        let sub = dir.subdir("inner").unwrap();
        drop(sub.create("x").unwrap());
        assert_eq!(sub.list().unwrap(), vec!["x".to_string()]);
        assert_eq!(
            dir.list().unwrap(),
            vec!["b".to_string()],
            "subdirectories are not listed"
        );
        dir.remove("b").unwrap();
        assert!(dir.open("b").is_err());
        assert!(dir.open("../escape").is_err());
        drop(a);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_file_gets_a_second_name_in_a_subdirectory() {
        let root = temp_dir("link");
        let dir = StdDir::open(&root, opts()).unwrap();
        let sub = dir.subdir("inner").unwrap();
        let mut a = dir.create("a").unwrap();
        a.write_at(0, b"shared").unwrap();
        a.sync().unwrap();
        dir.link_into("a", "inner", "b").unwrap();
        sub.sync().unwrap();
        a.write_at(0, b"S").unwrap();
        let b = sub.open("b").unwrap();
        let mut buf = [0u8; 6];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 6);
        assert_eq!(&buf, b"Shared", "both names stand for the same file");
        dir.remove("a").unwrap();
        assert_eq!(b.len().unwrap(), 6);
        assert!(sub.exists("b").unwrap());
        drop(dir.create("c").unwrap());
        assert_eq!(
            dir.link_into("c", "inner", "b").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            dir.link_into("a", "inner", "d").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(dir.link_into("c", "missing", "d").is_err());
        assert!(dir.link_into("c", "..", "d").is_err());
        assert!(dir.link_into("c", "inner", "../d").is_err());
        assert_eq!(sub.list().unwrap(), vec!["b".to_string()]);
        drop((a, b));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Set `ZR_EXPECT_URING=1` on a Linux machine that allows io_uring to
    /// make sure these tests went through it, not through the fallback. It
    /// says the machine is the gate's, a whole one: the tests that would
    /// otherwise skip, for want of io_uring, of `/dev/shm`, of the
    /// processors to pin to, or of a directory that takes direct writes
    /// (ext4 or xfs under Linux 6.1 or later), fail there instead.
    #[test]
    fn io_uring_is_used_where_it_is_expected() {
        if std::env::var_os("ZR_EXPECT_URING").is_none() {
            return;
        }
        let root = temp_dir("expect");
        let dir = StdDir::open(&root, opts()).unwrap();
        assert!(
            dir.uses_uring(),
            "io_uring was expected, and is not available"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_opened_to_write_past_the_page_cache_still_tries_it_before_it_says_it_can() {
        // tmpfs, which does not say how a direct write must be aligned.
        let shm = Path::new("/dev/shm");
        if !shm.is_dir() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "there is no /dev/shm here"
            );
            println!("skipped: there is no /dev/shm here");
            return;
        }
        let root = shm.join(format!("zr-io-direct-asked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let asked = StdOptions {
            uring: true,
            direct_io: true,
            ..StdOptions::default()
        };
        let dir = StdDir::open(&root, asked).unwrap();
        if !dir.uses_uring() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "io_uring was expected, and is not available"
            );
            println!("skipped: io_uring is not available here");
            fs::remove_dir_all(&root).unwrap();
            return;
        }
        let why = dir.direct().err().map(|why| why.to_string());
        assert!(
            why.as_ref().is_some_and(|why| !why.is_empty()),
            "a directory on tmpfs said it takes direct writes"
        );
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        drop(dir);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn asynchronous_write_and_sync() {
        let root = temp_dir("async");
        let dir = StdDir::open(&root, opts()).unwrap();
        let mut f = dir.create("log").unwrap();
        assert!(f.poll_write_sync().is_none());
        for round in 0..20u8 {
            let data = vec![round; 3000];
            f.begin_write_sync(round as u64 * 3000, data).unwrap();
            assert_eq!(
                f.begin_write_sync(0, vec![1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "only one write may be in flight"
            );
            let (buf, result) = wait(&mut *f);
            result.unwrap();
            assert_eq!(buf.len(), 3000, "the buffer comes back");
        }
        assert_eq!(f.len().unwrap(), 60_000);
        let mut buf = vec![0u8; 3000];
        assert_eq!(f.read_at(19 * 3000, &mut buf).unwrap(), 3000);
        assert!(buf.iter().all(|b| *b == 19));
        drop(f);
        fs::remove_dir_all(&root).unwrap();
    }

    /// The directory's helper thread, if it has one running.
    fn helper(dir: &StdDir) -> Option<std::thread::ThreadId> {
        let running = dir.syncer.running.lock().unwrap();
        running
            .as_ref()
            .filter(|sync| !sync.thread.is_finished())
            .map(|sync| sync.thread.thread().id())
    }

    #[test]
    fn the_files_of_a_directory_share_one_helper_thread_and_each_is_told_of_its_own_writes() {
        let root = temp_dir("one-helper");
        let options = StdOptions {
            sync: SyncMode::Os,
            uring: false,
            ..StdOptions::default()
        };
        let dir = StdDir::open(&root, options).unwrap();
        let mut files: Vec<_> = (0..3u8)
            .map(|i| dir.create(&format!("f{i}")).unwrap())
            .collect();
        assert_eq!(helper(&dir), None, "no thread before the first write");
        for round in 0..10u8 {
            // A write on its way in every file at once.
            for (i, file) in files.iter_mut().enumerate() {
                let data = vec![round * 3 + i as u8; 1000];
                file.begin_write_sync(round as u64 * 1000, data).unwrap();
            }
            for (i, file) in files.iter_mut().enumerate() {
                let (buf, result) = wait(&mut **file);
                result.unwrap();
                assert_eq!(
                    buf,
                    vec![round * 3 + i as u8; 1000],
                    "file {i}'s own buffer"
                );
                assert!(file.poll_write_sync().is_none());
            }
        }
        let first = helper(&dir).expect("a helper once a file has written through it");
        // A file dropped with a write on its way waits for it.
        let mut last = files.pop().unwrap();
        last.begin_write_sync(10_000, vec![9; 1000]).unwrap();
        drop(last);
        let mut buf = vec![0u8; 1000];
        let back = dir.open("f2").unwrap();
        assert_eq!(back.read_at(10_000, &mut buf).unwrap(), 1000);
        assert!(buf.iter().all(|b| *b == 9));
        // A new file, as when a log rolls on, starts no thread.
        let mut next = dir.create("f3").unwrap();
        next.begin_write_sync(0, vec![3; 1000]).unwrap();
        wait(&mut *next).1.unwrap();
        assert_eq!(helper(&dir), Some(first));
        for file in &files {
            let mut buf = vec![0u8; 1000];
            assert_eq!(file.read_at(9_000, &mut buf).unwrap(), 1000);
        }
        // The thread ends once the directory and its files are gone.
        let syncer = dir.syncer.clone();
        drop((files, next, back, dir));
        assert_eq!(Arc::strong_count(&syncer), 1);
        let thread = syncer.running.lock().unwrap().take().unwrap();
        drop(thread.jobs);
        thread.thread.join().unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    fn shared_opts(sync: SyncMode) -> StdOptions {
        StdOptions {
            sync,
            uring: false,
            shared_full_flush: true,
            ..StdOptions::default()
        }
    }

    /// Writes `data` at `offset` and waits for the write and its sync.
    fn write_sync(file: &mut dyn File, offset: u64, data: Vec<u8>) -> io::Result<()> {
        file.begin_write_sync(offset, data).unwrap();
        wait(file).1
    }

    #[test]
    fn files_in_the_subdirectories_of_one_device_share_their_full_flushes() {
        let root = temp_dir("shared");
        let dir = StdDir::open(&root, shared_opts(SyncMode::Full)).unwrap();
        let device = dir.flush.clone().expect("the directory shares its flushes");
        // Each flush takes a while, so that the writers that come while one
        // is on its way wait for the next.
        device.slow_ms.store(20, Relaxed);
        let rounds = 8;
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let writers: Vec<_> = (0..4u8)
            .map(|p| {
                let sub = dir.subdir(&format!("p{p}")).unwrap();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut f = sub.create("log").unwrap();
                    for round in 0..rounds {
                        barrier.wait();
                        let data = vec![p * 16 + round as u8; 1000];
                        write_sync(&mut *f, round * 1000, data).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        for p in 0..4u8 {
            let f = dir.subdir(&format!("p{p}")).unwrap().open("log").unwrap();
            let mut buf = vec![0u8; 1000];
            for round in 0..rounds {
                assert_eq!(f.read_at(round * 1000, &mut buf).unwrap(), 1000);
                assert!(buf.iter().all(|b| *b == p * 16 + round as u8));
            }
        }
        let stats = dir.stats();
        assert_eq!(stats.shared_flush_waits, 4 * rounds);
        assert!(
            (1..4 * rounds).contains(&stats.shared_flushes),
            "{} flushes for {} write-and-syncs",
            stats.shared_flushes,
            stats.shared_flush_waits
        );
        assert_eq!(stats.thread_writes, 4 * rounds);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_helper_thread_counts_the_padding_its_writers_say_they_wrote() {
        let root = temp_dir("pad");
        let options = StdOptions {
            uring: false,
            ..opts()
        };
        let dir = StdDir::open(&root, options).unwrap();
        let mut f = dir.create("log").unwrap();
        let mut buf = vec![7u8; 100];
        buf.extend([0u8; 4000]);
        f.begin_write_sync_from(0, buf, 0, 4000).unwrap();
        wait(&mut *f).1.unwrap();
        f.begin_write_sync_from(4096, vec![1u8; 4096], 96, 0)
            .unwrap();
        wait(&mut *f).1.unwrap();
        let bad = f.begin_write_sync_from(8096, vec![1u8; 10], 4, 7);
        assert_eq!(bad.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let stats = dir.stats();
        assert_eq!((stats.thread_writes, stats.padding_bytes), (2, 4000));
        assert_eq!(f.len().unwrap(), 4096 + 4000);
        let mut back = vec![0u8; 101];
        assert_eq!(f.read_at(0, &mut back).unwrap(), 101);
        assert!(back[..100].iter().all(|b| *b == 7) && back[100] == 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_failed_shared_full_flush_fails_the_write_and_sync_that_waited_for_it() {
        let root = temp_dir("shared-fail");
        let dir = StdDir::open(&root, shared_opts(SyncMode::Full)).unwrap();
        let device = dir.flush.clone().unwrap();
        let mut f = dir.create("log").unwrap();
        write_sync(&mut *f, 0, vec![1; 100]).unwrap();
        device.fail_next.store(1, Relaxed);
        let error = write_sync(&mut *f, 100, vec![2; 100]).unwrap_err();
        assert!(
            error.to_string().contains("a shared full flush failed"),
            "{error}"
        );
        // The failure belongs to the flush that failed: a write that begins
        // after it gets a flush of its own.
        write_sync(&mut *f, 200, vec![3; 100]).unwrap();
        let stats = dir.stats();
        assert_eq!(stats.shared_flush_waits, 3);
        assert_eq!(stats.shared_flushes, 3);
        drop(f);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_shared_full_flush_waits_a_while_for_a_write_and_sync_on_its_way() {
        let root = temp_dir("shared-gather");
        let dir = StdDir::open(&root, shared_opts(SyncMode::Full)).unwrap();
        let device = dir.flush.clone().unwrap();
        let bound = Duration::from_millis(40);
        device.coordinator.set_bound(bound);
        let mut f = dir.create("log").unwrap();
        // Another write-and-sync of the device is on its way, and stays so:
        // the flush waits for it until the wait runs out.
        let other = device.coordinator.ticket();
        let started = Instant::now();
        write_sync(&mut *f, 0, vec![1; 100]).unwrap();
        assert!(started.elapsed() >= bound);
        drop(other);
        // With none on its way, and the last flush having served one, the
        // next flush begins at once.
        write_sync(&mut *f, 100, vec![2; 100]).unwrap();
        let stats = dir.stats();
        assert_eq!(stats.shared_flush_waits, 2);
        assert_eq!(stats.shared_flushes, 2);
        assert_eq!(stats.shared_flush_gathers, 1);
        assert_eq!(stats.shared_flush_gather_timeouts, 1);
        drop(f);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_directory_that_syncs_with_the_plain_sync_shares_no_flushes() {
        let root = temp_dir("shared-os");
        let dir = StdDir::open(&root, shared_opts(SyncMode::Os)).unwrap();
        assert!(dir.flush.is_none());
        let mut f = dir.subdir("inner").unwrap().create("log").unwrap();
        write_sync(&mut *f, 0, vec![7; 100]).unwrap();
        let stats = dir.stats();
        assert_eq!(stats.shared_flush_waits, 0);
        assert_eq!(stats.shared_flushes, 0);
        drop(f);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_directory_says_its_writes_wait_for_a_shared_full_flush_only_when_they_do() {
        let root = temp_dir("shares");
        let shared = StdDir::open(&root, shared_opts(SyncMode::Full)).unwrap();
        assert!(shared.shares_full_flushes());
        assert!(
            shared.subdir("p0").unwrap().shares_full_flushes(),
            "a partition's directory in it shares them too"
        );
        let plain = StdDir::open(&root, shared_opts(SyncMode::Os)).unwrap();
        assert!(
            !plain.shares_full_flushes(),
            "a plain sync waits for no full flush"
        );
        let own = StdOptions {
            shared_full_flush: false,
            ..shared_opts(SyncMode::Full)
        };
        assert!(!StdDir::open(&root, own).unwrap().shares_full_flushes());
        // The files of a directory on io_uring sync on their rings, each on
        // its own.
        let ring = StdOptions {
            uring: true,
            ..shared_opts(SyncMode::Full)
        };
        let ring = StdDir::open(&root, ring).unwrap();
        assert_eq!(ring.shares_full_flushes(), !ring.uses_uring());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn prepare_creates_a_zeroed_durable_file() {
        let root = temp_dir("prepare");
        let dir = StdDir::open(&root, opts()).unwrap();
        let mut p = dir.begin_prepare("seg", 3 * (1 << 20) + 17);
        let start = Instant::now();
        let result = loop {
            if let Some(r) = p.poll() {
                break r;
            }
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        };
        result.unwrap();
        assert!(p.poll().is_none(), "the outcome is reported once");
        let f = dir.open("seg").unwrap();
        assert_eq!(f.len().unwrap(), 3 * (1 << 20) + 17);
        let mut buf = vec![1u8; 4096];
        assert_eq!(f.read_at((1 << 20) - 100, &mut buf).unwrap(), 4096);
        assert!(buf.iter().all(|b| *b == 0));

        let mut again = dir.begin_prepare("seg", 10);
        let result = loop {
            if let Some(r) = again.poll() {
                break r;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            dir.open("seg").unwrap().len().unwrap(),
            3 * (1 << 20) + 17,
            "left untouched"
        );
        let mut renamed = dir.begin_rename("seg", "moved");
        let moved = loop {
            if let Some(r) = renamed.poll() {
                break r;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        moved.unwrap();
        assert!(renamed.poll().is_none(), "reported once");
        assert!(!dir.exists("seg").unwrap());
        assert_eq!(
            dir.open("moved").unwrap().len().unwrap(),
            3 * (1 << 20) + 17
        );
        assert_eq!(
            dir.begin_rename("../bad", "x")
                .poll()
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let mut missing = dir.begin_rename("missing", "x");
        let err = loop {
            if let Some(r) = missing.poll() {
                break r.unwrap_err();
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&root).unwrap();
    }

    fn os_error(code: i32) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(code))
    }

    /// Syncs a directory whose full sync gives `full` and whose plain sync
    /// gives `plain`, and says what came of it and how often each was made.
    fn dir_syncs(
        mode: SyncMode,
        full: io::Result<()>,
        plain: io::Result<()>,
    ) -> (io::Result<()>, u32, u32) {
        let (mut fulls, mut plains) = (0, 0);
        let result = sync_dir_with_fallback(
            mode,
            || {
                fulls += 1;
                full
            },
            || {
                plains += 1;
                plain
            },
        );
        (result, fulls, plains)
    }

    #[test]
    fn a_full_sync_of_a_directory_that_fails_is_the_failure_and_nothing_syncs_it_again() {
        for code in [
            libc::EIO,
            libc::ENOSPC,
            libc::EDQUOT,
            libc::EROFS,
            libc::EBADF,
            libc::ENOMEM,
        ] {
            let (result, fulls, plains) = dir_syncs(SyncMode::Full, os_error(code), Ok(()));
            assert_eq!(
                result.map_err(|e| e.raw_os_error()),
                Err(Some(code)),
                "the error of the full sync is what the caller gets"
            );
            assert_eq!(
                (fulls, plains),
                (1, 0),
                "error {code}: the descriptor is not synced again"
            );
        }
        // An error without a number of the system's says nothing of a
        // refusal either.
        let (result, fulls, plains) =
            dir_syncs(SyncMode::Full, Err(io::Error::other("failed")), Ok(()));
        assert!(result.is_err());
        assert_eq!((fulls, plains), (1, 0));
    }

    #[test]
    fn a_full_flush_the_system_refuses_for_a_directory_gives_way_to_a_plain_sync() {
        for code in [libc::EINVAL, libc::ENOTSUP, libc::ENOTTY] {
            let (result, fulls, plains) = dir_syncs(SyncMode::Full, os_error(code), Ok(()));
            result.unwrap();
            assert_eq!((fulls, plains), (1, 1), "error {code}");
            // What the plain sync says is then what the caller gets.
            let (result, fulls, plains) =
                dir_syncs(SyncMode::Full, os_error(code), os_error(libc::EIO));
            assert_eq!(result.map_err(|e| e.raw_os_error()), Err(Some(libc::EIO)));
            assert_eq!((fulls, plains), (1, 1), "error {code}");
        }
    }

    #[test]
    fn a_full_sync_of_a_directory_that_succeeds_is_its_only_sync() {
        let (result, fulls, plains) = dir_syncs(SyncMode::Full, Ok(()), os_error(libc::EIO));
        result.unwrap();
        assert_eq!((fulls, plains), (1, 0));
    }

    #[test]
    fn without_a_full_flush_a_directory_gets_the_plain_sync_alone() {
        let (result, fulls, plains) = dir_syncs(SyncMode::Os, os_error(libc::EIO), Ok(()));
        result.unwrap();
        assert_eq!((fulls, plains), (0, 1));
        let (result, fulls, plains) = dir_syncs(SyncMode::Os, Ok(()), os_error(libc::EIO));
        assert_eq!(result.map_err(|e| e.raw_os_error()), Err(Some(libc::EIO)));
        assert_eq!((fulls, plains), (0, 1));
    }

    #[test]
    fn a_directory_syncs_in_both_modes_and_one_that_is_not_there_does_not() {
        let root = temp_dir("dirsync");
        fs::create_dir_all(&root).unwrap();
        drop(fs::File::create(root.join("a")).unwrap());
        sync_dir(&root, SyncMode::Full).unwrap();
        sync_dir(&root, SyncMode::Os).unwrap();
        let missing = sync_dir(&root.join("missing"), SyncMode::Full);
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_walk_up_goes_to_the_directory_a_level_is_in_and_ends_at_the_root_and_the_current_one() {
        let root = temp_dir("above");
        assert_eq!(directory_above(&root.join("a")), Some(root.as_path()));
        assert_eq!(directory_above(Path::new("/x")), Some(Path::new("/")));
        assert_eq!(directory_above(Path::new("/")), None);
        // A relative path of one name is a name in the directory the
        // process is in, where the walk ends.
        assert_eq!(directory_above(Path::new("a/b")), Some(Path::new("a")));
        assert_eq!(directory_above(Path::new("a")), Some(Path::new(".")));
        assert_eq!(directory_above(Path::new("./a")), Some(Path::new(".")));
        assert_eq!(directory_above(Path::new(".")), None);
        // A path that ends in ".." does not say which directory it is in.
        assert_eq!(directory_above(Path::new("a/..")), None);
    }

    #[test]
    fn opening_a_new_path_syncs_each_directory_a_new_one_was_made_in_and_no_other() {
        let root = root_with_a_file("open-new");
        let path = root.join("a").join("b").join("c");
        let mut synced = Vec::new();
        StdDir::open_syncing(&path, opts(), |dir| {
            synced.push(dir.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert!(path.is_dir());
        assert_eq!(
            synced,
            vec![root.join("a").join("b"), root.join("a"), root.clone()]
        );

        // A path that holds a file costs no sync.
        drop(fs::File::create(path.join("x")).unwrap());
        synced.clear();
        StdDir::open_syncing(&path, opts(), |dir| {
            synced.push(dir.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(synced, Vec::<PathBuf>::new());

        // A sync that fails fails the opening.
        let failing =
            StdDir::open_syncing(&root.join("d").join("e"), opts(), |_| os_error(libc::EIO));
        assert_eq!(
            failing.err().and_then(|e| e.raw_os_error()),
            Some(libc::EIO)
        );

        // `open` itself makes the directories, and its real syncs succeed.
        let made = root.join("f").join("g");
        drop(StdDir::open(&made, opts()).unwrap());
        assert!(made.is_dir());
        fs::remove_dir_all(&root).unwrap();
    }

    /// A new directory for a test, holding a file, so that a walk up from a
    /// path in it ends there.
    fn root_with_a_file(tag: &str) -> PathBuf {
        let root = temp_dir(tag);
        fs::create_dir_all(&root).unwrap();
        drop(fs::File::create(root.join("held")).unwrap());
        root
    }

    /// The directories an opening of `path` syncs, in order.
    fn syncs_of_opening(path: &Path) -> Vec<PathBuf> {
        let mut synced = Vec::new();
        StdDir::open_syncing(path, opts(), |dir| {
            synced.push(dir.to_path_buf());
            Ok(())
        })
        .unwrap();
        synced
    }

    #[test]
    fn directories_left_by_an_opening_that_died_before_its_syncs_are_synced_by_the_next() {
        let root = root_with_a_file("left");
        // An opening made these and its process died before it synced
        // anything: they are there, and empty.
        let path = root.join("a").join("b").join("c");
        fs::create_dir_all(&path).unwrap();
        assert_eq!(
            syncs_of_opening(&path),
            vec![root.join("a").join("b"), root.join("a"), root.clone()],
            "each level is synced in the directory it is in, lowest first"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_sibling_opened_first_leaves_no_level_above_the_path_unsynced() {
        let root = root_with_a_file("sibling");
        let part = root.join("data").join("p0");
        // An opening made data/p0/log and its process died before any sync.
        fs::create_dir_all(part.join("log")).unwrap();
        // The next process opens a sibling first, then that path.
        let mut synced = syncs_of_opening(&part.join("snap"));
        synced.extend(syncs_of_opening(&part.join("log")));
        for level in [part.clone(), root.join("data"), root.clone()] {
            assert!(
                synced.contains(&level),
                "{level:?} is not synced: {synced:?}"
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn after_an_opening_whose_sync_failed_the_next_syncs_every_level_again() {
        let root = root_with_a_file("failed");
        let path = root.join("a").join("b").join("c");
        let failing = StdDir::open_syncing(&path, opts(), |_| os_error(libc::EIO));
        assert_eq!(
            failing.err().and_then(|e| e.raw_os_error()),
            Some(libc::EIO),
            "the failed sync is the opening's error"
        );
        // The directories are left where they are, and the next opening
        // syncs each level again.
        assert!(path.is_dir());
        assert_eq!(
            syncs_of_opening(&path),
            vec![root.join("a").join("b"), root.join("a"), root.clone()]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_level_holding_only_directories_holds_no_file_and_a_file_three_levels_down_ends_the_walk() {
        let root = root_with_a_file("deep");
        let (a, b) = (root.join("a"), root.join("a").join("b"));
        let below_a = a.join("s").join("t").join("u");
        let below_b = b.join("x").join("y").join("z");
        fs::create_dir_all(&below_a).unwrap();
        fs::create_dir_all(&below_b).unwrap();
        // Directories however deep, and no file: each level is synced.
        assert_eq!(syncs_of_opening(&b), vec![a.clone(), root.clone()]);
        // A file three levels below the level above the path ends the walk
        // at that level.
        drop(fs::File::create(below_a.join("f")).unwrap());
        assert_eq!(syncs_of_opening(&b), vec![a.clone()]);
        // One three levels below the path itself costs no sync at all.
        drop(fs::File::create(below_b.join("f")).unwrap());
        assert_eq!(syncs_of_opening(&b), Vec::<PathBuf>::new());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_link_or_a_directory_that_cannot_be_read_ends_the_walk_and_a_path_that_cannot_fails() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = |dir: &Path, bits: u32| {
            fs::set_permissions(dir, fs::Permissions::from_mode(bits)).unwrap();
        };
        let root = root_with_a_file("unread");
        let (a, b) = (root.join("a"), root.join("a").join("b"));
        fs::create_dir_all(&b).unwrap();
        // A link is not a directory, even one to an empty directory.
        fs::create_dir(root.join("empty")).unwrap();
        symlink(root.join("empty"), b.join("link")).unwrap();
        assert_eq!(syncs_of_opening(&b), Vec::<PathBuf>::new());
        fs::remove_file(b.join("link")).unwrap();

        // A user that reads a directory whatever its mode shows nothing of
        // what follows.
        let locked = b.join("locked");
        fs::create_dir(&locked).unwrap();
        mode(&locked, 0o000);
        let refused = fs::read_dir(&locked).is_err();
        // A directory below the path that cannot be read counts as holding
        // something.
        if refused {
            assert_eq!(syncs_of_opening(&b), Vec::<PathBuf>::new());
        }
        mode(&locked, 0o755);
        fs::remove_dir(&locked).unwrap();
        // The path itself that cannot be read fails the opening.
        mode(&b, 0o300);
        let opened = StdDir::open_syncing(&b, opts(), |_| Ok(()));
        mode(&b, 0o755);
        if refused {
            assert_eq!(
                opened.err().map(|e| e.kind()),
                Some(io::ErrorKind::PermissionDenied)
            );
        }
        // With nothing in its way, the walk goes on to the file.
        assert_eq!(syncs_of_opening(&b), vec![a.clone(), root.clone()]);

        // A path reached through a link: the level the walk comes up from is
        // a link in the directory above it, which so holds something.
        let inner = root.join("w");
        fs::create_dir_all(inner.join("real").join("c")).unwrap();
        symlink(inner.join("real"), inner.join("via")).unwrap();
        assert_eq!(
            syncs_of_opening(&inner.join("via").join("c")),
            vec![inner.join("via"), inner.clone()]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A file of a directory, written through io_uring with and without
    /// direct writes, or by a helper thread, reads past the page cache what
    /// it wrote, at any offset and length, where its file system says how;
    /// a read on the alignment is made in place, one off it rounded out.
    #[test]
    fn a_file_reads_past_the_page_cache_whatever_writes_it() {
        let content: Vec<u8> = (0..20_000u32).map(|i| (i * 7 + i / 300) as u8).collect();
        for (tag, uring, direct_io) in [
            ("read-direct-ring", true, false),
            ("read-direct-ring-direct", true, true),
            ("read-direct-thread", false, false),
        ] {
            let root = temp_dir(tag);
            let asked = StdOptions {
                uring,
                direct_io,
                ..opts()
            };
            let dir = StdDir::open(&root, asked).unwrap();
            let mut f = dir.create("f").unwrap();
            f.write_at(0, &content).unwrap();
            f.sync().unwrap();
            let align = match f.direct_read_align() {
                Ok(align) => align,
                Err(why) => {
                    assert_eq!(why.kind(), io::ErrorKind::Unsupported);
                    assert!(
                        std::env::var_os("ZR_EXPECT_URING").is_none() || !cfg!(target_os = "linux"),
                        "the temporary directory takes no read past the page cache: {why}"
                    );
                    println!("skipped {tag}: {why}");
                    let mut buf = [0u8; 4];
                    let refused = f.read_direct(0, &mut buf).unwrap_err();
                    assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
                    drop((f, dir));
                    fs::remove_dir_all(&root).unwrap();
                    continue;
                }
            };
            let mut aligned = crate::AlignedBuf::new(2 * align, align);
            assert_eq!(f.read_direct(0, aligned.as_mut_slice()).unwrap(), 2 * align);
            assert!(aligned.as_slice() == &content[..2 * align]);
            let mut buf = vec![0u8; 999];
            assert_eq!(f.read_direct(17, &mut buf).unwrap(), 999);
            assert!(buf == content[17..1016]);
            assert_eq!(f.read_direct(19_990, &mut buf).unwrap(), 10);
            assert!(buf[..10] == content[19_990..]);
            assert_eq!(f.read_direct(20_000, &mut buf).unwrap(), 0);
            let stats = dir.stats();
            assert_eq!(stats.direct_reads, 4, "{tag}");
            let off = if align > 1 { 3 } else { 0 };
            assert_eq!(stats.direct_reads_staged, off, "{tag}");
            drop((f, dir));
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn writes_in_flight_are_refused_out_of_their_bounds_and_beyond_one_without_io_uring() {
        let root = temp_dir("in-flight-refused");
        for k in [0, crate::MAX_WRITES_IN_FLIGHT + 1] {
            let asked = StdOptions {
                writes_in_flight: k,
                ..opts()
            };
            let refused = StdDir::open(&root, asked).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{k}");
            assert!(
                refused.to_string().contains("writes_in_flight"),
                "{refused}"
            );
        }
        let plain = StdOptions {
            uring: false,
            ..opts()
        };
        let dir = StdDir::open(&root, plain).unwrap();
        for k in [0, crate::MAX_WRITES_IN_FLIGHT + 1] {
            let refused = dir.writes_in_flight(k).err().unwrap();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{k}");
        }
        let refused = dir.writes_in_flight(2).err().unwrap();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            refused.to_string(),
            "without io_uring, a file's writes and syncs run one after another on its \
             directory's helper thread"
        );
        assert!(dir.writes_in_flight(1).is_ok());
        // Asked of the options without io_uring, each file carries one.
        let asked = StdOptions {
            writes_in_flight: 4,
            ..plain
        };
        let dir = StdDir::open(&root, asked).unwrap();
        let mut file = dir.create("log").unwrap();
        assert_eq!(file.writes_in_flight(), 1);
        file.begin_write_sync(0, vec![1; 512]).unwrap();
        let busy = file.begin_write_sync(512, vec![2; 512]).unwrap_err();
        assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
        wait(&mut *file).1.unwrap();
        assert_eq!(
            dir.stats().most_writes_in_flight,
            0,
            "counted on io_uring only"
        );
        drop((file, dir));
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_files_of_a_directory_asked_for_writes_in_flight_and_of_its_subdirectories_carry_them() {
        let root = temp_dir("in-flight");
        let dir = StdDir::open(&root, opts()).unwrap();
        if !dir.uses_uring() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "io_uring was expected, and is not available"
            );
            println!("skipped: io_uring is not available here");
            fs::remove_dir_all(&root).unwrap();
            return;
        }
        let four = dir.writes_in_flight(4).unwrap();
        assert_eq!(
            dir.list().unwrap(),
            Vec::<String>::new(),
            "the trial's file is gone"
        );
        let below = four.subdir("below").unwrap();
        for at in [&four, &below] {
            let mut file = at.create("log").unwrap();
            assert_eq!(file.writes_in_flight(), 4);
            for i in 0..4u8 {
                file.begin_write_sync(u64::from(i) * 4096, vec![i; 4096])
                    .unwrap();
            }
            let busy = file.begin_write_sync(4 * 4096, vec![4; 4096]).unwrap_err();
            assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
            for i in 0..4u8 {
                let (buf, result) = wait(&mut *file);
                result.unwrap();
                assert_eq!(buf[0], i, "outcomes in the order begun");
            }
            assert_eq!(file.writes_in_flight(), 4, "each opened itself again");
        }
        let stats = dir.stats();
        assert_eq!(stats.most_writes_in_flight, 4);
        assert_eq!(stats.in_flight_refused, 0);
        // A file opened again by its name for more, after the trial: the
        // directory of a subdirectory's file is its own.
        let mut again = below.open("log").unwrap();
        again.begin_write_sync(0, vec![9; 4096]).unwrap();
        again.begin_write_sync(4096, vec![9; 4096]).unwrap();
        wait(&mut *again).1.unwrap();
        wait(&mut *again).1.unwrap();
        assert_eq!(dir.stats().in_flight_refused, 0);
        drop((again, below, four, dir));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Begins a sync of `dir` held back behind a gate, sees it still on its
    /// way, opens the gate, and waits for its outcome, which it sees given
    /// once.
    fn gated_dir_sync(dir: &StdDir) -> io::Result<()> {
        use std::io::Write as _;
        let (gate, key) = std::os::unix::net::UnixStream::pair().unwrap();
        gate_next_dir_sync(Arc::new(gate));
        let mut sync = dir.begin_sync();
        assert!(sync.poll().is_none(), "on its way while the gate is shut");
        sync.wait(Duration::from_millis(5));
        assert!(sync.poll().is_none(), "still on its way");
        (&key).write_all(&[1]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(outcome) = sync.poll() {
                assert!(sync.poll().is_none(), "told once");
                return outcome;
            }
            assert!(Instant::now() < deadline, "the sync never ended");
            sync.wait(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_directory_sync_begun_on_the_helper_thread_is_on_its_way_until_done_and_tells_its_outcome_once()
     {
        let root = temp_dir("dir-sync-thread");
        let plain = StdOptions {
            uring: false,
            ..opts()
        };
        let dir = StdDir::open(&root, plain).unwrap();
        drop(dir.create("named").unwrap());
        gated_dir_sync(&dir).unwrap();
        let stats = dir.stats();
        assert_eq!(stats.thread_dir_syncs, 1);
        assert_eq!(stats.ring_dir_syncs, 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_sync_begun_through_io_uring_is_on_its_way_until_done_and_tells_its_outcome_once()
    {
        let root = temp_dir("dir-sync-ring");
        let dir = StdDir::open(&root, opts()).unwrap();
        if !dir.uses_uring() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "io_uring was expected, and is not available"
            );
            println!("skipped: io_uring is not available here");
            fs::remove_dir_all(&root).unwrap();
            return;
        }
        drop(dir.create("named").unwrap());
        gated_dir_sync(&dir).unwrap();
        let stats = dir.stats();
        assert_eq!(stats.ring_dir_syncs, 1);
        assert_eq!(stats.thread_dir_syncs, 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_directory_sync_begun_on_a_directory_gone_fails_at_once_and_once() {
        let root = temp_dir("dir-sync-gone");
        let dir = StdDir::open(&root, opts()).unwrap();
        fs::remove_dir_all(&root).unwrap();
        let mut sync = dir.begin_sync();
        assert!(sync.poll().expect("known at once").is_err());
        assert!(sync.poll().is_none(), "told once");
        let stats = dir.stats();
        assert_eq!(stats.ring_dir_syncs + stats.thread_dir_syncs, 0);
    }

    #[test]
    fn set_wake_invokes_callback_when_helper_finishes_write() {
        let root = temp_dir("std-file-wake");
        let plain = StdOptions {
            uring: false,
            ..opts()
        };
        let dir = StdDir::open(&root, plain).unwrap();
        let mut file = dir.create("log").unwrap();
        let woke = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let signal = woke.clone();
        file.set_wake(Some(Arc::new(move || {
            let mut flag = signal.0.lock().unwrap();
            *flag = true;
            signal.1.notify_all();
        })));
        file.begin_write_sync(0, vec![7u8; 4096]).unwrap();
        let mut flag = woke.0.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !*flag {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "helper thread never invoked wake callback");
            flag = woke.1.wait_timeout(flag, rem).unwrap().0;
        }
        drop(flag);
        let outcome = file.poll_write_sync().expect("write done after wake");
        assert!(outcome.1.is_ok());
        file.set_wake(None);
        drop(file);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn created_dirs_and_files_use_private_modes() {
        const CHILD_ENV: &str = "ZR_PRIVATE_MODE_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("current test executable");
            let status = std::process::Command::new(exe)
                .arg("--exact")
                .arg("std_fs::tests::created_dirs_and_files_use_private_modes")
                .arg("--nocapture")
                .env(CHILD_ENV, "1")
                .status()
                .expect("spawn child test process");
            assert!(status.success(), "child mode check failed: {status}");
            return;
        }

        // Only mutate process umask inside the isolated child process so
        // parallel tests in the parent process never race on global state.
        // SAFETY: `umask` takes a scalar mode mask and always succeeds.
        unsafe {
            libc::umask(0o022);
        }

        let root = temp_dir("private-modes");
        let _ = fs::remove_dir_all(&root);
        let dir = StdDir::open(&root, opts()).unwrap();
        let sub = dir.subdir("sub").unwrap();
        let created = dir.create("data").unwrap();
        drop(created);
        let mut prep = dir.begin_prepare("prep", 4096);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(res) = prep.poll() {
                res.unwrap();
                break;
            }
            assert!(Instant::now() < deadline, "prepare timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        let lock = dir.lock("lock").unwrap();
        drop(lock);
        drop((sub, dir));

        for d in [root.as_path(), &root.join("sub")] {
            let mode = fs::metadata(d).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o700, "dir {} had mode {mode:#o}", d.display());
        }
        for f in [root.join("data"), root.join("prep"), root.join("lock")] {
            let mode = fs::metadata(&f).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, "file {} had mode {mode:#o}", f.display());
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
