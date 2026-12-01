//! Files of the operating system.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{JoinHandle, Thread};
use std::time::Duration;

use crate::fs::{Dir, File, IoBuf, Pending, Ready, check_name};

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
/// the level below, and so on down to [`RingSetup::Plain`] (DX0605).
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
    /// this (DX0604). Off by default.
    pub direct_io: bool,
}

impl Default for StdOptions {
    fn default() -> StdOptions {
        StdOptions {
            sync: SyncMode::Full,
            uring: true,
            ring: RingSetup::default(),
            direct_io: false,
        }
    }
}

/// What the files of a directory, and of the directories made from it, have
/// done so far ([`StdDir::stats`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StdStats {
    /// Asynchronous writes that went past the page cache, each its own sync.
    pub direct_writes: u64,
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
}

/// The counts behind [`StdStats`], shared by a directory, the directories
/// made from it and their files.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) direct_writes: AtomicU64,
    pub(crate) paired_writes: AtomicU64,
    pub(crate) thread_writes: AtomicU64,
    pub(crate) rings: [AtomicU64; 4],
    pub(crate) direct_refused: AtomicU64,
}

impl Counters {
    pub(crate) fn snapshot(&self) -> StdStats {
        StdStats {
            direct_writes: self.direct_writes.load(Relaxed),
            paired_writes: self.paired_writes.load(Relaxed),
            thread_writes: self.thread_writes.load(Relaxed),
            rings: std::array::from_fn(|i| self.rings[i].load(Relaxed)),
            direct_refused: self.direct_refused.load(Relaxed),
        }
    }
}

/// A directory of the operating system.
#[derive(Debug)]
pub struct StdDir {
    path: PathBuf,
    opts: StdOptions,
    uring: bool,
    counters: Arc<Counters>,
    /// The thread that prepares files, started by the first prepare and
    /// ended when the directory is dropped (D202).
    preparer: Mutex<Option<Preparer>>,
}

/// The thread that prepares a directory's files, one after another.
#[derive(Debug)]
struct Preparer {
    jobs: mpsc::Sender<PrepareJob>,
    thread: JoinHandle<()>,
}

/// A file to prepare, and where its outcome goes.
struct PrepareJob {
    path: PathBuf,
    len: u64,
    done: mpsc::Sender<io::Result<()>>,
}

impl StdDir {
    /// Opens `path` as a directory, creating it and its parents if needed.
    pub fn open(path: impl AsRef<Path>, opts: StdOptions) -> io::Result<Arc<StdDir>> {
        let path = path.as_ref().to_path_buf();
        fs::create_dir_all(&path)?;
        let uring = opts.uring && uring_available();
        Ok(Arc::new(StdDir::new(path, opts, uring, Arc::default())))
    }

    fn new(path: PathBuf, opts: StdOptions, uring: bool, counters: Arc<Counters>) -> StdDir {
        StdDir {
            path,
            opts,
            uring,
            counters,
            preparer: Mutex::new(None),
        }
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
        let thread = std::thread::Builder::new()
            .name("zr-prepare".into())
            .spawn(move || {
                for job in queue {
                    let _ = job.done.send(prepare(&job.path, &dir, job.len, mode));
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

    /// The file `file`, open at `path`, as this directory's options have it.
    fn wrap(&self, file: fs::File, path: PathBuf) -> io::Result<Box<dyn File>> {
        #[cfg(target_os = "linux")]
        if self.uring {
            let direct = self.opts.direct_io.then_some(path);
            return Ok(Box::new(crate::uring::UringFile::new(
                file,
                self.opts.ring,
                direct,
                self.counters.clone(),
            )));
        }
        let _ = path;
        Ok(Box::new(StdFile::new(
            file,
            self.opts.sync,
            self.counters.clone(),
        )))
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
    let dir = fs::File::open(path)?;
    if mode == SyncMode::Full && dir.sync_all().is_ok() {
        return Ok(());
    }
    // Some systems refuse a full flush on a directory; a plain fsync is what
    // they offer for it.
    // SAFETY: as in `os_sync`.
    if unsafe { libc::fsync(dir.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl Dir for StdDir {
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
        self.wrap(file, path)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        let path = self.path.join(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        self.wrap(file, path)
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

    fn sync(&self) -> io::Result<()> {
        sync_dir(&self.path, self.opts.sync)
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        check_name(name)?;
        let path = self.path.join(name);
        fs::create_dir_all(&path)?;
        Ok(Arc::new(StdDir::new(
            path,
            self.opts,
            self.uring,
            self.counters.clone(),
        )))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        if let Err(e) = check_name(name) {
            return Box::new(Ready(Some(Err(e))));
        }
        let (done, outcome) = mpsc::channel();
        let job = PrepareJob {
            path: self.path.join(name),
            len,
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
}

fn prepare(path: &Path, dir: &Path, len: u64, mode: SyncMode) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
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
        sync_file(&file, mode)?;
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

struct Job {
    offset: u64,
    buf: IoBuf,
    owner: Thread,
}

struct Worker {
    jobs: mpsc::Sender<Job>,
    done: mpsc::Receiver<(IoBuf, io::Result<()>)>,
    handle: Option<JoinHandle<()>>,
}

/// A file whose asynchronous write-and-sync runs on a helper thread.
///
/// The helper is started on the first asynchronous write, so a file that is
/// only read or written directly costs no thread. When the helper finishes it
/// unparks the thread that started the write.
pub(crate) struct StdFile {
    file: Arc<fs::File>,
    mode: SyncMode,
    worker: Option<Worker>,
    in_flight: bool,
    counters: Arc<Counters>,
}

impl StdFile {
    pub(crate) fn new(file: fs::File, mode: SyncMode, counters: Arc<Counters>) -> StdFile {
        StdFile {
            file: Arc::new(file),
            mode,
            worker: None,
            in_flight: false,
            counters,
        }
    }

    fn worker(&mut self) -> io::Result<&Worker> {
        if self.worker.is_none() {
            let (jobs, job_rx) = mpsc::channel::<Job>();
            let (done_tx, done) = mpsc::channel();
            let file = self.file.clone();
            let mode = self.mode;
            let handle = std::thread::Builder::new()
                .name("zr-sync".into())
                .spawn(move || {
                    while let Ok(job) = job_rx.recv() {
                        let result = file
                            .write_all_at(&job.buf, job.offset)
                            .and_then(|()| sync_file(&file, mode));
                        if done_tx.send((job.buf, result)).is_err() {
                            break;
                        }
                        job.owner.unpark();
                    }
                })?;
            self.worker = Some(Worker {
                jobs,
                done,
                handle: Some(handle),
            });
        }
        Ok(self.worker.as_ref().expect("just set"))
    }
}

impl File for StdFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            match self.file.read_at(&mut buf[done..], offset + done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_all_at(data, offset)
    }

    fn sync(&mut self) -> io::Result<()> {
        sync_file(&self.file, self.mode)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.in_flight {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let job = Job {
            offset,
            buf,
            owner: std::thread::current(),
        };
        self.worker()?
            .jobs
            .send(job)
            .map_err(|_| io::Error::other("the sync thread died"))?;
        self.in_flight = true;
        self.counters.thread_writes.fetch_add(1, Relaxed);
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        if !self.in_flight {
            return None;
        }
        let worker = self.worker.as_ref()?;
        match worker.done.try_recv() {
            Ok(done) => {
                self.in_flight = false;
                Some(done)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.in_flight = false;
                Some((IoBuf::new(), Err(io::Error::other("the sync thread died"))))
            }
        }
    }
}

impl Drop for StdFile {
    fn drop(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            let handle = worker.handle.take();
            // Dropping the sender ends the helper's loop once the write in
            // flight, if any, has finished.
            drop(worker);
            if let Some(handle) = handle {
                let _ = handle.join();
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
    /// make sure these tests went through it, not through the fallback.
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
        fs::remove_dir_all(&root).unwrap();
    }
}
