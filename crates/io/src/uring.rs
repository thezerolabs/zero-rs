//! Asynchronous write-and-sync through io_uring (Linux).
//!
//! The write and the data sync are submitted as a linked pair, so the kernel
//! starts the sync as soon as the write finishes, with no thread of ours in
//! between and no system call to collect the result: completions are read
//! from memory shared with the kernel. If the kernel does not take both,
//! the write fails rather than go out without its sync.
//!
//! A file asked to write past the page cache, on a file system that says
//! how ([`probe_direct`]), writes so instead where it can: one write that
//! is its own sync (`O_DIRECT` with `RWF_DSYNC`), made from memory aligned
//! as the device asks and registered with the ring, to the file registered
//! with it too. A write whose offset or length is off the alignment goes the
//! first way (D404).
//!
//! A file's ring belongs to the thread that made it, which alone begins,
//! collects and waits for the file's writes, as the log's one thread does.
//! The ring is set up for that ([`RingSetup`]): the kernel is told that one
//! thread uses it, and leaves the work of finishing completions until that
//! thread asks for them instead of interrupting it (D405). A write begun on
//! another thread gets a ring of its own. A write collected on another
//! thread fails: its completion may never come there.
//!
//! A ring made by a thread that has a [`Doorbell`] watches it. A wait in
//! such a ring ends when the write is done or when another thread rings the
//! bell, whichever comes first, so it can last as long as the thread has
//! nothing else to do (D406). Without a bell, a wait lasts 10 µs at most,
//! since nothing else would end it.

use std::cell::OnceCell;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use io_uring::{EnterFlags, IoUring, cqueue, opcode, squeue, types};

use crate::aligned::AlignedBuf;
use crate::bell::Doorbell;
use crate::direct_read::DirectReader;
use crate::fs::{File, IoBuf};
use crate::std_fs::{Counters, RingSetup};

const WRITE: u64 = 1;
const SYNC: u64 = 2;
/// The completion of the poll that watches the thread's bell.
const BELL: u64 = 3;

/// The size of a ring's submission queue: a write and its sync, with room
/// to spare.
const ENTRIES: u32 = 8;

/// The least memory kept for direct writes, so that it is seldom made again.
const STAGING: usize = 256 << 10;

/// The largest alignment written to. Padding to it must fit in a batch's
/// header (D401).
const MAX_ALIGN: usize = 1 << 16;

/// The longest direct write.
const MAX_DIRECT: usize = 1 << 30;

/// A write that is its own sync: it ends once the data, and what is needed
/// to read it back, are durable.
const DSYNC: i32 = libc::RWF_DSYNC;

/// How many times a submission the kernel refused whole, for want of memory
/// (`EAGAIN`) or of room for completions (`EBUSY`), is entered again before
/// the ring is given up. Such a refusal takes nothing from the queue, so
/// the same entries go again, each once.
const RESUBMITS: u32 = 4;

/// The pause before a submission refused for want of memory is entered
/// again; each pause after it is twice the one before, so that the four
/// take 15 ms in all.
const RESUBMIT_PAUSE: Duration = Duration::from_millis(1);

/// Whether this process may create an io_uring. Containers often forbid it.
pub(crate) fn available() -> bool {
    IoUring::new(ENTRIES).is_ok()
}

/// Makes a ring set up as `setup` asks or, where the kernel refuses that as
/// unknown (`EINVAL`), as each level below it in turn. `refuses` plays a
/// kernel that refuses a level, for tests.
fn build_ring(
    setup: RingSetup,
    refuses: &dyn Fn(RingSetup) -> bool,
) -> io::Result<(IoUring, RingSetup)> {
    let mut level = setup;
    loop {
        let made = if refuses(level) {
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        } else {
            let mut builder = IoUring::builder();
            if level >= RingSetup::Cooperative {
                builder.setup_coop_taskrun().setup_taskrun_flag();
            }
            if level >= RingSetup::SingleIssuer {
                builder.setup_single_issuer();
            }
            if level >= RingSetup::Deferred {
                builder.setup_defer_taskrun();
            }
            builder.build(ENTRIES)
        };
        match made {
            Ok(ring) => return Ok((ring, level)),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => match level.lower() {
                Some(lower) => level = lower,
                None => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
}

/// A file opened for writes past the page cache.
struct Direct {
    /// The same file as the one it is made for, opened with `O_DIRECT`.
    file: fs::File,
    /// What the offset and length of each write are multiples of.
    align: usize,
    /// What the address of the memory written from is a multiple of.
    mem_align: usize,
}

/// Opens the file at `path`, which `file` is open on, for writes past the
/// page cache, if its file system says what they must be aligned to
/// (`STATX_DIOALIGN`, Linux 6.1). `None` if it does not, or says they
/// cannot be made, or `path` no longer names the same file (D404), or asks
/// for an alignment, of offsets or of memory, larger than `unit`, the
/// write unit of the file's directory, which every file of it reports
/// whichever way it writes (D501). So the unit is a multiple of both, and
/// a read or a write rounded out to it meets them.
///
/// The alignment is at least 512, a sector.
fn probe_direct(file: &fs::File, path: &Path, unit: usize) -> Option<Direct> {
    let mut stx = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: `statx` fills the struct it is given, which lives across the
    // call; the path is an empty string, so the descriptor, open for as long
    // as `file` is borrowed, is the file asked about.
    let rc = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_DIOALIGN,
            stx.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: all zeros is a valid `statx`, and the call filled it.
    let stx = unsafe { stx.assume_init() };
    if stx.stx_mask & libc::STATX_DIOALIGN == 0 {
        return None;
    }
    let (offset_align, mem_align) = (
        stx.stx_dio_offset_align as usize,
        stx.stx_dio_mem_align as usize,
    );
    // Zeros say that this file cannot be written so.
    if offset_align == 0 || mem_align == 0 {
        return None;
    }
    let align = offset_align.max(512);
    if !align.is_power_of_two()
        || !mem_align.is_power_of_two()
        || align > MAX_ALIGN
        || mem_align > MAX_ALIGN
        || align > unit
        || mem_align > unit
    {
        return None;
    }
    let direct = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(path)
        .ok()?;
    let (was, is) = (file.metadata().ok()?, direct.metadata().ok()?);
    if (was.dev(), was.ino()) != (is.dev(), is.ino()) {
        return None;
    }
    Some(Direct {
        file: direct,
        align,
        mem_align,
    })
}

/// The name of the file [`try_direct`] makes and removes.
const PROBE: &str = ".direct-probe";

// Every processor a `CoreSet` can hold fits the set the kernel is given for
// a ring's workers (`keep_workers`).
const _: () = assert!(8 * std::mem::size_of::<libc::cpu_set_t>() >= crate::thread::MAX_CORES);

/// Finds by trying whether the files of the directory at `dir` can be
/// written past the page cache: makes a file there, opens it as
/// [`probe_direct`] does, writes one aligned block to it that way, and
/// removes it. The error says why not.
pub(crate) fn try_direct(dir: &Path, unit: usize) -> io::Result<()> {
    let path = dir.join(PROBE);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    let tried = write_direct_block(&file, &path, unit);
    drop(file);
    let removed = fs::remove_file(&path);
    tried.and(removed)
}

/// Writes one block, of zeros, to the start of `file`, open at `path`,
/// past the page cache, if the alignment it takes is no more than `unit`.
fn write_direct_block(file: &fs::File, path: &Path, unit: usize) -> io::Result<()> {
    let Some(direct) = probe_direct(file, path, unit) else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "its file system does not say what a write past the page cache must be aligned \
                 to (statx, STATX_DIOALIGN), or says such a write cannot be made, or asks for \
                 more than the directory's write unit of {unit} bytes"
            ),
        ));
    };
    let mut block = AlignedBuf::new(direct.align, direct.align.max(direct.mem_align));
    let block = block.as_mut_slice();
    direct.file.write_all_at(&block[..direct.align], 0)?;
    direct.file.sync_data()
}

struct InFlight {
    buf: IoBuf,
    /// Where in `buf` the bytes to write start: those before it are not
    /// written.
    from: usize,
    offset: u64,
    /// Bytes of `buf[from..]` already written by earlier, short, writes.
    written: usize,
    /// Whether the completion of the write, and of the sync, of the pair
    /// submitted last has come, or never will.
    write_done: bool,
    sync_done: bool,
    /// Whether the sync of the pair submitted last was cancelled.
    sync_cancelled: bool,
    error: Option<io::Error>,
    /// The number of bytes the last write reported.
    last_write: usize,
    /// A write past the page cache: one entry, its own sync, made from
    /// `buf` where it is on the alignment, otherwise from a copy in the
    /// staging memory.
    direct: bool,
}

impl InFlight {
    /// What is to be written.
    fn data(&self) -> &[u8] {
        &self.buf[self.from..]
    }

    /// Takes what the kernel reported of the write (`WRITE`) or of the sync
    /// (`SYNC`) of the pair submitted last.
    fn completed(&mut self, kind: u64, res: i32) {
        match kind {
            WRITE => {
                self.write_done = true;
                if res < 0 {
                    self.error
                        .get_or_insert_with(|| io::Error::from_raw_os_error(-res));
                } else {
                    self.last_write = res as usize;
                }
            }
            SYNC => {
                self.sync_done = true;
                // A sync cancelled because the write before it failed or
                // came up short is not a failure of its own. Whether that
                // is why is seen once the write's result is in, in
                // `poll_write_sync`: the two come in either order.
                if res == -libc::ECANCELED {
                    self.sync_cancelled = true;
                } else if res < 0 {
                    self.error
                        .get_or_insert_with(|| io::Error::from_raw_os_error(-res));
                }
            }
            _ => {}
        }
    }
}

/// A file whose asynchronous write-and-sync goes through its own io_uring.
///
/// The ring is made at the first asynchronous write, so a file that is only
/// read, or written directly, holds none.
pub(crate) struct UringFile {
    file: fs::File,
    /// The most the ring is set up to do.
    setup: RingSetup,
    /// The ring. Declared before what is registered with it, so that it is
    /// dropped first.
    ring: Option<IoUring>,
    /// What the ring got: `setup`, or less where the kernel refused it.
    got: Option<RingSetup>,
    /// The thread that made the ring, the only one that may use it. `None`
    /// for a ring a test put in place, which any thread may use.
    owner: Option<ThreadId>,
    /// The bell of the thread that made the ring, if the ring watches it.
    /// Declared after the ring, which polls it.
    bell: Option<Arc<Doorbell>>,
    /// Whether the poll on the bell is still armed.
    bell_armed: bool,
    /// Whether the bell rang since the last wait ended.
    bell_rang: bool,
    /// Whether the file opened for direct writes is registered with the
    /// ring, at index 0.
    fixed_file: bool,
    /// Whether the staging memory is registered with the ring, at index 0.
    fixed_buf: bool,
    /// The memory a direct write is made from: the buffer is copied into it.
    staging: Option<AlignedBuf>,
    /// Where the file is, to open it for direct writes; `None` if they were
    /// not asked for.
    direct_path: Option<PathBuf>,
    /// The file opened for direct writes, once looked into: `None` inside
    /// if it cannot be.
    direct: OnceCell<Option<Direct>>,
    /// Its reads past the page cache, where it was given its path.
    direct_read: Option<DirectReader>,
    counters: Arc<Counters>,
    /// Its write unit, its directory's (D501).
    unit: usize,
    in_flight: Option<InFlight>,
    /// The submission queue may hold entries the kernel never took. They
    /// must never run, so the ring takes nothing more.
    spoiled: bool,
    /// Tests only: the most entries the next submission may hand the
    /// kernel: `Some(1)` hands over the write alone.
    #[cfg(test)]
    take_at_most: Option<u32>,
    /// Tests only: the entries handed to the submission queue so far.
    #[cfg(test)]
    pushed: u32,
    /// Tests only: a write goes past the page cache even off the alignment,
    /// for the kernel to refuse it.
    #[cfg(test)]
    misalign: bool,
    /// Tests only: results to report in place of the kernel's own, each for
    /// the next completion of its kind (`WRITE` or `SYNC`). The kernel still
    /// does what it was asked, so it is done with the buffer as always; only
    /// what it says of it is replaced.
    #[cfg(test)]
    fed: std::collections::VecDeque<(u64, i32)>,
    /// Tests only: errors to refuse the next submissions with, each for
    /// one, as the kernel does when it is short of memory (`EAGAIN`) or of
    /// room for completions (`EBUSY`); the kernel takes nothing then.
    #[cfg(test)]
    refuse: std::collections::VecDeque<i32>,
}

impl UringFile {
    /// A file whose ring is set up as `setup` asks, and that writes past the
    /// page cache where it can if `direct_path`, where it is, is given.
    pub(crate) fn new(
        file: fs::File,
        setup: RingSetup,
        direct_path: Option<PathBuf>,
        counters: Arc<Counters>,
        unit: usize,
    ) -> UringFile {
        UringFile {
            file,
            setup,
            ring: None,
            got: None,
            owner: None,
            bell: None,
            bell_armed: false,
            bell_rang: false,
            fixed_file: false,
            fixed_buf: false,
            staging: None,
            direct_path,
            direct: OnceCell::new(),
            direct_read: None,
            counters,
            unit,
            in_flight: None,
            spoiled: false,
            #[cfg(test)]
            take_at_most: None,
            #[cfg(test)]
            pushed: 0,
            #[cfg(test)]
            misalign: false,
            #[cfg(test)]
            fed: std::collections::VecDeque::new(),
            #[cfg(test)]
            refuse: std::collections::VecDeque::new(),
        }
    }

    /// The file opened for direct writes, looked into the first time it is
    /// asked for.
    fn direct(&self) -> Option<&Direct> {
        let path = self.direct_path.as_deref()?;
        self.direct
            .get_or_init(|| {
                let direct = probe_direct(&self.file, path, self.unit);
                if direct.is_none() {
                    self.counters.direct_refused.fetch_add(1, Relaxed);
                }
                direct
            })
            .as_ref()
    }

    /// Whether a write of `len` bytes at `offset` goes past the page cache:
    /// the file can be written so, and both are on its alignment.
    fn goes_direct(&self, offset: u64, len: usize) -> bool {
        let Some(direct) = self.direct() else {
            return false;
        };
        #[cfg(test)]
        if self.misalign {
            return true;
        }
        len > 0
            && len <= MAX_DIRECT
            && offset.is_multiple_of(direct.align as u64)
            && len.is_multiple_of(direct.align)
    }

    /// Makes sure that the calling thread has a ring of its own, with the
    /// file opened for direct writes, and the staging memory, registered
    /// with it where the kernel takes them.
    fn own_ring(&mut self) -> io::Result<()> {
        let me = std::thread::current().id();
        if self.owner.is_some_and(|owner| owner != me) {
            // The ring belongs to the thread that made it. Nothing is in
            // flight, so it can go, and this thread gets one of its own.
            self.ring = None;
            self.got = None;
            self.owner = None;
            self.bell = None;
            self.fixed_file = false;
            self.fixed_buf = false;
        }
        if self.ring.is_some() {
            return Ok(());
        }
        let (ring, got) = build_ring(self.setup, &|_| false)?;
        self.ring = Some(ring);
        self.got = Some(got);
        self.owner = Some(me);
        self.bell_armed = false;
        self.bell_rang = false;
        if let Some(bell) = Doorbell::current() {
            if self.watch(&bell) {
                self.bell = Some(bell);
                self.bell_armed = true;
            } else {
                // Whatever the kernel did not take must never run: the
                // ring is made again, without the bell.
                let (ring, got) = build_ring(self.setup, &|_| false)?;
                self.ring = Some(ring);
                self.got = Some(got);
            }
        }
        if let Some(got) = self.got {
            self.counters.rings[got as usize].fetch_add(1, Relaxed);
        }
        self.keep_workers();
        if let Some(fd) = self.direct().map(|d| d.file.as_raw_fd()) {
            // A registered file saves the kernel looking it up for each
            // write. Without it, each write names the descriptor.
            self.fixed_file = self.ring().submitter().register_files(&[fd]).is_ok();
        }
        self.fixed_buf = self.register_staging();
        Ok(())
    }

    /// Keeps the kernel's threads that work for the ring where the calling
    /// thread asked, if it asked ([`keep_ring_workers_on`]): once, as the
    /// ring is made. Where the kernel refuses, they stay where it put them.
    ///
    /// [`keep_ring_workers_on`]: crate::keep_ring_workers_on
    fn keep_workers(&mut self) {
        let Some(cores) = crate::std_fs::ring_workers_kept_on() else {
            return;
        };
        // A `CoreSet` holds processors below `MAX_CORES`, 1 024, as many as
        // a `cpu_set_t` holds, so the filter below leaves none out: it keeps
        // `CPU_SET` within the set were either to change.
        let room = 8 * std::mem::size_of::<libc::cpu_set_t>();
        // SAFETY: `cpu_set_t` is a plain array of bits, valid when zeroed.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for core in cores.iter().filter(|core| *core < room) {
            // SAFETY: `core` is below the number of bits `set` holds, so
            // the bit set is within it.
            unsafe { libc::CPU_SET(core, &mut set) };
        }
        let counter = match self.ring().submitter().register_iowq_aff(&set) {
            Ok(()) => &self.counters.ring_workers_kept,
            Err(_) => &self.counters.ring_workers_refused,
        };
        counter.fetch_add(1, Relaxed);
    }

    /// Has the ring watch `bell`, with a poll that stays armed and posts a
    /// completion each time the bell rings. Returns whether the kernel took
    /// it.
    fn watch(&mut self, bell: &Doorbell) -> bool {
        let poll = opcode::PollAdd::new(types::Fd(bell.fd()), libc::POLLIN as u32)
            .multi(true)
            .build()
            .user_data(BELL);
        // SAFETY: a poll reads and writes no memory of ours, and the bell's
        // descriptor stays open for as long as the ring: the file keeps the
        // bell, and drops the ring first.
        let queued = unsafe { self.ring().submission().push(&poll).is_ok() };
        queued && matches!(self.ring().submit(), Ok(1))
    }

    /// Registers the staging memory with the ring, if there is any. Returns
    /// whether the kernel took it: it may not, short of memory it may lock,
    /// and then each write names its memory.
    fn register_staging(&self) -> bool {
        let (Some(staging), Some(ring)) = (self.staging.as_ref(), self.ring.as_ref()) else {
            return false;
        };
        let iov = libc::iovec {
            iov_base: staging.as_ptr().cast_mut().cast(),
            iov_len: staging.len(),
        };
        // SAFETY: the memory stays where it is until it is unregistered or
        // the ring is gone: `stage` unregisters it before letting it go, and
        // `ring` is dropped before `staging`, being declared first.
        unsafe { ring.submitter().register_buffers(&[iov]) }.is_ok()
    }

    /// Makes sure the staging memory holds `len` bytes, aligned as the file
    /// asks. Called with nothing in flight.
    fn stage(&mut self, len: usize, align: usize) {
        if self.staging.as_ref().is_some_and(|s| s.len() >= len) {
            return;
        }
        if std::mem::take(&mut self.fixed_buf)
            && self.ring().submitter().unregister_buffers().is_err()
        {
            // The kernel still has it, so it is not let go of.
            std::mem::forget(self.staging.take());
        }
        self.staging = Some(AlignedBuf::new(len.max(STAGING).next_power_of_two(), align));
        self.fixed_buf = self.register_staging();
    }

    /// The ring. It exists from the first asynchronous write on, and nothing
    /// is submitted, collected or waited for before that.
    fn ring(&mut self) -> &mut IoUring {
        self.ring
            .as_mut()
            .expect("the ring is made before the first submission")
    }

    /// Queues a write of what is left of the buffer, linked to a data sync,
    /// and hands both to the kernel; again, a few times, if it refuses them
    /// whole for want of resources ([`UringFile::submit_queued`]).
    ///
    /// On an error nothing is in flight. What the kernel did not take stays
    /// in the queue and must never run, so the ring takes nothing more. If
    /// the kernel takes the write but not the sync, the write is in flight
    /// and comes back as a failure: without its sync it is not durable.
    fn submit_pair(&mut self) -> io::Result<()> {
        let op = self
            .in_flight
            .as_mut()
            .expect("called with an operation in flight");
        // Until the kernel takes them, no completion is to be waited for.
        op.write_done = true;
        op.sync_done = true;
        op.sync_cancelled = false;
        if self.spoiled {
            return Err(io::Error::other(
                "io_uring takes nothing more after a failed submission",
            ));
        }
        let rest = &op.data()[op.written..];
        let len = rest.len().min(1 << 30) as u32;
        let fd = types::Fd(self.file.as_raw_fd());
        let write = opcode::Write::new(fd, rest.as_ptr(), len)
            .offset(op.offset + op.written as u64)
            .build()
            .flags(squeue::Flags::IO_LINK)
            .user_data(WRITE);
        let sync = opcode::Fsync::new(fd)
            .flags(types::FsyncFlags::DATASYNC)
            .build()
            .user_data(SYNC);
        // SAFETY: the write reads from `op.buf`, a heap allocation owned by
        // `self.in_flight` that is neither freed nor changed until both
        // completions have been collected (`poll_write_sync` and `drop` see
        // to that, and leak the buffer if they cannot), and the file
        // descriptor stays open for as long as `self`.
        //
        // The queue is empty unless a submission failed, and it has room for
        // four. Both entries go in or the ring is given up: a write queued
        // alone would go out without its sync.
        let queued = unsafe {
            let mut sq = self.ring().submission();
            sq.is_empty() && sq.push(&write).is_ok() && sq.push(&sync).is_ok()
        };
        if !queued {
            self.spoiled = true;
            return Err(io::Error::other("io_uring submission queue full"));
        }
        #[cfg(test)]
        {
            self.pushed += 2;
        }
        let taken = match self.submit_queued() {
            Ok(taken) => taken,
            Err(e) => {
                self.spoiled = true;
                return Err(e);
            }
        };
        let op = self
            .in_flight
            .as_mut()
            .expect("called with an operation in flight");
        match taken {
            0 => {
                self.spoiled = true;
                Err(io::Error::other(
                    "io_uring took neither the write nor its sync",
                ))
            }
            1 => {
                self.spoiled = true;
                op.write_done = false;
                op.error.get_or_insert_with(|| {
                    io::Error::other("io_uring took the write but not its sync")
                });
                Ok(())
            }
            _ => {
                op.write_done = false;
                op.sync_done = false;
                Ok(())
            }
        }
    }

    /// Copies the buffer into the staging memory and hands the kernel one
    /// write of it, past the page cache, that is its own sync (`RWF_DSYNC`);
    /// again, a few times, if it refuses it for want of resources.
    ///
    /// On an error nothing is in flight. What the kernel did not take stays
    /// in the queue and must never run, so the ring takes nothing more.
    fn submit_direct(&mut self) -> io::Result<()> {
        let (fd, align) = {
            let direct = self.direct().expect("a direct write has a direct file");
            (direct.file.as_raw_fd(), mem_align(direct))
        };
        let op = self
            .in_flight
            .as_mut()
            .expect("called with an operation in flight");
        // Until the kernel takes it, no completion is to be waited for, and
        // the write is its own sync.
        op.write_done = true;
        op.sync_done = true;
        let (offset, len) = (op.offset, op.data().len());
        let in_place = op.data().as_ptr().addr().is_multiple_of(align);
        if self.spoiled {
            return Err(io::Error::other(
                "io_uring takes nothing more after a failed submission",
            ));
        }
        // Written from where it is, where it is on the alignment, and
        // otherwise from a copy in the staging memory. The memory of the
        // buffer is not registered with the ring: it is the caller's, which
        // may let it go between writes, and the kernel would go on writing
        // from the pages it registered.
        let ptr = if in_place {
            op.data().as_ptr()
        } else {
            self.stage(len, align);
            let (Some(staging), Some(op)) = (self.staging.as_mut(), self.in_flight.as_ref()) else {
                unreachable!("staged, with an operation in flight");
            };
            staging.as_mut_slice()[..len].copy_from_slice(op.data());
            self.counters.direct_staged.fetch_add(1, Relaxed);
            staging.as_ptr()
        };
        let len32 = len as u32;
        let entry = match (self.fixed_buf && !in_place, self.fixed_file) {
            (true, true) => opcode::WriteFixed::new(types::Fixed(0), ptr, len32, 0)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (true, false) => opcode::WriteFixed::new(types::Fd(fd), ptr, len32, 0)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (false, true) => opcode::Write::new(types::Fixed(0), ptr, len32)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (false, false) => opcode::Write::new(types::Fd(fd), ptr, len32)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
        }
        .user_data(WRITE);
        // SAFETY: the write reads either the operation's buffer, a heap
        // allocation owned by `self.in_flight`, or the staging memory, owned
        // by `self.staging`, and neither is changed nor let go of until its
        // completion is collected: `stage` runs only with nothing in flight,
        // and where the completion is not collected, because
        // `poll_write_sync` is called on a thread other than the ring's or
        // because `abandon` (which `drop` calls) cannot drain the ring, both
        // the operation's buffer and, for a direct write, the staging memory
        // are leaked, never freed, and the file takes no more writes; the
        // file it writes to, registered or not, stays open for as long as
        // the ring.
        let queued = unsafe {
            let mut sq = self.ring().submission();
            sq.is_empty() && sq.push(&entry).is_ok()
        };
        if !queued {
            self.spoiled = true;
            return Err(io::Error::other("io_uring submission queue full"));
        }
        #[cfg(test)]
        {
            self.pushed += 1;
        }
        let taken = match self.submit_queued() {
            Ok(taken) => taken,
            Err(e) => {
                self.spoiled = true;
                return Err(e);
            }
        };
        if taken == 0 {
            self.spoiled = true;
            return Err(io::Error::other("io_uring did not take the write"));
        }
        let op = self
            .in_flight
            .as_mut()
            .expect("called with an operation in flight");
        op.write_done = false;
        Ok(())
    }

    /// Hands the queued entries to the kernel, and returns how many it took.
    /// A call the kernel refuses for want of memory (`EAGAIN`) or of room
    /// for completions (`EBUSY`) takes none, and the entries stay queued:
    /// the completions there are collected and, for want of memory, the
    /// thread pauses, and the same entries are entered again, up to
    /// [`RESUBMITS`] times, each pause twice the one before. Nothing is
    /// queued again, so nothing can run twice. A call that takes some
    /// entries and not all is not made again: what is left is no longer
    /// linked to what was taken. Any other error, or a refusal past the
    /// bound, is returned, and the ring is given up. Each entry made again,
    /// and the time paused for it, is counted for the thread
    /// ([`resubmits`](crate::resubmits)).
    fn submit_queued(&mut self) -> io::Result<usize> {
        let mut refused = 0;
        let mut pause = RESUBMIT_PAUSE;
        loop {
            match self.submit() {
                Ok(taken) => return Ok(taken),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if refused < RESUBMITS => {
                    let errno = e.raw_os_error();
                    if errno != Some(libc::EAGAIN) && errno != Some(libc::EBUSY) {
                        return Err(e);
                    }
                    refused += 1;
                    self.collect();
                    let mut paused = Duration::ZERO;
                    if errno == Some(libc::EAGAIN) {
                        let began = Instant::now();
                        std::thread::sleep(pause);
                        paused = began.elapsed();
                        pause *= 2;
                    }
                    crate::std_fs::note_resubmit(paused);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Hands the queued entries to the kernel. Returns how many it took.
    #[cfg(not(test))]
    fn submit(&mut self) -> io::Result<usize> {
        self.ring().submit()
    }

    #[cfg(test)]
    fn submit(&mut self) -> io::Result<usize> {
        if let Some(errno) = self.refuse.pop_front() {
            return Err(io::Error::from_raw_os_error(errno));
        }
        match self.take_at_most.take() {
            None => self.ring().submit(),
            // SAFETY: the arguments ask the kernel to take `n` queued
            // entries and wait for nothing.
            Some(n) => unsafe {
                self.ring()
                    .submitter()
                    .enter::<libc::sigset_t>(n, 0, 0, None)
            },
        }
    }

    /// Whether the calling thread may use the ring.
    fn on_owner(&self) -> bool {
        self.owner
            .is_none_or(|owner| owner == std::thread::current().id())
    }

    /// Reads completions that have arrived.
    fn collect(&mut self) {
        let Some(ring) = self.ring.as_mut() else {
            return;
        };
        // A ring that leaves the work of finishing completions to its thread
        // flags when there is some; entering the kernel does it. Only the
        // owner can, and only the owner collects.
        if ring.submission().taskrun() {
            // SAFETY: the kernel is asked to take nothing and to wait for
            // nothing.
            let _ = unsafe {
                ring.submitter()
                    .enter::<libc::sigset_t>(0, 0, EnterFlags::GETEVENTS.bits(), None)
            };
        }
        let mut op = self.in_flight.as_mut();
        for cqe in ring.completion() {
            let res = cqe.result();
            if cqe.user_data() == BELL {
                // The bell rang, or its poll ended; either way the thread
                // has something to look at.
                self.bell_rang = true;
                if !cqueue::more(cqe.flags()) {
                    self.bell_armed = false;
                }
                continue;
            }
            let Some(op) = op.as_deref_mut() else {
                continue;
            };
            #[cfg(test)]
            let res = match self
                .fed
                .iter()
                .position(|(kind, _)| *kind == cqe.user_data())
            {
                Some(at) => self.fed.remove(at).map_or(res, |(_, fed)| fed),
                None => res,
            };
            op.completed(cqe.user_data(), res);
        }
    }
}

impl File for UringFile {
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

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.direct_read {
            Some(reader) => reader.read(&self.file, offset, buf, &self.counters),
            None => Err(crate::direct_read::no_path()),
        }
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
        self.file.sync_data()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.begin_write_sync_from(offset, buf, 0, 0)
    }

    /// Writes `buf[from..]` from where it is if it goes past the page cache
    /// and is on [`File::direct_mem_align`], and counts `pad` as padding.
    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        if self.in_flight.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if from > buf.len() || pad > buf.len() - from {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a write that starts, or has its padding start, past the end of its buffer",
            ));
        }
        self.own_ring()?;
        let direct = self.goes_direct(offset, buf.len() - from);
        self.in_flight = Some(InFlight {
            buf,
            from,
            offset,
            written: 0,
            write_done: false,
            sync_done: false,
            sync_cancelled: false,
            error: None,
            last_write: 0,
            direct,
        });
        let submitted = if direct {
            self.submit_direct()
        } else {
            self.submit_pair()
        };
        if let Err(e) = submitted {
            self.abandon();
            return Err(e);
        }
        let way = if direct {
            &self.counters.direct_writes
        } else {
            &self.counters.paired_writes
        };
        way.fetch_add(1, Relaxed);
        if pad > 0 {
            self.counters.padding_bytes.fetch_add(pad as u64, Relaxed);
        }
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.in_flight.as_ref()?;
        if !self.on_owner() {
            // The completion may never come to this thread, so rather than
            // wait for it forever the write fails. The kernel may still be
            // using the buffer, and for a direct write the staging memory
            // it may have been copied to, so both are left to it, as
            // `abandon` leaves them, and the ring takes nothing more.
            let op = self.in_flight.take()?;
            std::mem::forget(op.buf);
            if op.direct {
                std::mem::forget(self.staging.take());
                self.fixed_buf = false;
            }
            self.spoiled = true;
            return Some((
                IoBuf::new(),
                Err(io::Error::other(
                    "a write was collected on a thread other than the one that began it",
                )),
            ));
        }
        self.collect();
        let op = self.in_flight.as_mut()?;
        if !(op.write_done && op.sync_done) {
            return None;
        }
        if op.direct {
            let op = self.in_flight.take()?;
            let result = match op.error {
                Some(e) => Err(e),
                None if op.last_write == op.data().len() => Ok(()),
                // A direct write is made whole or not at all: one cut short
                // is not finished, and the log stops (D404).
                None => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "a direct write was cut short",
                )),
            };
            return Some((op.buf, result));
        }
        if op.error.is_none() {
            op.written += op.last_write;
            let stalled = op.last_write == 0;
            op.last_write = 0;
            if op.written < op.data().len() {
                // A short write: the linked sync was cancelled. Write the
                // rest, with a new sync behind it.
                if stalled {
                    op.error = Some(io::ErrorKind::WriteZero.into());
                } else if let Err(e) = self.submit_pair() {
                    return Some((self.abandon(), Err(e)));
                } else {
                    return None;
                }
            } else if op.sync_cancelled {
                // The write was whole, so the sync was not cancelled on its
                // account, and no sync has run since the last of the bytes
                // went out: they are not durable. The write fails and
                // nothing is synced again, as after a sync that failed
                // (DX11302).
                op.error = Some(io::Error::other(
                    "the sync behind a write that was whole was cancelled",
                ));
            }
        }
        let op = self.in_flight.take()?;
        let result = match op.error {
            Some(e) => Err(e),
            None => Ok(()),
        };
        Some((op.buf, result))
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.wait_in_ring(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.in_flight.is_some() && self.bell_armed && self.can_wait_in_ring()
    }

    fn direct_align(&self) -> usize {
        self.direct().map_or(1, |direct| direct.align)
    }

    /// The directory's unit, whichever way the file writes: its direct
    /// writes are made only where their alignment is no more than that. A
    /// device that takes writes of 512 bytes past the cache may still write
    /// a physical block of 4 KiB whole, which the unit covers.
    fn write_unit(&self) -> usize {
        self.unit
    }

    fn direct_mem_align(&self) -> usize {
        self.direct().map_or(1, mem_align)
    }
}

/// What the memory a write past the page cache is made from is aligned to:
/// what the file system asks, and at least a page, which keeps a write of a
/// few blocks on as few pages as it can be.
fn mem_align(direct: &Direct) -> usize {
    direct.mem_align.max(4096)
}

/// The alignment of a read past the page cache of `file`, open at `path`:
/// of its offset and length, and of its memory, as
/// [`File::direct_align`] and [`File::direct_mem_align`] are of a write
/// past it, from what the file system states ([`probe_direct`]). `None`
/// where it states none, or asks for more than `unit`, the file's write
/// unit. The direct read takes its alignment here alone.
pub(crate) fn direct_read_unit(
    file: &fs::File,
    path: &Path,
    unit: usize,
) -> Option<(usize, usize)> {
    probe_direct(file, path, unit).map(|direct| (direct.align, mem_align(&direct)))
}

impl UringFile {
    /// Reads the file past the page cache through `reader`.
    pub(crate) fn read_direct_with(&mut self, reader: DirectReader) {
        self.direct_read = Some(reader);
    }
}

/// The longest a wait in a ring without a bell lasts. Unparking the thread
/// does not end it, so whatever else the thread is waiting for, such as a
/// request to take, waits this long at most.
const RING_WAIT: Duration = Duration::from_micros(10);

/// The longest a wait in a ring with a bell lasts, whatever it is asked:
/// the kernel takes no timeout beyond what a `timespec` holds.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

impl UringFile {
    /// Whether the calling thread can wait in the ring: it made the ring,
    /// the ring took no failed submission, and its kernel takes a timeout.
    /// A wait through the ring hands the kernel whatever is queued, and
    /// after a failed submission something the kernel never took may be,
    /// which must never run.
    fn can_wait_in_ring(&self) -> bool {
        !self.spoiled
            && self.on_owner()
            && self
                .ring
                .as_ref()
                .is_some_and(|ring| ring.params().is_feature_ext_arg())
    }

    /// Waits in the kernel for the completions still owed, for at most
    /// `timeout`. A ring that watches the thread's bell waits until the
    /// next completion or the bell; one that does not, for at most
    /// [`RING_WAIT`]. Nothing but the kernel wakes the thread when the
    /// completions come, so parking would sleep the whole timeout every
    /// time.
    fn wait_in_ring(&mut self, timeout: Duration) {
        self.collect();
        // The bell rang since the last wait: whoever rang it has something
        // for this thread, which looks at once.
        if std::mem::take(&mut self.bell_rang) {
            return;
        }
        let Some(op) = self.in_flight.as_ref() else {
            return;
        };
        let owed = usize::from(!op.write_done) + usize::from(!op.sync_done);
        if owed == 0 {
            return;
        }
        if !self.can_wait_in_ring() || !self.ring().submission().is_empty() {
            std::thread::park_timeout(timeout);
            return;
        }
        let with_bell = self.bell_armed;
        let (want, timeout) = if with_bell {
            // The bell's completion counts as one, so the wait is for one:
            // the next completion of the write, or the bell.
            (1, timeout.min(LONGEST_WAIT))
        } else {
            (owed, timeout.min(RING_WAIT))
        };
        let ts = types::Timespec::from(timeout);
        let args = types::SubmitArgs::new().timespec(&ts);
        // Returns once the completions are in, at the timeout (ETIME), or on
        // a signal. Whatever it returns, `poll_write_sync` says how things
        // stand.
        let _ = self.ring().submitter().submit_with_args(want, &args);
        if with_bell {
            // A ring that ended this wait is taken by it; one that comes
            // later ends the next wait at once.
            self.collect();
            self.bell_rang = false;
        }
    }

    /// Blocks until the kernel holds no reference to the buffer in flight.
    /// Returns whether that was achieved. It hands the kernel nothing: what
    /// the kernel has not taken by now must never run.
    fn drain(&mut self) -> bool {
        loop {
            self.collect();
            let Some(op) = self.in_flight.as_ref() else {
                return true;
            };
            if op.write_done && op.sync_done {
                return true;
            }
            // The kernel finishes completions for the ring's own thread.
            if !self.on_owner() {
                return false;
            }
            // SAFETY: the kernel is asked to take nothing and to wait for
            // one completion.
            let waited = unsafe {
                self.ring().submitter().enter::<libc::sigset_t>(
                    0,
                    1,
                    EnterFlags::GETEVENTS.bits(),
                    None,
                )
            };
            match waited {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
    }

    /// Gives up on the operation in flight and returns its buffer, once the
    /// kernel is done with it. If that cannot be established the buffer is
    /// leaked, because freeing memory the kernel may still read is worse.
    fn abandon(&mut self) -> IoBuf {
        let drained = self.drain();
        match self.in_flight.take() {
            Some(op) if drained => op.buf,
            Some(op) => {
                std::mem::forget(op.buf);
                if op.direct {
                    // The kernel may still read the staging memory too.
                    std::mem::forget(self.staging.take());
                    self.fixed_buf = false;
                }
                self.spoiled = true;
                IoBuf::new()
            }
            None => IoBuf::new(),
        }
    }
}

impl Drop for UringFile {
    fn drop(&mut self) {
        if self.in_flight.is_some() {
            drop(self.abandon());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::std_fs::StdStats;
    use std::time::{Duration, Instant};

    /// A file of its own in a directory of its own, or `None` where this
    /// process may not use io_uring and nobody said it would.
    fn file(tag: &str) -> Option<(PathBuf, UringFile)> {
        file_under(&std::env::temp_dir(), tag, false)
    }

    /// As [`file`], in a directory under `base`, and writing past the page
    /// cache where it can if `direct`.
    fn file_under(base: &Path, tag: &str, direct: bool) -> Option<(PathBuf, UringFile)> {
        if !available() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "io_uring was expected, and is not available"
            );
            return None;
        }
        let dir = base.join(format!("zr-uring-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let direct = direct.then_some(path);
        let unit = crate::unit::unit_of_dir(&dir);
        Some((
            dir,
            UringFile::new(f, RingSetup::default(), direct, Arc::default(), unit),
        ))
    }

    /// What the file system holding `path` is known to say of direct
    /// writes: `Some(true)` for one that reports their alignment (ext4 and
    /// XFS, from Linux 6.1), `Some(false)` for tmpfs, which does not, and
    /// `None` for any other.
    fn reports_direct(path: &Path) -> Option<bool> {
        use std::os::unix::ffi::OsStrExt;
        const EXT4: i64 = 0xef53;
        const XFS: i64 = 0x5846_5342;
        const TMPFS: i64 = 0x0102_1994;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut st = MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `statfs` reads the name, which ends in a NUL and lives
        // across the call, and fills the struct it is given.
        if unsafe { libc::statfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: all zeros is a valid `statfs`, and the call filled it.
        let st = unsafe { st.assume_init() };
        #[allow(
            clippy::unnecessary_cast,
            reason = "the field is of another type on other targets"
        )]
        match st.f_type as i64 {
            EXT4 | XFS => Some(kernel_at_least(6, 1)),
            TMPFS => Some(false),
            _ => None,
        }
    }

    /// Checks that the file holds `want` from its start.
    fn assert_reads(f: &UringFile, want: &[u8]) {
        let mut back = vec![0u8; want.len()];
        assert_eq!(f.read_at(0, &mut back).unwrap(), want.len());
        assert!(back == want, "the file does not hold what was written");
    }

    /// Waits for the write and sync in flight, for at most five seconds.
    fn finish(f: &mut UringFile) -> Option<io::Result<()>> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Some((_, result)) = f.poll_write_sync() {
                return Some(result);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        None
    }

    /// Whether the kernel is at least version `major.minor`.
    fn kernel_at_least(major: u32, minor: u32) -> bool {
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let mut parts = release
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|p| p.parse::<u32>().ok());
        (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (major, minor)
    }

    /// The setup a ring asking for `asked` gets from this kernel: the most,
    /// at or below it, that the kernel's version knows.
    fn expected(asked: RingSetup) -> RingSetup {
        let mut level = asked;
        loop {
            let (major, minor) = match level {
                RingSetup::Plain => return level,
                RingSetup::Cooperative => (5, 19),
                RingSetup::SingleIssuer => (6, 0),
                RingSetup::Deferred => (6, 1),
            };
            if kernel_at_least(major, minor) {
                return level;
            }
            level = level.lower().expect("plain returns above");
        }
    }

    const SETUPS: [RingSetup; 4] = [
        RingSetup::Plain,
        RingSetup::Cooperative,
        RingSetup::SingleIssuer,
        RingSetup::Deferred,
    ];

    /// Waits on the file until its write and sync are done, for at most ten
    /// seconds.
    fn wait_done(f: &mut UringFile) -> io::Result<()> {
        let start = Instant::now();
        loop {
            f.wait_write_sync(Duration::from_secs(10));
            if let Some((_, result)) = f.poll_write_sync() {
                return result;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never done");
        }
    }

    #[test]
    fn a_setup_the_kernel_refuses_gives_way_to_each_one_below_it_in_turn() {
        if file("refuse").is_none() {
            return;
        }
        let (_, got) = build_ring(RingSetup::Deferred, &|s| s > RingSetup::Cooperative).unwrap();
        assert_eq!(got, RingSetup::Cooperative);
        let (_, got) = build_ring(RingSetup::SingleIssuer, &|s| s != RingSetup::Plain).unwrap();
        assert_eq!(got, RingSetup::Plain);
        let Err(refused) = build_ring(RingSetup::Deferred, &|_| true) else {
            panic!("a ring was made with every setup refused");
        };
        assert_eq!(refused.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn a_ring_gets_the_most_its_kernel_knows_up_to_what_it_asks_for() {
        if file("most").is_none() {
            return;
        }
        for asked in SETUPS {
            let (_, got) = build_ring(asked, &|_| false).unwrap();
            assert_eq!(got, expected(asked), "asked for {asked:?}");
        }
    }

    #[test]
    fn writes_and_waits_work_on_a_ring_of_every_setup() {
        for setup in SETUPS {
            let Some((dir, mut f)) = file(&format!("setup-{setup:?}")) else {
                return;
            };
            f.setup = setup;
            for round in 0..20u8 {
                f.begin_write_sync(u64::from(round) * 4096, vec![round; 4096])
                    .unwrap();
                wait_done(&mut f).unwrap();
            }
            assert_eq!(f.got, Some(expected(setup)));
            let mut back = vec![0u8; 20 * 4096];
            assert_eq!(f.read_at(0, &mut back).unwrap(), back.len());
            for (i, chunk) in back.chunks(4096).enumerate() {
                assert!(chunk.iter().all(|b| usize::from(*b) == i), "{setup:?}");
            }
            drop(f);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_file_written_on_another_thread_gets_a_ring_there() {
        let Some((dir, mut f)) = file("moved") else {
            return;
        };
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        wait_done(&mut f).unwrap();
        let first = f.owner;
        let mut f = std::thread::spawn(move || {
            f.begin_write_sync(4096, vec![2; 4096]).unwrap();
            wait_done(&mut f).unwrap();
            f
        })
        .join()
        .unwrap();
        assert_ne!(f.owner, first);
        let mut back = vec![0u8; 8192];
        assert_eq!(f.read_at(0, &mut back).unwrap(), 8192);
        assert!(back[..4096].iter().all(|b| *b == 1));
        assert!(back[4096..].iter().all(|b| *b == 2));
        // And back on this thread, a ring of its own again.
        f.begin_write_sync(8192, vec![3; 4096]).unwrap();
        wait_done(&mut f).unwrap();
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_write_collected_on_another_thread_fails_rather_than_wait_forever() {
        let Some((dir, mut f)) = file("stray") else {
            return;
        };
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        let (first, again, mut f) = std::thread::spawn(move || {
            let first = f.poll_write_sync().map(|(_, result)| result);
            let again = f.poll_write_sync().is_none();
            (first, again, f)
        })
        .join()
        .unwrap();
        assert!(first.expect("an answer at once").is_err());
        assert!(again, "the failure is reported once");
        assert!(
            f.begin_write_sync(4096, vec![2; 4096]).is_err(),
            "after a write whose fate is unknown the file takes no more"
        );
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_direct_write_made_from_a_copy_and_collected_on_another_thread_leaves_the_copy_to_the_kernel()
     {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "stray-copy", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            return;
        };
        // One byte off the alignment of memory, so made from a copy.
        let mem = f.direct_mem_align();
        let mut buf: IoBuf = Vec::with_capacity(align + 2 * mem);
        let from = (mem - buf.as_ptr().addr() % mem) % mem + 1;
        buf.resize(from, 0);
        buf.extend(vec![1; align]);
        f.begin_write_sync_from(0, buf, from, 0).unwrap();
        assert_eq!(f.counters.snapshot().direct_staged, 1);
        assert!(f.staging.is_some());
        let (first, f) = std::thread::spawn(move || {
            let first = f.poll_write_sync().map(|(_, result)| result);
            (first, f)
        })
        .join()
        .unwrap();
        assert!(first.expect("an answer at once").is_err());
        // The kernel may still be reading the copy: the file no longer holds
        // it, so it is not freed when the file goes, and it is no longer
        // taken to be registered.
        assert!(f.staging.is_none(), "the copy would be freed with the file");
        assert!(!f.fixed_buf);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_system_says_what_direct_writes_must_be_aligned_to_or_says_nothing() {
        for base in [std::env::temp_dir(), PathBuf::from("/dev/shm")] {
            if !base.is_dir() {
                continue;
            }
            let Some((dir, f)) = file_under(&base, "probe", true) else {
                return;
            };
            let probed = f.direct().map(|d| (d.align, d.mem_align));
            let known = reports_direct(&base);
            println!("{}: {probed:?}, expected {known:?}", base.display());
            match known {
                Some(true) => {
                    let (align, mem_align) = probed.expect("this file system says");
                    assert!(align >= 512 && align.is_power_of_two());
                    assert!(mem_align.is_power_of_two());
                }
                Some(false) => assert!(probed.is_none()),
                None => {}
            }
            assert_eq!(f.direct_align(), probed.map_or(1, |(align, _)| align));
            let refused = u64::from(probed.is_none());
            assert_eq!(f.counters.snapshot().direct_refused, refused);
            drop(f);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The build server's ext4 says 512 for direct writes; the unit stays
    /// at least 4 KiB and the page size, and covers the device's physical
    /// block, whatever the alignment says.
    #[test]
    fn a_direct_alignment_of_512_does_not_make_a_unit_of_512() {
        for (tag, asked) in [("unit-direct", true), ("unit-cached", false)] {
            let Some((dir, f)) = file_under(&std::env::temp_dir(), tag, asked) else {
                return;
            };
            let unit = f.write_unit();
            println!("{tag}: direct {}, unit {unit}", f.direct_align());
            assert!(unit.is_power_of_two());
            assert!(unit >= crate::MIN_WRITE_UNIT.max(crate::page_size()));
            assert!(unit >= f.direct_align());
            // On the unit, a read or a write meets every alignment the
            // direct path asks for, of its offset, its length and its memory.
            assert_eq!(unit % f.direct_align(), 0);
            assert_eq!(unit % f.direct_mem_align(), 0);
            assert_eq!(unit, crate::unit::unit_of_dir(&dir));
            // A unit below the alignment its file system asks for, which no
            // directory has, keeps the file off the direct path.
            let path = dir.join("log");
            if probe_direct(&f.file, &path, unit).is_some() {
                assert!(probe_direct(&f.file, &path, 256).is_none());
            }
            drop(f);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_file_not_asked_to_write_past_the_page_cache_does_not_look_into_it() {
        let Some((dir, f)) = file("not-asked") else {
            return;
        };
        assert_eq!(f.direct_align(), 1);
        assert!(f.direct.get().is_none(), "nothing was looked into");
        assert_eq!(f.counters.snapshot(), StdStats::default());
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_path_that_names_another_file_is_not_opened_for_direct_writes() {
        let Some((dir, f)) = file("other") else {
            return;
        };
        let other = dir.join("other");
        fs::write(&other, b"").unwrap();
        assert!(probe_direct(&f.file, &other, f.unit).is_none());
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_system_that_says_nothing_of_direct_writes_is_written_through_the_page_cache() {
        let shm = Path::new("/dev/shm");
        if !shm.is_dir() || reports_direct(shm) != Some(false) {
            return;
        }
        let Some((dir, mut f)) = file_under(shm, "cache", true) else {
            return;
        };
        assert_eq!(f.direct_align(), 1);
        let mut want = Vec::new();
        for round in 0..4u8 {
            f.begin_write_sync(want.len() as u64, vec![round; 4096])
                .unwrap();
            wait_done(&mut f).unwrap();
            want.extend([round; 4096]);
        }
        assert_reads(&f, &want);
        let stats = f.counters.snapshot();
        assert_eq!(stats.direct_refused, 1, "looked into once");
        assert_eq!((stats.direct_writes, stats.paired_writes), (0, 4));
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writes_on_the_alignment_go_past_the_page_cache_and_others_through_it() {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "direct", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            return;
        };
        // What the page cache holds of the file's start is written again
        // past it, and a read sees the new bytes.
        f.write_at(0, &[9; 512]).unwrap();
        f.sync().unwrap();
        let mut want = Vec::new();
        f.begin_write_sync(0, vec![1; align]).unwrap();
        wait_done(&mut f).unwrap();
        want.extend(vec![1; align]);
        // More than the staging memory first made holds, from memory off
        // the alignment, so that it is copied there.
        let big = (STAGING + align).next_multiple_of(align);
        let mut off = vec![0; big + 1];
        off[1..].fill(2);
        f.begin_write_sync_from(want.len() as u64, off, 1, 0)
            .unwrap();
        wait_done(&mut f).unwrap();
        want.extend(vec![2; big]);
        assert!(f.staging.as_ref().unwrap().len() >= big);
        // Off the alignment, in length and then in offset.
        f.begin_write_sync(want.len() as u64, vec![3; 100]).unwrap();
        wait_done(&mut f).unwrap();
        want.extend([3; 100]);
        f.begin_write_sync(want.len() as u64, vec![4; align])
            .unwrap();
        wait_done(&mut f).unwrap();
        want.extend(vec![4; align]);
        assert_reads(&f, &want);
        let stats = f.counters.snapshot();
        assert_eq!((stats.direct_writes, stats.paired_writes), (2, 2));
        assert_eq!(stats.direct_refused, 0);
        println!(
            "alignment {align}, file registered {}, memory registered {}",
            f.fixed_file, f.fixed_buf
        );
        drop(f);
        // What went past the cache is in the file for whoever opens it.
        let mut back = vec![0u8; want.len()];
        fs::File::open(dir.join("log"))
            .unwrap()
            .read_exact_at(&mut back, 0)
            .unwrap();
        assert!(back == want);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Waits for the write and sync in flight, for at most ten seconds, and
    /// gives back the buffer with the result.
    fn wait_back(f: &mut UringFile) -> (IoBuf, io::Result<()>) {
        let start = Instant::now();
        loop {
            f.wait_write_sync(Duration::from_secs(10));
            if let Some(done) = f.poll_write_sync() {
                return done;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never done");
        }
    }

    #[test]
    fn a_direct_write_from_memory_on_the_alignment_is_made_from_where_it_is_and_any_other_from_a_copy()
     {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "in-place", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            assert_eq!(f.direct_mem_align(), 1);
            return;
        };
        let mem = f.direct_mem_align();
        assert!(mem >= 4096 && mem.is_power_of_two(), "{mem}");
        let mut want = Vec::new();
        // On the alignment, one byte off it, and on it again; each buffer
        // led by bytes that are not written.
        for (round, off) in [(1u8, 0usize), (2, 1), (3, 0)] {
            let mut buf: IoBuf = Vec::with_capacity(2 * align + 2 * mem);
            let from = (mem - buf.as_ptr().addr() % mem) % mem + off;
            buf.resize(from, 0xee);
            buf.extend(vec![round; 2 * align]);
            let (at, staged) = (buf.as_ptr(), f.counters.snapshot().direct_staged);
            f.begin_write_sync_from(want.len() as u64, buf, from, align / 2)
                .unwrap();
            let (back, result) = wait_back(&mut f);
            result.unwrap();
            want.extend(vec![round; 2 * align]);
            assert_eq!(back.as_ptr(), at, "the same buffer comes back");
            assert_eq!(back.len(), from + 2 * align);
            assert!(back[..from].iter().all(|&b| b == 0xee));
            let copied = f.counters.snapshot().direct_staged - staged;
            assert_eq!(copied, u64::from(off != 0), "round {round}");
        }
        assert_reads(&f, &want);
        let stats = f.counters.snapshot();
        assert_eq!((stats.direct_writes, stats.paired_writes), (3, 0));
        assert_eq!(stats.padding_bytes, 3 * (align / 2) as u64);
        // A start, or padding, past the end of the buffer is refused, and
        // leaves nothing in flight.
        for (from, pad) in [(5, 0), (2, 3)] {
            let refused = f.begin_write_sync_from(0, vec![1; 4], from, pad);
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert!(f.poll_write_sync().is_none());
        }
        assert_eq!(f.counters.snapshot().direct_writes, 3);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_direct_write_works_with_or_without_the_file_and_the_memory_registered() {
        let Some((dir, mut f)) = file_under(&std::env::temp_dir(), "unregistered", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            return;
        };
        f.begin_write_sync(0, vec![1; align]).unwrap();
        wait_done(&mut f).unwrap();
        let (file_taken, buf_taken) = (f.fixed_file, f.fixed_buf);
        let mut want = vec![1; align];
        for (round, (fixed_file, fixed_buf)) in
            [(true, true), (true, false), (false, true), (false, false)]
                .into_iter()
                .enumerate()
        {
            if (fixed_file && !file_taken) || (fixed_buf && !buf_taken) {
                continue;
            }
            // Leaving what the kernel holds registered, and naming the file
            // and the memory plainly instead.
            f.fixed_file = fixed_file;
            f.fixed_buf = fixed_buf;
            let byte = round as u8 + 2;
            f.begin_write_sync(want.len() as u64, vec![byte; align])
                .unwrap();
            wait_done(&mut f).unwrap();
            want.extend(vec![byte; align]);
        }
        assert_reads(&f, &want);
        let stats = f.counters.snapshot();
        assert_eq!(stats.paired_writes, 0);
        assert_eq!(stats.direct_writes as usize, want.len() / align);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_direct_write_is_reported_once_and_never_made_again() {
        let Some((dir, mut f)) = file_under(&std::env::temp_dir(), "fails", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            return;
        };
        f.begin_write_sync(0, vec![1; align]).unwrap();
        wait_done(&mut f).unwrap();
        let pushed = f.pushed;
        // Off the alignment, yet sent past the page cache: the kernel
        // refuses it.
        f.misalign = true;
        f.begin_write_sync(1, vec![2; 100]).unwrap();
        let failed = wait_done(&mut f).unwrap_err();
        assert_eq!(failed.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(f.pushed, pushed + 1, "one entry, and none after it");
        assert!(
            f.poll_write_sync().is_none(),
            "the failure is reported once"
        );
        f.wait_write_sync(Duration::from_millis(1));
        assert_eq!(f.pushed, pushed + 1);
        assert_reads(&f, &vec![1; align]);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A file whose writes go into a pipe that is full, so that the next
    /// write waits until the pipe is read, and the pipe's read end with the
    /// number of bytes to read to make room.
    fn stuck_pipe(setup: RingSetup) -> (UringFile, fs::File, usize) {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: `pipe2` fills the two descriptors it is given.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: both descriptors are new, and nothing else owns them.
        let (read, mut write) =
            unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) };
        // SAFETY: asks for the pipe's size, and touches no memory.
        let size = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
        assert!(size > 0);
        let size = size as usize;
        write.write_all(&vec![0u8; size]).unwrap();
        let file = UringFile::new(write, setup, None, Arc::default(), crate::MIN_WRITE_UNIT);
        (file, read, size)
    }

    #[test]
    fn a_wait_in_a_ring_that_watches_the_bell_ends_when_another_thread_rings_it() {
        if file("bell").is_none() {
            return;
        }
        let bell = Doorbell::install().expect("a bell");
        for setup in SETUPS {
            // Rings left over from the last round would end the first wait.
            bell.wait(Duration::ZERO);
            let (mut f, mut read, full) = stuck_pipe(setup);
            f.begin_write_sync(0, vec![1; 4096]).unwrap();
            assert!(f.wait_ends_on_bell(), "{setup:?}");
            // Nobody rings: the wait lasts its time.
            let start = Instant::now();
            f.wait_write_sync(Duration::from_millis(100));
            let waited = start.elapsed();
            assert!(waited >= Duration::from_millis(50), "{setup:?}: {waited:?}");
            // Rung from another thread while it waits: it ends.
            let ringer = bell.clone();
            let thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                ringer.ring();
            });
            let start = Instant::now();
            f.wait_write_sync(Duration::from_secs(30));
            let waited = start.elapsed();
            thread.join().unwrap();
            assert!(waited < Duration::from_secs(10), "{setup:?}: {waited:?}");
            // Rung before the wait: it ends at once.
            bell.ring();
            let start = Instant::now();
            f.wait_write_sync(Duration::from_secs(30));
            let waited = start.elapsed();
            assert!(waited < Duration::from_secs(10), "{setup:?}: {waited:?}");
            // And then a wait lasts its time again.
            let start = Instant::now();
            f.wait_write_sync(Duration::from_millis(100));
            let waited = start.elapsed();
            assert!(waited >= Duration::from_millis(50), "{setup:?}: {waited:?}");
            // Room in the pipe: the write ends, and its sync fails, as a
            // pipe has none to give.
            let mut room = vec![0u8; full];
            std::io::Read::read_exact(&mut read, &mut room).unwrap();
            assert!(wait_done(&mut f).is_err());
            assert!(!f.wait_ends_on_bell(), "nothing is in flight");
            drop(f);
        }
    }

    #[test]
    fn a_ring_made_without_a_bell_waits_a_moment_at_most() {
        let Some((dir, f)) = file("no-bell") else {
            return;
        };
        drop(f);
        fs::remove_dir_all(dir).unwrap();
        // This test's thread has no bell.
        assert!(Doorbell::current().is_none());
        let (mut f, mut read, full) = stuck_pipe(RingSetup::default());
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        assert!(!f.wait_ends_on_bell());
        let start = Instant::now();
        f.wait_write_sync(Duration::from_secs(30));
        let waited = start.elapsed();
        assert!(waited < Duration::from_secs(10), "waited {waited:?}");
        let mut room = vec![0u8; full];
        std::io::Read::read_exact(&mut read, &mut room).unwrap();
        assert!(wait_done(&mut f).is_err());
    }

    #[test]
    fn a_file_has_a_ring_from_its_first_asynchronous_write() {
        let Some((dir, mut f)) = file("lazy") else {
            return;
        };
        f.write_at(0, &[1; 512]).unwrap();
        f.sync().unwrap();
        let mut back = [0; 512];
        assert_eq!(f.read_at(0, &mut back).unwrap(), 512);
        assert!(f.ring.is_none());
        f.begin_write_sync(512, vec![7; 4096]).unwrap();
        assert!(f.ring.is_some());
        assert!(finish(&mut f).unwrap().is_ok());
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_ring_asks_to_keep_its_kernel_threads_only_where_its_thread_named_processors() {
        let Some(allowed) = crate::thread::allowed_cores() else {
            return;
        };
        // On a thread of its own, so that what it asks stays there.
        let counted = std::thread::spawn(move || {
            let mut counted = Vec::new();
            let asks = [
                ("unasked", None),
                ("empty", Some(crate::thread::CoreSet::new())),
                ("named", Some(allowed)),
            ];
            for (tag, cores) in asks {
                crate::keep_ring_workers_on(cores);
                let (dir, mut f) = file(&format!("workers-{tag}"))?;
                f.begin_write_sync(0, vec![1; 4096]).unwrap();
                wait_done(&mut f).unwrap();
                let stats = f.counters.snapshot();
                counted.push((stats.ring_workers_kept, stats.ring_workers_refused));
                drop(f);
                fs::remove_dir_all(dir).unwrap();
            }
            Some(counted)
        })
        .join()
        .unwrap();
        if let Some(counted) = counted {
            assert_eq!(counted, vec![(0, 0), (0, 0), (1, 0)]);
        }
    }

    #[test]
    fn a_write_and_its_sync() {
        let Some((dir, mut f)) = file("pair") else {
            return;
        };
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        assert!(finish(&mut f).unwrap().is_ok());
        assert_eq!(f.len().unwrap(), 4096);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_wait_ends_when_the_write_and_its_sync_are_done() {
        let Some((dir, mut f)) = file("wait") else {
            return;
        };
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let start = Instant::now();
        let result = loop {
            f.wait_write_sync(Duration::from_secs(10));
            if let Some((_, result)) = f.poll_write_sync() {
                break result;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never done");
        };
        assert!(result.is_ok());
        // Nothing unparks this thread, so a wait that only parked would
        // have slept out its ten seconds.
        let waited = start.elapsed();
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_write_with_no_room_for_its_sync_is_not_queued() {
        let Some((dir, mut f)) = file("room") else {
            return;
        };
        // Three entries the kernel was never given leave room for one.
        f.ring = Some(IoUring::new(4).unwrap());
        // SAFETY: a no-op reads no memory.
        unsafe {
            let mut sq = f.ring().submission();
            for _ in 0..3 {
                sq.push(&opcode::Nop::new().build()).unwrap();
            }
        }
        assert!(f.begin_write_sync(0, vec![7; 4096]).is_err());
        assert!(f.poll_write_sync().is_none(), "nothing is in flight");
        assert_eq!(f.len().unwrap(), 0, "the write must not go out alone");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_submission_the_kernel_refuses_past_the_bound_is_not_made_again() {
        let Some((dir, mut f)) = file("refused") else {
            return;
        };
        // Refused each time it is entered, up to the bound and once more.
        f.refuse.extend([libc::EAGAIN; RESUBMITS as usize + 1]);
        assert!(f.begin_write_sync(0, vec![7; 4096]).is_err());
        assert!(f.poll_write_sync().is_none(), "nothing is in flight");
        // Nothing is written, and nothing waited for a write or a sync.
        assert_eq!(f.len().unwrap(), 0);
        drop(f);
        assert_eq!(fs::metadata(dir.join("log")).unwrap().len(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The pauses of a submission refused past the bound, in all.
    fn paused() -> Duration {
        RESUBMIT_PAUSE * ((1 << RESUBMITS) - 1)
    }

    #[test]
    fn a_submission_refused_for_want_of_resources_is_entered_again_and_writes_once() {
        if file("refused-again").is_none() {
            return;
        }
        for errno in [libc::EAGAIN, libc::EBUSY] {
            for k in 1..=RESUBMITS {
                let (dir, mut f) = file("refused-again").unwrap();
                f.refuse.extend(std::iter::repeat_n(errno, k as usize));
                let data = vec![k as u8; 4096];
                let before = crate::resubmits();
                f.begin_write_sync(0, data.clone())
                    .unwrap_or_else(|e| panic!("errno {errno}, {k} refusals: {e}"));
                assert!(f.refuse.is_empty(), "errno {errno}, {k} refusals");
                // The thread counts each submission entered again, and the
                // time it paused before them: only for want of memory.
                let after = crate::resubmits();
                assert_eq!(
                    after.count - before.count,
                    u64::from(k),
                    "errno {errno}, {k} refusals"
                );
                let paused = after.paused - before.paused;
                if errno == libc::EAGAIN {
                    let least = RESUBMIT_PAUSE * ((1 << k) - 1);
                    assert!(paused >= least, "{k} refusals paused {paused:?}");
                    assert!(paused < least + Duration::from_secs(1), "{paused:?}");
                } else {
                    assert_eq!(paused, Duration::ZERO, "{k} refusals");
                }
                assert_eq!(
                    finish(&mut f).expect("done within five seconds").ok(),
                    Some(()),
                    "errno {errno}, {k} refusals"
                );
                // The write and its sync were queued once, and the write
                // was made once.
                assert_eq!(f.pushed, 2, "errno {errno}, {k} refusals");
                assert_eq!(f.len().unwrap(), 4096, "errno {errno}, {k} refusals");
                assert_reads(&f, &data);
                // And the ring takes the next write as before.
                f.begin_write_sync(4096, vec![9; 512]).unwrap();
                assert_eq!(finish(&mut f).and_then(Result::ok), Some(()));
                assert_eq!(f.len().unwrap(), 4096 + 512);
                drop(f);
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn a_submission_refused_past_the_bound_gives_the_ring_up_within_its_pauses() {
        let Some((dir, mut f)) = file("refused-past") else {
            return;
        };
        f.refuse.extend([libc::EAGAIN; RESUBMITS as usize + 1]);
        let start = Instant::now();
        assert!(f.begin_write_sync(0, vec![7; 4096]).is_err());
        let took = start.elapsed();
        assert!(
            f.refuse.is_empty(),
            "entered {} times too few",
            f.refuse.len()
        );
        assert!(took >= paused(), "it gave up after {took:?}");
        assert!(took < paused() + Duration::from_secs(1), "{took:?}");
        // Nothing is in flight or written, and the ring takes nothing more.
        assert!(f.poll_write_sync().is_none());
        assert!(f.begin_write_sync(0, vec![7; 4096]).is_err());
        assert_eq!(f.pushed, 2);
        assert_eq!(f.len().unwrap(), 0);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_direct_write_refused_for_want_of_resources_is_entered_again_and_writes_once() {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "direct-refused", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            fs::remove_dir_all(dir).unwrap();
            return;
        };
        f.refuse.extend([libc::EAGAIN; RESUBMITS as usize]);
        let data = vec![3; align];
        f.begin_write_sync(0, data.clone()).unwrap();
        assert!(f.refuse.is_empty());
        wait_done(&mut f).unwrap();
        assert_eq!(f.pushed, 1);
        assert_reads(&f, &data);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_dropped_with_a_write_the_kernel_never_ends_holds_up_its_own_thread_only() {
        if file("left-behind").is_none() {
            return;
        }
        for setup in SETUPS {
            let (sent, got) = std::sync::mpsc::channel();
            // The ring is made, and owned, by the thread that writes first:
            // here, the one that drops the file.
            let left = std::thread::spawn(move || {
                let (mut f, read, full) = stuck_pipe(setup);
                f.begin_write_sync(0, vec![1; 4096]).unwrap();
                sent.send((read, full)).unwrap();
                drop(f);
            });
            let (mut read, full) = got.recv_timeout(Duration::from_secs(10)).unwrap();
            // The thread waits in the drop for as long as the kernel has the
            // write; the caller does not.
            std::thread::sleep(Duration::from_millis(200));
            assert!(!left.is_finished(), "{setup:?}: the drop did not wait");
            // Meanwhile another thread writes and syncs a file of its own,
            // on a ring of its own, and is not held up.
            let other = std::thread::spawn(|| {
                let (dir, mut f) = file("left-behind-other").unwrap();
                f.begin_write_sync(0, vec![2; 4096]).unwrap();
                let done = finish(&mut f);
                drop(f);
                fs::remove_dir_all(dir).unwrap();
                done
            });
            let done = other.join().unwrap();
            assert!(
                matches!(done, Some(Ok(()))),
                "{setup:?}: another file's write: {done:?}"
            );
            assert!(!left.is_finished(), "{setup:?}: the write was let go");
            // Room in the pipe: the write ends, and so does the thread.
            let mut room = vec![0u8; full];
            std::io::Read::read_exact(&mut read, &mut room).unwrap();
            left.join().unwrap();
        }
    }

    #[test]
    fn a_cancelled_sync_behind_a_write_that_was_whole_fails_the_write() {
        let Some((dir, mut f)) = file("cancelled") else {
            return;
        };
        f.fed.push_back((WRITE, 4096));
        f.fed.push_back((SYNC, -libc::ECANCELED));
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let result = finish(&mut f).expect("the write never came back");
        assert!(
            result.is_err(),
            "a write whose sync was cancelled, and not on its account, is not durable"
        );
        assert!(f.fed.is_empty(), "both results were fed");
        assert_eq!(f.pushed, 2, "nothing was written or synced again");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_cancelled_sync_behind_a_short_write_is_made_up_for_by_the_sync_of_the_rest() {
        let Some((dir, mut f)) = file("short") else {
            return;
        };
        f.fed.push_back((WRITE, 1000));
        f.fed.push_back((SYNC, -libc::ECANCELED));
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let result = finish(&mut f).expect("the write never came back");
        assert!(result.is_ok(), "{result:?}");
        assert!(f.fed.is_empty(), "both results were fed");
        assert_eq!(f.pushed, 4, "the rest went out with a sync of its own");
        assert_reads(&f, &[7; 4096]);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_cancelled_sync_behind_the_rest_of_a_short_write_fails_the_write() {
        let Some((dir, mut f)) = file("short-twice") else {
            return;
        };
        f.fed.push_back((WRITE, 1000));
        f.fed.push_back((SYNC, -libc::ECANCELED));
        f.fed.push_back((WRITE, 3096));
        f.fed.push_back((SYNC, -libc::ECANCELED));
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let result = finish(&mut f).expect("the write never came back");
        assert!(result.is_err(), "no sync ran after the last of the bytes");
        assert!(f.fed.is_empty(), "all four results were fed");
        assert_eq!(f.pushed, 4, "nothing was written or synced a third time");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_cancelled_sync_behind_a_failed_write_reports_what_the_write_failed_with() {
        let Some((dir, mut f)) = file("failed") else {
            return;
        };
        f.fed.push_back((WRITE, -libc::EIO));
        f.fed.push_back((SYNC, -libc::ECANCELED));
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let result = finish(&mut f).expect("the write never came back");
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EIO));
        assert_eq!(f.pushed, 2, "nothing was written or synced again");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_write_the_kernel_takes_without_its_sync_fails() {
        let Some((dir, mut f)) = file("half") else {
            return;
        };
        f.take_at_most = Some(1);
        f.begin_write_sync(0, vec![7; 4096]).unwrap();
        let result = finish(&mut f).expect("the write never came back");
        assert!(
            result.is_err(),
            "a write whose sync never ran is not durable"
        );
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }
}
