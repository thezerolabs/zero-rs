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
//!
//! A file asked to carry several writes in flight at once ([`Reopen`]) has
//! a slot for each, and opens itself again by its name for each slot past
//! the first, when its ring is made: each slot writes and syncs through an
//! open file description of its own, since a writeback error is reported
//! once per description, to whichever of its syncs comes first. The
//! completions of the slots come in any order, and their outcomes are
//! given in the order the writes were begun.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use io_uring::{EnterFlags, IoUring, cqueue, opcode, squeue, types};

use crate::aligned::AlignedBuf;
use crate::bell::Doorbell;
use crate::direct_read::DirectReader;
use crate::fs::{File, IoBuf, check_name, check_read_ranges, read_whole};
use crate::std_fs::{Counters, RingSetup};

const WRITE: u64 = 1;
const SYNC: u64 = 2;
/// The completion of the poll that watches the thread's bell.
const BELL: u64 = 3;
/// Tag in the low byte of `user_data` for a one-shot poll watching an external
/// poller descriptor (high bits carry `watch_seq` so stale completions from a
/// detached descriptor are ignored).
const WATCH_TAG: u64 = 4;
/// Completion of a `PollRemove` cancelling an armed `WATCH_TAG` poll.
const WATCH_CANCEL: u64 = 5;

/// Encodes `seq` into a `WATCH_TAG` `user_data` value.
const fn watch_user_data(seq: u32) -> u64 {
    ((seq as u64) << 8) | WATCH_TAG
}

/// The `user_data` of an entry of kind `kind` (`WRITE` or `SYNC`) of the
/// write in slot `slot`: the slot above the low byte, so that the entries
/// of slot 0 carry their kind alone, and none is taken for `BELL`,
/// `WATCH_TAG` or `WATCH_CANCEL`.
const fn tag(slot: usize, kind: u64) -> u64 {
    ((slot as u64) << 8) | kind
}

/// The slot and the kind an entry's `user_data` names ([`tag`]).
const fn untag(data: u64) -> (usize, u64) {
    ((data >> 8) as usize, data & 0xff)
}

/// The least size of a ring's submission queue: a write and its sync, with
/// room to spare.
const ENTRIES: u32 = 8;

/// The size of the submission queue of a ring for a file with `slots`
/// writes in flight: a write and a sync for each, plus the bell's poll and
/// an optional one-shot poll on an external descriptor, rounded up to a power
/// of two, and [`ENTRIES`] at least; 64 for the most writes in flight. The
/// kernel makes the completion queue twice as large, room for every
/// completion owed plus the polls.
fn entries(slots: usize) -> u32 {
    ((2 * slots + 3).next_power_of_two() as u32).max(ENTRIES)
}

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

/// Makes a ring of `entries` set up as `setup` asks or, where the kernel
/// refuses that as unknown (`EINVAL`), as each level below it in turn.
/// `refuses` plays a kernel that refuses a level, for tests.
fn build_ring(
    setup: RingSetup,
    entries: u32,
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
            builder.build(entries)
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
        .mode(0o600)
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

/// How a file that carries more than one write in flight opens itself
/// again, once for each slot past the first: by its name, through a
/// descriptor of its directory, which finds it wherever the directory is
/// moved to.
pub(crate) struct Reopen {
    /// Its directory, open as one ([`open_dir`]).
    dir: Arc<fs::File>,
    /// Its name there.
    name: CString,
    /// How many writes in flight it is asked to carry, more than 1.
    slots: usize,
}

impl Reopen {
    /// How the file `name` of the directory open as `dir` opens itself
    /// again to carry `slots` writes in flight. `None` for a name the
    /// system cannot take, and for 1, which needs nothing.
    pub(crate) fn new(dir: Arc<fs::File>, name: &str, slots: usize) -> Option<Reopen> {
        let name = CString::new(name).ok()?;
        (slots > 1).then_some(Reopen { dir, name, slots })
    }
}

/// The directory at `path`, open as one, to open its files by their names
/// through.
pub(crate) fn open_dir(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)
}

/// Opens the file `name` of the directory `dir` once more, with the access
/// `flags` ask for, as an open file description of its own, never creating
/// it, and checks that it is `file`: of the same device, with the same
/// inode. A description made with `dup` would not do: it would share the
/// file's, and with it what the file's syncs have been told of writeback
/// errors.
fn open_again(dir: &fs::File, name: &CStr, flags: i32, file: &fs::File) -> io::Result<fs::File> {
    // SAFETY: the name ends in a NUL and lives across the call, and the
    // directory's descriptor stays open for as long as `dir` is borrowed.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a descriptor that nothing else owns.
    let again = unsafe { fs::File::from_raw_fd(fd) };
    let (was, is) = (file.metadata()?, again.metadata()?);
    if (was.dev(), was.ino()) != (is.dev(), is.ino()) {
        return Err(io::Error::other(format!(
            "{} names another file now",
            name.to_string_lossy()
        )));
    }
    Ok(again)
}

/// The name of the file [`try_writes_in_flight`] makes and removes.
const IN_FLIGHT_PROBE: &str = ".in-flight-probe";

/// Finds by trying whether the files of the directory at `path` can carry
/// `slots` writes in flight: makes a file there, opens it again `slots - 1`
/// times by its name through a descriptor of the directory, as such a file
/// does at its first asynchronous write, each checked to be the same file,
/// writes and syncs a byte through each description, and removes the file.
/// The error says why not.
pub(crate) fn try_writes_in_flight(path: &Path, slots: usize) -> io::Result<()> {
    let probe = path.join(IN_FLIGHT_PROBE);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&probe)?;
    let tried = write_through_each(path, &file, slots);
    drop(file);
    let removed = fs::remove_file(&probe);
    tried.and(removed)
}

/// Opens `file`, the probe of the directory at `path`, again `slots - 1`
/// times by its name, and writes and syncs a byte through each description,
/// its own included ([`try_writes_in_flight`]).
fn write_through_each(path: &Path, file: &fs::File, slots: usize) -> io::Result<()> {
    let dir = open_dir(path)?;
    let name = CString::new(IN_FLIGHT_PROBE)?;
    let mut all = Vec::with_capacity(slots);
    for _ in 1..slots {
        let again = open_again(&dir, &name, libc::O_RDWR, file).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("a file opened again by its name, for a write in flight, failed: {e}"),
            )
        })?;
        all.push(again);
    }
    for (at, description) in std::iter::once(file).chain(&all).enumerate() {
        description.write_all_at(&[1], at as u64)?;
        description.sync_data()?;
    }
    Ok(())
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
    /// What became of it, once its completions are all in and nothing is
    /// left to write: given when every write begun before it has been.
    outcome: Option<io::Result<()>>,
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
    /// Optional external descriptor (such as a resident's poller fd) watched
    /// with a one-shot poll whenever this ring waits. The caller owns the
    /// descriptor and clears it via [`File::watch_fd`] before closing it.
    watch_fd: Option<RawFd>,
    /// Whether a one-shot poll on `watch_fd` is currently armed in the ring.
    watch_armed: bool,
    /// Whether the watched descriptor poll completed since the last wait ended.
    watch_fired: bool,
    /// Generation counter for `watch_fd` so completions from a cancelled or
    /// previously watched descriptor are ignored.
    watch_seq: u32,
    /// Whether the file opened for direct writes is registered with the
    /// ring, at index 0, and its descriptions for the other slots after it,
    /// each at the index of its slot.
    fixed_file: bool,
    /// Whether the staging memory of slot 0 is registered with the ring, at
    /// index 0. Only that of a file that carries one write at a time is:
    /// registering memory again, as a slot's grows, while the writes of
    /// other slots are in flight could wait for them.
    fixed_buf: bool,
    /// The memory a direct write of slot 0 is made from: the buffer is
    /// copied into it.
    staging: Option<AlignedBuf>,
    /// The same for each slot past the first, made at its first use.
    others_staging: Vec<Option<AlignedBuf>>,
    /// How the file opens itself again for each write in flight past the
    /// first, until its first asynchronous write does that
    /// ([`UringFile::carry`]).
    reopen: Option<Reopen>,
    /// The file opened again, a description of its own for each slot past
    /// the first: slot `j` writes and syncs through `others[j - 1]`, slot 0
    /// through `file`.
    others: Vec<fs::File>,
    /// The same for direct writes: slot `j` writes past the page cache
    /// through `direct_others[j - 1]`, slot 0 through `direct`'s file.
    direct_others: Vec<fs::File>,
    /// Where the file is, to open it for direct writes; `None` if they were
    /// not asked for.
    direct_path: Option<PathBuf>,
    /// The file opened for direct writes, once looked into: `None` inside
    /// if it cannot be.
    direct: OnceCell<Option<Direct>>,
    /// Its reads past the page cache, where it was given its path.
    direct_read: Option<DirectReader>,
    /// Path used to open a read-only `O_DIRECT` descriptor for batched reads.
    direct_read_path: Option<PathBuf>,
    counters: Arc<Counters>,
    /// Its write unit, its directory's (D501).
    unit: usize,
    /// The writes in flight, a slot each, as many slots as the file
    /// carries: one until its first asynchronous write opens it again for
    /// more ([`UringFile::carry`]). Made then, and never again.
    slots: Vec<Option<InFlight>>,
    /// The slot of the oldest write in flight, and how many are: they hold
    /// the slots from `head` on, in the order they were begun, wrapping
    /// round, and each leaves its slot when its outcome is given.
    head: usize,
    count: usize,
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
    /// Tests only: the slot whose completions are held back as they come,
    /// in `held`, until [`UringFile::release`], as if the kernel were slow
    /// to finish its write.
    #[cfg(test)]
    hold: Option<usize>,
    #[cfg(test)]
    held: Vec<(u64, i32)>,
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
            watch_fd: None,
            watch_armed: false,
            watch_fired: false,
            watch_seq: 0,
            fixed_file: false,
            fixed_buf: false,
            staging: None,
            others_staging: Vec::new(),
            reopen: None,
            others: Vec::new(),
            direct_others: Vec::new(),
            direct_path,
            direct: OnceCell::new(),
            direct_read: None,
            direct_read_path: None,
            counters,
            unit,
            slots: vec![None],
            head: 0,
            count: 0,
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
            #[cfg(test)]
            hold: None,
            #[cfg(test)]
            held: Vec::new(),
        }
    }

    /// Has the file carry `reopen.slots` writes in flight, if it can open
    /// itself again for them at its first asynchronous write.
    pub(crate) fn carry_with(&mut self, reopen: Reopen) {
        self.reopen = Some(reopen);
    }

    /// Opens the file again for each slot past the first, by its name in
    /// its directory, each description checked to be this file: for writes
    /// through the page cache and, where the file writes past it, for those
    /// too. The file then has a slot for each write in flight it was asked
    /// to carry; or, if an open fails, keeps its one, closes every
    /// description made, and is counted. Called once, before the file's
    /// first asynchronous write, with nothing in flight.
    fn carry(&mut self, reopen: Reopen) {
        let direct = self.direct().is_some();
        let more = reopen.slots - 1;
        let mut others = Vec::with_capacity(more);
        let mut direct_others = Vec::with_capacity(if direct { more } else { 0 });
        let file = &self.file;
        let opened = (0..more).try_for_each(|_| {
            others.push(open_again(&reopen.dir, &reopen.name, libc::O_RDWR, file)?);
            if direct {
                let flags = libc::O_WRONLY | libc::O_DIRECT;
                direct_others.push(open_again(&reopen.dir, &reopen.name, flags, file)?);
            }
            io::Result::Ok(())
        });
        if opened.is_err() {
            self.counters.in_flight_refused.fetch_add(1, Relaxed);
            return;
        }
        self.others = others;
        self.direct_others = direct_others;
        self.others_staging.resize_with(more, || None);
        self.slots.resize_with(reopen.slots, || None);
    }

    /// The description slot `slot` writes and syncs through the page cache
    /// with.
    fn description(&self, slot: usize) -> &fs::File {
        match slot {
            0 => &self.file,
            _ => &self.others[slot - 1],
        }
    }

    /// The staging memory of slot `slot`.
    fn staging_of(&mut self, slot: usize) -> &mut Option<AlignedBuf> {
        match slot {
            0 => &mut self.staging,
            _ => &mut self.others_staging[slot - 1],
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
    /// with it where the kernel takes them. The first time, the file opens
    /// itself again for the writes in flight it is to carry.
    fn own_ring(&mut self) -> io::Result<()> {
        if let Some(reopen) = self.reopen.take() {
            self.carry(reopen);
        }
        let me = std::thread::current().id();
        if self.owner.is_some_and(|owner| owner != me) {
            // The ring belongs to the thread that made it. Nothing is in
            // flight (a write is begun on another thread only with none),
            // so it can go, and this thread gets one of its own.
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
        let entries = entries(self.slots.len());
        let (ring, got) = build_ring(self.setup, entries, &|_| false)?;
        self.ring = Some(ring);
        self.got = Some(got);
        self.owner = Some(me);
        self.bell_armed = false;
        self.bell_rang = false;
        self.watch_armed = false;
        self.watch_fired = false;
        self.watch_seq = self.watch_seq.wrapping_add(1);
        if let Some(bell) = Doorbell::current() {
            if self.watch(&bell) {
                self.bell = Some(bell);
                self.bell_armed = true;
            } else {
                // Whatever the kernel did not take must never run: the
                // ring is made again, without the bell.
                let (ring, got) = build_ring(self.setup, entries, &|_| false)?;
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
            // write. Without it, each write names the descriptor. Each
            // slot's is at the index of the slot.
            let fds: Vec<RawFd> = std::iter::once(fd)
                .chain(self.direct_others.iter().map(AsRawFd::as_raw_fd))
                .collect();
            self.fixed_file = self.ring().submitter().register_files(&fds).is_ok();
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

    /// Registers the staging memory of slot 0 with the ring, if there is
    /// any and the file carries one write at a time. Returns whether the
    /// kernel took it: it may not, short of memory it may lock, and then
    /// each write names its memory, as each does where the file carries
    /// more.
    fn register_staging(&self) -> bool {
        if self.slots.len() > 1 {
            return false;
        }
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

    /// Makes sure the staging memory of slot `slot` holds `len` bytes,
    /// aligned as the file asks. Called with nothing in flight in the slot.
    /// Only slot 0's memory is ever registered, and only where it is the
    /// file's one slot, so that nothing in flight uses what is registered
    /// again here.
    fn stage(&mut self, slot: usize, len: usize, align: usize) {
        if self
            .staging_of(slot)
            .as_ref()
            .is_some_and(|s| s.len() >= len)
        {
            return;
        }
        if slot == 0
            && std::mem::take(&mut self.fixed_buf)
            && self.ring().submitter().unregister_buffers().is_err()
        {
            // The kernel still has it, so it is not let go of.
            std::mem::forget(self.staging.take());
        }
        *self.staging_of(slot) = Some(AlignedBuf::new(len.max(STAGING).next_power_of_two(), align));
        if slot == 0 {
            self.fixed_buf = self.register_staging();
        }
    }

    /// The ring. It exists from the first asynchronous write on, and nothing
    /// is submitted, collected or waited for before that.
    fn ring(&mut self) -> &mut IoUring {
        self.ring
            .as_mut()
            .expect("the ring is made before the first submission")
    }

    /// Queues a write of what is left of the buffer of slot `slot`, linked
    /// to a data sync, both through the slot's description, and hands them
    /// to the kernel; again, a few times, if it refuses them whole for want
    /// of resources ([`UringFile::submit_queued`]).
    ///
    /// On an error nothing of the slot's is in flight. What the kernel did
    /// not take stays in the queue and must never run, so the ring takes
    /// nothing more. If the kernel takes the write but not the sync, the
    /// write is in flight and comes back as a failure: without its sync it
    /// is not durable.
    fn submit_pair(&mut self, slot: usize) -> io::Result<()> {
        let fd = types::Fd(self.description(slot).as_raw_fd());
        let op = self.slots[slot]
            .as_mut()
            .expect("called with a write in the slot");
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
        let write = opcode::Write::new(fd, rest.as_ptr(), len)
            .offset(op.offset + op.written as u64)
            .build()
            .flags(squeue::Flags::IO_LINK)
            .user_data(tag(slot, WRITE));
        let sync = opcode::Fsync::new(fd)
            .flags(types::FsyncFlags::DATASYNC)
            .build()
            .user_data(tag(slot, SYNC));
        // SAFETY: the write reads from `op.buf`, a heap allocation owned by
        // `self.slots` that is neither freed nor changed until both
        // completions have been collected (`poll_write_sync` and `drop` see
        // to that, and leak the buffer if they cannot), and the file
        // descriptor, `self.file` or one of `self.others`, stays open for as
        // long as `self`.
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
        let op = self.slots[slot]
            .as_mut()
            .expect("called with a write in the slot");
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

    /// Copies the buffer of slot `slot` into the slot's staging memory, if
    /// it is off the alignment, and hands the kernel one write of it, past
    /// the page cache, through the slot's description, that is its own sync
    /// (`RWF_DSYNC`); again, a few times, if it refuses it for want of
    /// resources.
    ///
    /// On an error nothing of the slot's is in flight. What the kernel did
    /// not take stays in the queue and must never run, so the ring takes
    /// nothing more.
    fn submit_direct(&mut self, slot: usize) -> io::Result<()> {
        let (fd, align) = {
            let direct = self.direct().expect("a direct write has a direct file");
            let fd = match slot {
                0 => direct.file.as_raw_fd(),
                _ => self.direct_others[slot - 1].as_raw_fd(),
            };
            (fd, mem_align(direct))
        };
        let op = self.slots[slot]
            .as_mut()
            .expect("called with a write in the slot");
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
            self.stage(slot, len, align);
            let staging = match slot {
                0 => self.staging.as_mut(),
                _ => self.others_staging[slot - 1].as_mut(),
            };
            let (Some(staging), Some(op)) = (staging, self.slots[slot].as_ref()) else {
                unreachable!("staged, with a write in the slot");
            };
            staging.as_mut_slice()[..len].copy_from_slice(op.data());
            self.counters.direct_staged.fetch_add(1, Relaxed);
            staging.as_ptr()
        };
        let len32 = len as u32;
        // Only slot 0 has memory registered ([`UringFile::register_staging`]),
        // and a registered file at the index of its slot.
        let fixed = types::Fixed(slot as u32);
        let entry = match (self.fixed_buf && !in_place, self.fixed_file) {
            (true, true) => opcode::WriteFixed::new(fixed, ptr, len32, 0)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (true, false) => opcode::WriteFixed::new(types::Fd(fd), ptr, len32, 0)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (false, true) => opcode::Write::new(fixed, ptr, len32)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
            (false, false) => opcode::Write::new(types::Fd(fd), ptr, len32)
                .offset(offset)
                .rw_flags(DSYNC)
                .build(),
        }
        .user_data(tag(slot, WRITE));
        // SAFETY: the write reads either the slot's buffer, a heap
        // allocation owned by `self.slots`, or the slot's staging memory,
        // owned by `self.staging` or `self.others_staging`, and neither is
        // changed nor let go of until its completion is collected: `stage`
        // runs only with nothing in flight in the slot, and where the
        // completion is not collected, because `poll_write_sync` is called
        // on a thread other than the ring's or because `abandon` (which
        // `drop` calls) cannot drain the ring, both the slot's buffer and,
        // for a direct write, its staging memory are leaked, never freed,
        // and the file takes no more writes; the file it writes to,
        // registered or not, stays open for as long as the ring.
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
        let op = self.slots[slot]
            .as_mut()
            .expect("called with a write in the slot");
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
        for cqe in ring.completion() {
            let (data, res) = (cqe.user_data(), cqe.result());
            if data == BELL {
                // The bell rang, or its poll ended; either way the thread
                // has something to look at.
                self.bell_rang = true;
                if !cqueue::more(cqe.flags()) {
                    self.bell_armed = false;
                }
                continue;
            }
            if (data & 0xff) == WATCH_TAG {
                if (data >> 8) as u32 == self.watch_seq {
                    self.watch_armed = false;
                    self.watch_fired = true;
                }
                continue;
            }
            if data == WATCH_CANCEL {
                continue;
            }
            let (slot, _) = untag(data);
            if !self.slots.get(slot).is_some_and(Option::is_some) {
                continue;
            }
            #[cfg(test)]
            let res = match self.fed.iter().position(|(fed, _)| *fed == data) {
                Some(at) => self.fed.remove(at).map_or(res, |(_, fed)| fed),
                None => res,
            };
            #[cfg(test)]
            if self.hold == Some(slot) {
                self.held.push((data, res));
                continue;
            }
            route(&mut self.slots, data, res);
        }
    }

    /// Tests only: hands the slot held back its completions, as they came,
    /// and holds none back from now on.
    #[cfg(test)]
    fn release(&mut self) {
        self.hold = None;
        for (data, res) in std::mem::take(&mut self.held) {
            route(&mut self.slots, data, res);
        }
    }
}

/// Hands the write of the slot that `data`, an entry's `user_data`, names
/// what the kernel reported of the entry, `res`.
fn route(slots: &mut [Option<InFlight>], data: u64, res: i32) {
    let (slot, kind) = untag(data);
    if let Some(op) = slots.get_mut(slot).and_then(Option::as_mut) {
        op.completed(kind, res);
    }
}

impl File for UringFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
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
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(results) = read_file_ranges_batch(&self.file, ranges, &self.counters) {
            return Ok(results);
        }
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
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let align = match self.direct_read_align() {
            Ok(align) => align,
            Err(err) => {
                return Ok(ranges
                    .iter()
                    .map(|_| Err(io::Error::new(err.kind(), err.to_string())))
                    .collect());
            }
        };
        if let Some(path) = self.direct_read_path.as_deref()
            && let Some(results) =
                read_file_direct_ranges_batch(&self.file, path, align, ranges, &self.counters)
        {
            return Ok(results);
        }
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
        // Every slot is taken; or writes are in flight on the ring of
        // another thread, which alone can collect them, and whose ring is
        // not to go from under them.
        if self.count == self.slots.len() || (self.count > 0 && !self.on_owner()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if from > buf.len() || pad > buf.len() - from {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a write that starts, or has its padding start, past the end of its buffer",
            ));
        }
        self.own_ring()?;
        // The slot after the newest write in flight: free, since the
        // writes in flight hold the slots from the oldest's on, and fewer
        // than all of them.
        let slot = (self.head + self.count) % self.slots.len();
        let direct = self.goes_direct(offset, buf.len() - from);
        self.slots[slot] = Some(InFlight {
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
            outcome: None,
        });
        let submitted = if direct {
            self.submit_direct(slot)
        } else {
            self.submit_pair(slot)
        };
        if let Err(e) = submitted {
            // The kernel took nothing of it, so its buffer can go.
            self.slots[slot] = None;
            return Err(e);
        }
        self.count += 1;
        self.counters
            .most_writes_in_flight
            .fetch_max(self.count as u64, Relaxed);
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
        if self.count == 0 {
            return None;
        }
        if !self.on_owner() {
            // The completion may never come to this thread, so rather than
            // wait for it forever the oldest write fails, and each after it
            // at the polls to come. The kernel may still be using the
            // buffer, and for a direct write the staging memory it may have
            // been copied to, so both are left to it, as `abandon` leaves
            // them, and the ring takes nothing more.
            let (slot, op) = self.take_oldest();
            self.leak(slot, op);
            self.spoiled = true;
            return Some((
                IoBuf::new(),
                Err(io::Error::other(
                    "a write was collected on a thread other than the one that began it",
                )),
            ));
        }
        self.collect();
        // Every write whose completions are in is settled, the later ones
        // too, so that one that came up short goes on at once; but only the
        // oldest's outcome is given.
        for n in 0..self.count {
            self.settle((self.head + n) % self.slots.len());
        }
        let oldest = self.slots[self.head].as_ref();
        if !oldest.is_some_and(|op| op.outcome.is_some()) {
            return None;
        }
        let (_, op) = self.take_oldest();
        let outcome = op.outcome.expect("looked at above");
        Some((op.buf, outcome))
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.wait_in_ring(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.count > 0 && self.bell_armed && self.can_wait_in_ring()
    }

    fn watch_fd(&mut self, fd: Option<RawFd>) -> bool {
        let fd = fd.filter(|&raw| raw >= 0);
        if self.watch_fd == fd {
            return fd.is_some();
        }
        if self.watch_armed {
            self.cancel_watch();
        } else {
            self.watch_seq = self.watch_seq.wrapping_add(1);
            self.watch_fired = false;
        }
        self.watch_fd = fd;
        fd.is_some()
    }

    /// As many as it was asked to carry until its first asynchronous write;
    /// from then on, as many as it has slots, one where it could not open
    /// itself again for more.
    fn writes_in_flight(&self) -> usize {
        self.reopen
            .as_ref()
            .map_or(self.slots.len(), |reopen| reopen.slots)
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

    /// Records the file's path so batched direct reads can open a matching
    /// read-only `O_DIRECT` descriptor.
    pub(crate) fn set_direct_read_path(&mut self, path: PathBuf) {
        self.direct_read_path = Some(path);
    }
}

/// The longest a wait in a ring without a bell lasts. Unparking the thread
/// does not end it, so whatever else the thread is waiting for, such as a
/// request to take, waits this long at most.
const RING_WAIT: Duration = Duration::from_micros(10);

/// The longest a wait in a ring with a bell lasts, whatever it is asked:
/// the kernel takes no timeout beyond what a `timespec` holds.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// Waits via `ppoll(2)` on `watch_fd` (and optionally `bell`'s eventfd) for at
/// most `timeout` (clamped to [`LONGEST_WAIT`]). Used instead of parking
/// whenever `wait_in_ring` cannot enter the ring while a resident's poller
/// descriptor is watched. Note that whenever `self.spoiled` is set,
/// [`UringFile::can_wait_in_ring`] returns `false` and therefore
/// [`File::wait_ends_on_bell`] returns `false`, so callers bound fallback waits
/// by `FLIGHT_NAP` rather than sleeping indefinitely on a spoiled ring.
fn poll_fallback(watch_fd: RawFd, bell: Option<&Doorbell>, timeout: Duration) {
    if let Some(bell) = bell
        && bell.wait(Duration::ZERO)
    {
        return;
    }
    if timeout.is_zero() {
        return;
    }
    let timeout = timeout.min(LONGEST_WAIT);
    let mut fds = [
        libc::pollfd {
            fd: watch_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: bell.map_or(-1, Doorbell::fd),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let nfds: libc::nfds_t = if bell.is_some() { 2 } else { 1 };
    let ts = libc::timespec {
        tv_sec: timeout.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_nsec: timeout.subsec_nanos() as libc::c_long,
    };
    // SAFETY: `ppoll` reads `nfds` (1 or 2) entries from `fds` (length 2) and
    // `ts`, and writes only `revents`; both live across the call. No signal
    // mask is passed.
    let n = unsafe { libc::ppoll(fds.as_mut_ptr(), nfds, &ts, std::ptr::null()) };
    if n > 0
        && let Some(bell) = bell
        && (fds[1].revents & libc::POLLIN) != 0
    {
        bell.wait(Duration::ZERO);
    }
}

impl UringFile {
    /// Whether the calling thread can wait in the ring: it made the ring,
    /// the ring took no failed submission (`!self.spoiled`), and its kernel
    /// takes a timeout. A wait through the ring hands the kernel whatever is
    /// queued, and after a failed or partial submission something the kernel
    /// never took may be queued, which must never run. Because
    /// [`File::wait_ends_on_bell`] requires `can_wait_in_ring()`, spoiling the
    /// ring immediately forces callers off long `IN_RING` waits onto short
    /// fallback waits.
    fn can_wait_in_ring(&self) -> bool {
        !self.spoiled
            && self.on_owner()
            && self
                .ring
                .as_ref()
                .is_some_and(|ring| ring.params().is_feature_ext_arg())
    }

    /// Submits and waits for `want` completions using `args`. Under tests,
    /// queued fault injections (`refuse` / `take_at_most`) skip the combined
    /// enter so `wait_in_ring`'s flush recovery path can be exercised directly.
    #[cfg(not(test))]
    fn submit_wait(&mut self, want: usize, args: &types::SubmitArgs<'_, '_>) {
        let _ = self.ring().submitter().submit_with_args(want, args);
    }

    #[cfg(test)]
    fn submit_wait(&mut self, want: usize, args: &types::SubmitArgs<'_, '_>) {
        if self.refuse.pop_front().is_some() || self.take_at_most.is_some() {
            return;
        }
        let _ = self.ring().submitter().submit_with_args(want, args);
    }

    /// Cancels an armed one-shot `WATCH_TAG` poll before switching or clearing
    /// `watch_fd`, bumping `watch_seq` so any late completion is ignored.
    fn cancel_watch(&mut self) {
        if self.on_owner() {
            self.collect();
        }
        if self.watch_armed && self.can_wait_in_ring() && self.ring().submission().is_empty() {
            let cancel = opcode::PollRemove::new(watch_user_data(self.watch_seq))
                .build()
                .user_data(WATCH_CANCEL);
            // SAFETY: `PollRemove` references no user-space memory; it only
            // names the `user_data` of an earlier `PollAdd` on this ring.
            let queued = unsafe { self.ring().submission().push(&cancel).is_ok() };
            if queued {
                if self.submit_queued().is_err() || !self.ring().submission().is_empty() {
                    self.spoiled = true;
                }
                self.collect();
            }
        }
        self.watch_seq = self.watch_seq.wrapping_add(1);
        self.watch_armed = false;
        self.watch_fired = false;
    }

    /// Waits in the kernel for the completions still owed, for at most
    /// `timeout`. A ring that watches the thread's bell waits until the
    /// next completion or the bell; one that watches an external descriptor
    /// arms a one-shot poll of that descriptor in the same enter (or falls
    /// back to `ppoll(2)` whenever the ring cannot be waited in); one that
    /// watches neither waits for at most [`RING_WAIT`]. Nothing but the kernel
    /// wakes the thread when the completions come, so parking would sleep the
    /// whole timeout every time.
    fn wait_in_ring(&mut self, timeout: Duration) {
        // Only the thread that made the ring collects from it; on any other
        // thread `poll_write_sync` fails immediately without waiting.
        if !self.on_owner() {
            return;
        }
        self.collect();
        // The bell rang or the watched descriptor fired since the last wait:
        // whoever signalled it has something for this thread to check at once.
        if std::mem::take(&mut self.bell_rang) {
            return;
        }
        if std::mem::take(&mut self.watch_fired) {
            return;
        }
        // What is waited for is the oldest write, whose outcome is given
        // first: a wait for its completions ends as soon as as many have
        // come, of any slot's, and the caller polls.
        let Some(op) = self.slots[self.head].as_ref() else {
            return;
        };
        let owed = usize::from(!op.write_done) + usize::from(!op.sync_done);
        if owed == 0 {
            return;
        }
        // Check submission queue emptiness BEFORE pushing any one-shot poll so
        // the poll entry itself never trips the fallback path.
        if !self.can_wait_in_ring() || !self.ring().submission().is_empty() {
            if let Some(fd) = self.watch_fd {
                let bell = self.bell_armed.then_some(self.bell.as_deref()).flatten();
                poll_fallback(fd, bell, timeout);
            } else {
                std::thread::park_timeout(timeout);
            }
            return;
        }
        let watching = if let Some(fd) = self.watch_fd {
            if !self.watch_armed {
                let poll = opcode::PollAdd::new(types::Fd(fd), libc::POLLIN as u32)
                    .build()
                    .user_data(watch_user_data(self.watch_seq));
                // SAFETY: `PollAdd` reads and writes no user-space memory, and
                // the caller keeps `fd` open until `watch_fd(None)` clears it.
                let pushed = unsafe { self.ring().submission().push(&poll).is_ok() };
                if pushed {
                    self.watch_armed = true;
                    true
                } else {
                    let bell = self.bell_armed.then_some(self.bell.as_deref()).flatten();
                    poll_fallback(fd, bell, timeout);
                    return;
                }
            } else {
                true
            }
        } else {
            false
        };
        let with_bell = self.bell_armed;
        let (want, timeout) = if with_bell {
            // The bell's or watched descriptor's completion counts as one, so
            // wait for one: a write completion, the bell, or the watched fd.
            (1, timeout.min(LONGEST_WAIT))
        } else if watching {
            // Without a bell, wait for one completion (write or watched fd)
            // for at most `RING_WAIT`.
            (1, timeout.min(RING_WAIT))
        } else {
            (owed, timeout.min(RING_WAIT))
        };
        let ts = types::Timespec::from(timeout);
        let args = types::SubmitArgs::new().timespec(&ts);
        // Returns once the completions are in, at the timeout (ETIME), or on
        // a signal. Whatever it returns, `poll_write_sync` says how things
        // stand.
        self.submit_wait(want, &args);
        if watching
            && !self.ring().submission().is_empty()
            && (self.submit_queued().is_err() || !self.ring().submission().is_empty())
        {
            self.spoiled = true;
            self.watch_armed = false;
        }
        if with_bell || watching {
            // A ring or watched-descriptor event that ended this wait is taken
            // by it; one that comes later ends the next wait at once.
            self.collect();
            self.bell_rang = false;
            self.watch_fired = false;
        }
    }

    /// Settles the write of slot `slot` once its completions are all in: its
    /// outcome, or, for a write through the page cache that came up short,
    /// the rest written with a new sync behind it.
    fn settle(&mut self, slot: usize) {
        let Some(op) = self.slots[slot].as_mut() else {
            return;
        };
        if op.outcome.is_some() || !(op.write_done && op.sync_done) {
            return;
        }
        if op.direct {
            op.outcome = Some(match op.error.take() {
                Some(e) => Err(e),
                None if op.last_write == op.data().len() => Ok(()),
                // A direct write is made whole or not at all: one cut short
                // is not finished, and the log stops (D404).
                None => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "a direct write was cut short",
                )),
            });
            return;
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
                } else {
                    // On an error nothing of the slot's is in flight.
                    if let Err(e) = self.submit_pair(slot) {
                        let op = self.slots[slot].as_mut().expect("written again above");
                        op.outcome = Some(Err(e));
                    }
                    return;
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
        op.outcome = Some(match op.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        });
    }

    /// Takes the oldest write in flight out of its slot, and the slot after
    /// it becomes the oldest's. Called with a write in flight.
    fn take_oldest(&mut self) -> (usize, InFlight) {
        let slot = self.head;
        let op = self.slots[slot]
            .take()
            .expect("the oldest write in flight is in its slot");
        self.head = (slot + 1) % self.slots.len();
        self.count -= 1;
        (slot, op)
    }

    /// Leaves the buffer of `op`, the write of slot `slot`, to the kernel,
    /// which may still read it, and for a direct write the slot's staging
    /// memory too: neither is ever freed.
    fn leak(&mut self, slot: usize, op: InFlight) {
        std::mem::forget(op.buf);
        if op.direct {
            std::mem::forget(self.staging_of(slot).take());
            if slot == 0 {
                self.fixed_buf = false;
            }
        }
    }

    /// Blocks until the kernel holds no reference to a buffer in flight.
    /// Returns whether that was achieved. It hands the kernel nothing: what
    /// the kernel has not taken by now must never run.
    fn drain(&mut self) -> bool {
        // The kernel finishes completions for the ring's own thread, and only
        // the owner collects from it. Leaving the write uncollected here keeps
        // abandoning a file on another thread under the same leak rule as
        // `poll_write_sync`.
        if !self.on_owner() {
            return false;
        }
        // The completions of a slot held back have come, so the kernel is
        // done with them.
        #[cfg(test)]
        self.release();
        loop {
            self.collect();
            if self
                .slots
                .iter()
                .flatten()
                .all(|op| op.write_done && op.sync_done)
            {
                return true;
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

    /// Gives up on every write in flight, and lets their buffers go once
    /// the kernel is done with them. If that cannot be established each is
    /// leaked, with the staging memory of a direct write, because freeing
    /// memory the kernel may still read is worse.
    fn abandon(&mut self) {
        let drained = self.drain();
        while self.count > 0 {
            let (slot, op) = self.take_oldest();
            if !drained {
                self.leak(slot, op);
                self.spoiled = true;
            }
        }
    }
}

impl Drop for UringFile {
    fn drop(&mut self) {
        if self.count > 0 {
            self.abandon();
        }
    }
}

/// The completion of the poll that holds a directory sync back in the
/// tests ([`crate::std_fs::gate_next_dir_sync`]).
#[cfg(test)]
const GATE: u64 = 4;

/// A sync of a directory through an io_uring of its own
/// ([`Dir::begin_sync`](crate::Dir::begin_sync)): an fsync of the
/// directory's descriptor, which the kernel runs on a thread of its own,
/// as `Dir::sync` does on Linux in either [`SyncMode`](crate::SyncMode).
/// The ring is set up plainly, with none of [`RingSetup`]'s levels: the
/// kernel posts the completion itself, so any thread may look for it, and
/// a directory sync is rare enough that its ring is made for it.
pub(crate) struct DirSync {
    ring: IoUring,
    /// The directory, open while the sync may be on its way: the kernel
    /// may look its descriptor up only when it starts the sync.
    dir: Option<fs::File>,
    /// Whether the outcome has been given.
    told: bool,
    /// What holds the sync back, in the tests.
    #[cfg(test)]
    _gate: Option<crate::std_fs::DirSyncGate>,
}

impl DirSync {
    /// Begins the sync of the directory open as `dir`. Where no ring can be
    /// made, or the kernel takes nothing, nothing is on its way, and `dir`
    /// comes back.
    pub(crate) fn begin(dir: fs::File) -> Result<DirSync, fs::File> {
        let Ok(mut ring) = IoUring::new(ENTRIES) else {
            return Err(dir);
        };
        #[cfg(test)]
        let gate = crate::std_fs::take_dir_sync_gate();
        let fsync = opcode::Fsync::new(types::Fd(dir.as_raw_fd()))
            .build()
            .user_data(SYNC);
        let queued = {
            let mut queue = ring.submission();
            #[cfg(test)]
            if let Some(gate) = &gate {
                // The fsync is linked to a poll of the gate: it starts once
                // the gate has a byte to read.
                let poll = opcode::PollAdd::new(types::Fd(gate.as_raw_fd()), libc::POLLIN as u32)
                    .build()
                    .flags(squeue::Flags::IO_LINK)
                    .user_data(GATE);
                // SAFETY: the poll refers to no memory of ours, and the
                // socket it watches stays open while the sync does.
                if unsafe { queue.push(&poll) }.is_err() {
                    return Err(dir);
                }
            }
            // SAFETY: the fsync refers to no memory of ours, and the
            // directory's descriptor stays open while the sync may be on
            // its way (see `Drop`).
            unsafe { queue.push(&fsync) }.is_ok()
        };
        if !queued {
            return Err(dir);
        }
        // What the kernel did not take is dropped with the ring, never run.
        match ring.submit() {
            Ok(taken) if taken > 0 => Ok(DirSync {
                ring,
                dir: Some(dir),
                told: false,
                #[cfg(test)]
                _gate: gate,
            }),
            _ => Err(dir),
        }
    }
}

impl crate::fs::Pending for DirSync {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.told {
            return None;
        }
        let mut outcome = None;
        for cqe in self.ring.completion() {
            if cqe.user_data() == SYNC {
                let result = cqe.result();
                outcome = Some(if result < 0 {
                    Err(io::Error::from_raw_os_error(-result))
                } else {
                    Ok(())
                });
            }
        }
        self.told = outcome.is_some();
        outcome
    }

    /// Waits in the kernel for the completion, for [`RING_WAIT`] at most,
    /// as a file's ring without a bell does: nothing but the kernel ends
    /// the wait, so it stays short, and whatever else the thread waits for
    /// waits that long at most.
    fn wait(&mut self, timeout: Duration) {
        if self.told || !self.ring.completion().is_empty() {
            return;
        }
        let timeout = timeout.min(RING_WAIT);
        if !self.ring.params().is_feature_ext_arg() {
            std::thread::park_timeout(timeout);
            return;
        }
        let ts = types::Timespec::from(timeout);
        let args = types::SubmitArgs::new().timespec(&ts);
        // Returns once the completion is in, at the timeout, or on a
        // signal; `poll` says how things stand. The queue is empty: nothing
        // is handed to the kernel.
        let _ = self.ring.submitter().submit_with_args(1, &args);
    }
}

impl Drop for DirSync {
    fn drop(&mut self) {
        if !self.told {
            let _ = crate::fs::Pending::poll(self);
        }
        // A sync never seen to end may not have looked the directory's
        // descriptor up yet: it is left open rather than closed under the
        // kernel, which could then sync whatever file took the number.
        if !self.told {
            std::mem::forget(self.dir.take());
            #[cfg(test)]
            std::mem::forget(self._gate.take());
        }
    }
}

/// Maximum bytes requested by a single batched `IORING_OP_READ` entry (1 MiB).
const MAX_READ_BATCH_CHUNK: usize = 1 << 20;

/// Submission queue capacity of the thread-local multi-range read ring (power of two >= 20).
const READ_RING_ENTRIES: u32 = 32;

const _: () = assert!(READ_RING_ENTRIES as usize >= crate::fs::MAX_READ_RANGES);

/// Maximum retries on transient `EAGAIN` or `EBUSY` from `io_uring_enter`.
const READ_RING_TRANSIENT_RETRIES: u32 = 64;

thread_local! {
    /// Dedicated thread-local ring for synchronous batched multi-range reads,
    /// kept independent of every [`UringFile`]'s asynchronous write ring.
    static READ_RING: RefCell<Option<IoUring>> = const { RefCell::new(None) };
}

fn take_read_ring() -> Option<IoUring> {
    READ_RING
        .try_with(|cell| {
            if let Some(mut ring) = cell.borrow_mut().take() {
                let sq_empty = ring.submission().is_empty();
                let cq_empty = ring.completion().is_empty();
                if sq_empty && cq_empty {
                    return Some(ring);
                }
                drop(ring);
            }
            IoUring::new(READ_RING_ENTRIES).ok()
        })
        .ok()
        .flatten()
}

fn put_read_ring(ring: IoUring) {
    let _ = READ_RING.try_with(|cell| {
        *cell.borrow_mut() = Some(ring);
    });
}

fn same_file_meta(a: &fs::File, b: &fs::File) -> bool {
    match (a.metadata(), b.metadata()) {
        (Ok(ma), Ok(mb)) => (ma.dev(), ma.ino()) == (mb.dev(), mb.ino()),
        _ => false,
    }
}

enum BatchBuf {
    Heap(Vec<u8>),
    Aligned(AlignedBuf),
}

impl BatchBuf {
    fn as_slice(&self) -> &[u8] {
        match self {
            BatchBuf::Heap(v) => v.as_slice(),
            BatchBuf::Aligned(a) => a.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            BatchBuf::Heap(v) => v.as_mut_slice(),
            BatchBuf::Aligned(a) => a.as_mut_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

struct BatchReadJob {
    caller_idx: usize,
    file_idx: usize,
    req_offset: u64,
    req_end: u64,
    aligned_end: u64,
    cursor: u64,
    caller_done: usize,
    direct_align: usize,
    staging: Option<BatchBuf>,
    in_flight: bool,
    chunk_want: usize,
    outcome: Option<io::Result<usize>>,
}

fn prepare_batch_job(
    caller_idx: usize,
    file_idx: usize,
    offset: u64,
    len: usize,
    direct_align: usize,
) -> Result<BatchReadJob, io::Error> {
    let req_end = offset
        .checked_add(len as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a read past 2^64"))?;
    let align_u64 = direct_align as u64;
    let aligned_start = if direct_align > 1 {
        offset - offset % align_u64
    } else {
        offset
    };
    let aligned_end = if direct_align > 1 {
        req_end
            .checked_next_multiple_of(align_u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a read past 2^64"))?
    } else {
        req_end
    };
    let span = usize::try_from(aligned_end - aligned_start)
        .unwrap_or(usize::MAX)
        .min(MAX_READ_BATCH_CHUNK);
    let cap = if direct_align > 1 {
        (span / direct_align).max(1) * direct_align
    } else {
        span.max(1)
    };
    let staging = if direct_align > 1 {
        BatchBuf::Aligned(AlignedBuf::new(cap, direct_align))
    } else {
        BatchBuf::Heap(vec![0u8; cap])
    };
    Ok(BatchReadJob {
        caller_idx,
        file_idx,
        req_offset: offset,
        req_end,
        aligned_end,
        cursor: aligned_start,
        caller_done: 0,
        direct_align,
        staging: Some(staging),
        in_flight: false,
        chunk_want: 0,
        outcome: None,
    })
}

fn apply_cqe(
    jobs: &mut [BatchReadJob],
    remaining: &mut usize,
    user_data: u64,
    res: i32,
    copy_into: &mut dyn FnMut(usize, usize, &[u8]),
) {
    let Ok(job_idx) = usize::try_from(user_data) else {
        return;
    };
    let Some(job) = jobs.get_mut(job_idx) else {
        return;
    };
    if !job.in_flight {
        return;
    }
    job.in_flight = false;
    *remaining = remaining.saturating_sub(1);
    if res == -libc::EINTR {
        return;
    }
    if res < 0 {
        let err = res.checked_neg().map_or_else(
            || io::Error::other("invalid io_uring read result"),
            io::Error::from_raw_os_error,
        );
        job.outcome = Some(Err(err));
        return;
    }
    if res == 0 {
        job.outcome = Some(Ok(job.caller_done));
        return;
    }
    let got = (res as usize).min(job.chunk_want);
    let chunk_start = job.cursor;
    let chunk_end = chunk_start.saturating_add(got as u64);
    let from = job.req_offset.max(chunk_start);
    let to = job.req_end.min(chunk_end);
    if to > from
        && let Some(buf) = job.staging.as_ref()
    {
        let src_start = (from - chunk_start) as usize;
        let src_end = (to - chunk_start) as usize;
        let dst_start = (from - job.req_offset) as usize;
        copy_into(
            job.caller_idx,
            dst_start,
            &buf.as_slice()[src_start..src_end],
        );
        job.caller_done = job.caller_done.max((to - job.req_offset) as usize);
    }
    job.cursor = chunk_end;
    let direct_eof = job.direct_align > 1 && !got.is_multiple_of(job.direct_align);
    if job.cursor >= job.req_end || job.cursor >= job.aligned_end || direct_eof {
        job.outcome = Some(Ok(job.caller_done));
    }
}

fn drain_read_cqes(
    ring: &mut IoUring,
    jobs: &mut [BatchReadJob],
    remaining: &mut usize,
    copy_into: &mut dyn FnMut(usize, usize, &[u8]),
) {
    loop {
        let mut batch = [(0u64, 0i32); READ_RING_ENTRIES as usize];
        let mut count = 0usize;
        {
            for cqe in ring.completion() {
                batch[count] = (cqe.user_data(), cqe.result());
                count += 1;
                if count == batch.len() {
                    break;
                }
            }
        }
        if count == 0 {
            break;
        }
        for &(data, res) in &batch[..count] {
            apply_cqe(jobs, remaining, data, res, copy_into);
        }
    }
}

struct InFlightGuard<'a> {
    files: &'a mut [Option<fs::File>],
    jobs: &'a mut [BatchReadJob],
}

impl InFlightGuard<'_> {
    fn leak_in_flight(&mut self) {
        for job in self.jobs.iter_mut() {
            if job.in_flight {
                if let Some(buf) = job.staging.take() {
                    std::mem::forget(buf);
                }
                if let Some(file) = self.files.get_mut(job.file_idx).and_then(Option::take) {
                    std::mem::forget(file);
                }
                job.in_flight = false;
            }
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.leak_in_flight();
    }
}

fn run_read_batch(
    mut ring: IoUring,
    files: &mut [Option<fs::File>],
    jobs: &mut [BatchReadJob],
    copy_into: &mut dyn FnMut(usize, usize, &[u8]),
    counters: &Counters,
) {
    if jobs.is_empty() {
        put_read_ring(ring);
        return;
    }
    let mut guard = InFlightGuard { files, jobs };
    let mut counted_batch = false;
    let mut ring_broken = false;

    loop {
        let mut remaining = 0usize;
        {
            let mut sq = ring.submission();
            for (job_idx, job) in guard.jobs.iter_mut().enumerate() {
                if job.outcome.is_some() {
                    continue;
                }
                let Some(file) = guard.files.get(job.file_idx).and_then(Option::as_ref) else {
                    job.outcome = Some(Err(io::Error::other("missing file descriptor for read")));
                    continue;
                };
                let Some(buf) = job.staging.as_mut() else {
                    job.outcome = Some(Err(io::Error::other("missing staging buffer for read")));
                    continue;
                };
                let rem_u64 = job.aligned_end.saturating_sub(job.cursor);
                let chunk = usize::try_from(rem_u64)
                    .unwrap_or(usize::MAX)
                    .min(buf.len());
                if chunk == 0 {
                    job.outcome = Some(Ok(job.caller_done));
                    continue;
                }
                let Ok(len32) = u32::try_from(chunk) else {
                    job.outcome = Some(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read chunk exceeds u32",
                    )));
                    continue;
                };
                let fd = types::Fd(file.as_raw_fd());
                let ptr = buf.as_mut_slice().as_mut_ptr();
                let entry = opcode::Read::new(fd, ptr, len32)
                    .offset(job.cursor)
                    .build()
                    .user_data(job_idx as u64);
                // SAFETY: `buf` is a distinct heap-owned allocation (`Vec<u8>` or `AlignedBuf`)
                // unique to `job_idx` with at least `len32` writable bytes (aligned to
                // `job.direct_align` for `O_DIRECT` reads). Neither `buf` nor `files[job.file_idx]`
                // is touched or dropped while `job.in_flight` is true: we wait for the CQE before
                // reading `buf`, and if `submit_and_wait` fails or a panic unwinds with entries
                // still in flight, `InFlightGuard::drop` runs before `ring` drops and
                // `mem::forget`s every in-flight buffer and its owned `fs::File` descriptor so the
                // kernel can never access freed memory or a closed/reused descriptor.
                if unsafe { sq.push(&entry) }.is_err() {
                    ring_broken = true;
                    break;
                }
                job.in_flight = true;
                job.chunk_want = chunk;
                remaining += 1;
            }
        }
        if remaining == 0 {
            break;
        }
        if !counted_batch {
            counted_batch = true;
            counters.ring_read_batches.fetch_add(1, Relaxed);
            counters
                .ring_read_ranges
                .fetch_add(remaining as u64, Relaxed);
        }

        let mut transient = 0u32;
        let mut fatal_err: Option<io::Error> = None;
        while remaining > 0 {
            match ring.submit_and_wait(remaining) {
                Ok(_) => {
                    drain_read_cqes(&mut ring, guard.jobs, &mut remaining, copy_into);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    drain_read_cqes(&mut ring, guard.jobs, &mut remaining, copy_into);
                }
                Err(err)
                    if matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY))
                        && transient < READ_RING_TRANSIENT_RETRIES =>
                {
                    transient += 1;
                    drain_read_cqes(&mut ring, guard.jobs, &mut remaining, copy_into);
                    std::thread::yield_now();
                }
                Err(err) => {
                    drain_read_cqes(&mut ring, guard.jobs, &mut remaining, copy_into);
                    if remaining > 0 {
                        fatal_err = Some(err);
                    }
                    break;
                }
            }
        }

        if let Some(err) = fatal_err {
            ring_broken = true;
            guard.leak_in_flight();
            for job in guard.jobs.iter_mut() {
                if job.outcome.is_none() {
                    job.outcome = Some(Err(io::Error::new(err.kind(), err.to_string())));
                }
            }
            break;
        }
        if ring_broken {
            for job in guard.jobs.iter_mut() {
                if job.outcome.is_none() {
                    job.outcome = Some(Err(io::Error::other("io_uring submission queue full")));
                }
            }
            break;
        }
    }

    drop(guard);
    if !ring_broken {
        let sq_empty = ring.submission().is_empty();
        let cq_empty = ring.completion().is_empty();
        if sq_empty && cq_empty {
            put_read_ring(ring);
        }
    }
}

fn finalize_batch_results(
    count: usize,
    mut slots: Vec<Option<io::Result<usize>>>,
    jobs: Vec<BatchReadJob>,
) -> Vec<io::Result<usize>> {
    for job in jobs {
        if let Some(slot) = slots.get_mut(job.caller_idx) {
            *slot = Some(
                job.outcome
                    .unwrap_or_else(|| Err(io::Error::other("batched read produced no outcome"))),
            );
        }
    }
    let mut out = Vec::with_capacity(count);
    for slot in slots {
        out.push(slot.unwrap_or_else(|| Err(io::Error::other("batched read produced no outcome"))));
    }
    out
}

fn read_file_ranges_batch(
    file: &fs::File,
    ranges: &mut [(u64, &mut [u8])],
    counters: &Counters,
) -> Option<Vec<io::Result<usize>>> {
    let ring = take_read_ring()?;
    let Ok(owned) = file.try_clone() else {
        put_read_ring(ring);
        return None;
    };
    let mut files = vec![Some(owned)];
    let mut slots: Vec<Option<io::Result<usize>>> = (0..ranges.len()).map(|_| None).collect();
    let mut jobs = Vec::with_capacity(ranges.len());
    for (idx, (offset, buf)) in ranges.iter().enumerate() {
        if buf.is_empty() {
            slots[idx] = Some(Ok(0));
            continue;
        }
        match prepare_batch_job(idx, 0, *offset, buf.len(), 1) {
            Ok(job) => jobs.push(job),
            Err(err) => slots[idx] = Some(Err(err)),
        }
    }
    run_read_batch(
        ring,
        &mut files,
        &mut jobs,
        &mut |idx, dst, src| {
            ranges[idx].1[dst..dst + src.len()].copy_from_slice(src);
        },
        counters,
    );
    Some(finalize_batch_results(ranges.len(), slots, jobs))
}

fn read_file_direct_ranges_batch(
    cached: &fs::File,
    path: &Path,
    align: usize,
    ranges: &mut [(u64, &mut [u8])],
    counters: &Counters,
) -> Option<Vec<io::Result<usize>>> {
    if align == 0 || !align.is_power_of_two() || align > MAX_READ_BATCH_CHUNK {
        return None;
    }
    let ring = take_read_ring()?;
    let direct = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(path)
    {
        Ok(f) if same_file_meta(cached, &f) => f,
        _ => {
            put_read_ring(ring);
            return None;
        }
    };
    let mut files = vec![Some(direct)];
    let mut slots: Vec<Option<io::Result<usize>>> = (0..ranges.len()).map(|_| None).collect();
    let mut jobs = Vec::with_capacity(ranges.len());
    for (idx, (offset, buf)) in ranges.iter().enumerate() {
        if buf.is_empty() {
            slots[idx] = Some(Ok(0));
            continue;
        }
        match prepare_batch_job(idx, 0, *offset, buf.len(), align) {
            Ok(job) => {
                counters.direct_reads.fetch_add(1, Relaxed);
                let aligned = offset.is_multiple_of(align as u64)
                    && (buf.len() as u64).is_multiple_of(align as u64)
                    && buf.as_ptr().addr().is_multiple_of(align);
                if !aligned {
                    counters.direct_reads_staged.fetch_add(1, Relaxed);
                }
                jobs.push(job);
            }
            Err(err) => slots[idx] = Some(Err(err)),
        }
    }
    run_read_batch(
        ring,
        &mut files,
        &mut jobs,
        &mut |idx, dst, src| {
            ranges[idx].1[dst..dst + src.len()].copy_from_slice(src);
        },
        counters,
    );
    Some(finalize_batch_results(ranges.len(), slots, jobs))
}

/// Reads up to 20 `(name, offset, buf)` ranges across files in `dir_path` in a
/// single batched io_uring submission. Returns `None` if no ring can be opened,
/// letting the caller fall back to serial reads.
pub(crate) fn read_dir_ranges_batch(
    dir_path: &Path,
    ranges: &mut [(&str, u64, &mut [u8])],
    counters: &Counters,
) -> Option<Vec<io::Result<usize>>> {
    let ring = take_read_ring()?;
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut files: Vec<Option<fs::File>> = Vec::new();
    let mut slots: Vec<Option<io::Result<usize>>> = (0..ranges.len()).map(|_| None).collect();
    let mut jobs = Vec::with_capacity(ranges.len());

    for (idx, (name, offset, buf)) in ranges.iter().enumerate() {
        if let Err(err) = check_name(name) {
            slots[idx] = Some(Err(err));
            continue;
        }
        let file_idx = if let Some(&existing) = by_name.get(*name) {
            existing
        } else {
            match fs::OpenOptions::new().read(true).open(dir_path.join(*name)) {
                Ok(f) => {
                    let fi = files.len();
                    files.push(Some(f));
                    by_name.insert((*name).to_string(), fi);
                    fi
                }
                Err(err) => {
                    slots[idx] = Some(Err(err));
                    continue;
                }
            }
        };
        if buf.is_empty() {
            slots[idx] = Some(Ok(0));
            continue;
        }
        match prepare_batch_job(idx, file_idx, *offset, buf.len(), 1) {
            Ok(job) => jobs.push(job),
            Err(err) => slots[idx] = Some(Err(err)),
        }
    }

    run_read_batch(
        ring,
        &mut files,
        &mut jobs,
        &mut |idx, dst, src| {
            ranges[idx].2[dst..dst + src.len()].copy_from_slice(src);
        },
        counters,
    );
    Some(finalize_batch_results(ranges.len(), slots, jobs))
}

/// Reads up to 20 `(name, offset, buf)` ranges past the page cache (`O_DIRECT`)
/// across files in `dir_path` in a single batched io_uring submission. Returns
/// `None` if no ring can be opened, letting the caller fall back to serial reads.
pub(crate) fn read_dir_direct_ranges_batch(
    dir_path: &Path,
    unit: usize,
    ranges: &mut [(&str, u64, &mut [u8])],
    counters: &Counters,
) -> Option<Vec<io::Result<usize>>> {
    let ring = take_read_ring()?;
    enum DirectOpenCache {
        Ready(usize, usize),
        Failed(io::ErrorKind, String),
    }
    let mut by_name: HashMap<String, DirectOpenCache> = HashMap::new();
    let mut files: Vec<Option<fs::File>> = Vec::new();
    let mut slots: Vec<Option<io::Result<usize>>> = (0..ranges.len()).map(|_| None).collect();
    let mut jobs = Vec::with_capacity(ranges.len());

    for (idx, (name, offset, buf)) in ranges.iter().enumerate() {
        if let Err(err) = check_name(name) {
            slots[idx] = Some(Err(err));
            continue;
        }
        let opened = if let Some(cached_entry) = by_name.get(*name) {
            match cached_entry {
                DirectOpenCache::Ready(fi, align) => Ok((*fi, *align)),
                DirectOpenCache::Failed(kind, msg) => Err(io::Error::new(*kind, msg.clone())),
            }
        } else {
            let full = dir_path.join(*name);
            let res = fs::OpenOptions::new()
                .read(true)
                .open(&full)
                .and_then(|cached| {
                    let Some((align, mem)) = direct_read_unit(&cached, &full, unit) else {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "its file system does not support reads past the page cache",
                        ));
                    };
                    let eff_align = align.max(mem);
                    if eff_align == 0
                        || !eff_align.is_power_of_two()
                        || eff_align > MAX_READ_BATCH_CHUNK
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "direct read alignment is unsupported for batched reads",
                        ));
                    }
                    let direct = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECT)
                        .open(&full)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::Unsupported,
                                "it cannot be opened again to be read past the page cache",
                            )
                        })?;
                    if !same_file_meta(&cached, &direct) {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "its path no longer names it",
                        ));
                    }
                    let fi = files.len();
                    files.push(Some(direct));
                    Ok((fi, eff_align))
                });
            match &res {
                Ok((fi, align)) => {
                    by_name.insert((*name).to_string(), DirectOpenCache::Ready(*fi, *align));
                }
                Err(err) => {
                    by_name.insert(
                        (*name).to_string(),
                        DirectOpenCache::Failed(err.kind(), err.to_string()),
                    );
                }
            }
            res
        };
        let (file_idx, eff_align) = match opened {
            Ok(pair) => pair,
            Err(err) => {
                slots[idx] = Some(Err(err));
                continue;
            }
        };
        if buf.is_empty() {
            slots[idx] = Some(Ok(0));
            continue;
        }
        match prepare_batch_job(idx, file_idx, *offset, buf.len(), eff_align) {
            Ok(job) => {
                counters.direct_reads.fetch_add(1, Relaxed);
                let aligned = offset.is_multiple_of(eff_align as u64)
                    && (buf.len() as u64).is_multiple_of(eff_align as u64)
                    && buf.as_ptr().addr().is_multiple_of(eff_align);
                if !aligned {
                    counters.direct_reads_staged.fetch_add(1, Relaxed);
                }
                jobs.push(job);
            }
            Err(err) => slots[idx] = Some(Err(err)),
        }
    }

    run_read_batch(
        ring,
        &mut files,
        &mut jobs,
        &mut |idx, dst, src| {
            ranges[idx].2[dst..dst + src.len()].copy_from_slice(src);
        },
        counters,
    );
    Some(finalize_batch_results(ranges.len(), slots, jobs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_WRITES_IN_FLIGHT;
    use crate::std_fs::StdStats;
    use std::time::{Duration, Instant};

    /// A ring of a file with one write in flight, as [`super::build_ring`]
    /// makes it.
    fn build_ring(
        setup: RingSetup,
        refuses: &dyn Fn(RingSetup) -> bool,
    ) -> io::Result<(IoUring, RingSetup)> {
        super::build_ring(setup, entries(1), refuses)
    }

    /// As [`file_under`], the file asked to carry `slots` writes in flight,
    /// opening itself again by its name through its directory, as the files
    /// of a directory asked for them do.
    fn carrying(
        base: &Path,
        tag: &str,
        direct: bool,
        slots: usize,
    ) -> Option<(PathBuf, UringFile)> {
        let (dir, mut f) = file_under(base, tag, direct)?;
        let at = Arc::new(open_dir(&dir).unwrap());
        f.carry_with(Reopen::new(at, "log", slots).unwrap());
        Some((dir, f))
    }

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
        assert_direct_flag(&f.direct().unwrap().file);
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
    fn a_direct_write_made_from_a_copy_and_abandoned_on_another_thread_leaves_the_copy_to_the_kernel()
     {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "stray-copy-abandon", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            fs::remove_dir_all(dir).unwrap();
            return;
        };
        // A plain ring posts its completion without the thread entering the
        // kernel again, so a ready completion can already sit in the ring when
        // another thread abandons the file.
        f.setup = RingSetup::Plain;
        let mem = f.direct_mem_align();
        let mut buf: IoBuf = Vec::with_capacity(align + 2 * mem);
        let from = (mem - buf.as_ptr().addr() % mem) % mem + 1;
        buf.resize(from, 0);
        buf.extend(vec![1; align]);
        f.begin_write_sync_from(0, buf, from, 0).unwrap();
        assert_eq!(f.got, Some(RingSetup::Plain));
        assert_eq!(f.counters.snapshot().direct_staged, 1);
        assert!(f.staging.is_some());
        let start = Instant::now();
        while f.ring().completion().is_empty() {
            assert!(start.elapsed() < Duration::from_secs(5), "never completed");
            std::thread::sleep(Duration::from_millis(1));
        }
        let f = std::thread::spawn(move || {
            f.abandon();
            f
        })
        .join()
        .unwrap();
        assert_eq!(f.count, 0);
        assert!(f.spoiled);
        assert!(
            f.staging.is_none(),
            "abandoning on another thread must leave the copy to the kernel without collecting"
        );
        assert!(!f.fixed_buf);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn multi_slot_direct_writes_made_from_copies_leave_every_copy_to_the_kernel_on_another_thread()
    {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = carrying(&base, "stray-copy-slots", true, 2) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            fs::remove_dir_all(dir).unwrap();
            return;
        };
        let mem = f.direct_mem_align();
        let misaligned = |fill: u8| {
            let mut buf: IoBuf = Vec::with_capacity(align + 2 * mem);
            let from = (mem - buf.as_ptr().addr() % mem) % mem + 1;
            buf.resize(from, 0);
            buf.extend(vec![fill; align]);
            (buf, from)
        };
        let (one, from_one) = misaligned(1);
        let (two, from_two) = misaligned(2);
        f.begin_write_sync_from(0, one, from_one, 0).unwrap();
        f.begin_write_sync_from(align as u64, two, from_two, 0)
            .unwrap();
        assert_eq!(f.counters.snapshot().direct_staged, 2);
        assert!(f.staging.is_some() && f.others_staging[0].is_some());
        let (first, f) = std::thread::spawn(move || {
            let first = f.poll_write_sync().map(|(_, result)| result);
            assert!(f.staging.is_none(), "slot 0 copy must be left on poll");
            assert!(
                f.others_staging[0].is_some(),
                "slot 1 is still in flight until polled or abandoned"
            );
            assert_eq!(f.count, 1);
            f.abandon();
            (first, f)
        })
        .join()
        .unwrap();
        assert!(first.expect("an answer at once").is_err());
        assert_eq!(f.count, 0);
        assert!(f.spoiled);
        assert!(f.staging.is_none());
        assert!(
            f.others_staging[0].is_none(),
            "slot 1 copy must be left when abandoned on another thread"
        );
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_wait_on_another_thread_does_not_collect_from_the_ring() {
        let Some((dir, mut f)) = file("stray-wait") else {
            return;
        };
        f.setup = RingSetup::Plain;
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        let start = Instant::now();
        while f.ring().completion().is_empty() {
            assert!(start.elapsed() < Duration::from_secs(5), "never completed");
            std::thread::sleep(Duration::from_millis(1));
        }
        let (waited, mut f) = std::thread::spawn(move || {
            let began = Instant::now();
            f.wait_write_sync(Duration::from_secs(10));
            (began.elapsed(), f)
        })
        .join()
        .unwrap();
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
        assert!(
            !f.ring().completion().is_empty(),
            "a non-owner wait must not consume completions from the owner's ring"
        );
        let op = f.slots[0].as_ref().expect("the write is still in flight");
        assert!(
            !op.write_done && !op.sync_done,
            "a non-owner wait must not route completions"
        );
        wait_done(&mut f).unwrap();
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
        assert_direct_flag(&f.direct().unwrap().file);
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
        assert_direct_flag(&f.direct().unwrap().file);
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
        assert_eq!(stats.direct_staged, 1, "only the unaligned round staged");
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

    fn assert_direct_flag(file: &fs::File) {
        // SAFETY: `fcntl` reads the flags of a descriptor open across the call.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(
            flags >= 0 && flags & libc::O_DIRECT != 0,
            "opened past the page cache (flags={flags:#x})"
        );
    }

    #[test]
    fn a_direct_write_works_with_or_without_the_file_and_the_memory_registered() {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "unregistered", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            return;
        };
        assert_direct_flag(&f.direct().unwrap().file);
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
        assert_eq!(stats.direct_refused, 0);
        assert_eq!(stats.paired_writes, 0);
        assert_eq!(stats.direct_writes as usize, want.len() / align);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_direct_write_is_reported_once_and_never_made_again() {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = file_under(&base, "fails", true) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            return;
        };
        assert_direct_flag(&f.direct().unwrap().file);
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
        let stats = f.counters.snapshot();
        assert!(stats.direct_writes >= 1);
        assert_eq!(stats.paired_writes, 0);
        assert_eq!(stats.direct_refused, 0);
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

    /// Creates a real Linux `epoll` fd watching a non-blocking `eventfd` so
    /// tests pin the kernel assumption that an `io_uring` `PollAdd` on an
    /// epoll descriptor completes both when already ready and when signalled
    /// mid-wait.
    fn epoll_over_eventfd() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        // SAFETY: `eventfd` takes no pointers and returns a fresh descriptor.
        let ev = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(ev >= 0, "eventfd failed");
        // SAFETY: `ev` is newly created and owned by nothing else.
        let ev = unsafe { std::os::fd::OwnedFd::from_raw_fd(ev) };
        // SAFETY: `epoll_create1` takes no pointers and returns a fresh fd.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0, "epoll_create1 failed");
        // SAFETY: `ep` is newly created and owned by nothing else.
        let ep = unsafe { std::os::fd::OwnedFd::from_raw_fd(ep) };
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 1,
        };
        // SAFETY: `ep` and `ev` are open descriptors owned above and `event`
        // lives across the call.
        let rc = unsafe {
            libc::epoll_ctl(
                ep.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                ev.as_raw_fd(),
                &mut event,
            )
        };
        assert_eq!(rc, 0, "epoll_ctl ADD failed");
        (ep, ev)
    }

    fn signal_eventfd(fd: RawFd) {
        let one: u64 = 1;
        // SAFETY: writes 8 bytes from `one` (valid across call) to open eventfd.
        let n = unsafe { libc::write(fd, (&raw const one).cast(), 8) };
        assert_eq!(n, 8);
    }

    fn drain_eventfd(fd: RawFd) {
        let mut val: u64 = 0;
        // SAFETY: reads at most 8 bytes into `val` from non-blocking eventfd.
        let _ = unsafe { libc::read(fd, (&raw mut val).cast(), 8) };
    }

    #[test]
    fn a_wait_in_a_ring_watching_an_epoll_fd_ends_when_it_is_ready_before_or_during_the_wait() {
        let Some((dir, probe)) = file("watch-epoll") else {
            return;
        };
        drop(probe);
        fs::remove_dir_all(dir).unwrap();
        let bell = Doorbell::install().expect("a bell");
        for setup in SETUPS {
            bell.wait(Duration::ZERO);
            let (ep, ev) = epoll_over_eventfd();
            let ev_raw = ev.as_raw_fd();
            let (mut f, mut read, full) = stuck_pipe(setup);
            assert!(f.watch_fd(Some(ep.as_raw_fd())));
            f.begin_write_sync(0, vec![1; 4096]).unwrap();
            assert!(f.wait_ends_on_bell(), "{setup:?}");

            // Nothing ready: wait lasts its timeout.
            let start = Instant::now();
            f.wait_write_sync(Duration::from_millis(80));
            let waited = start.elapsed();
            assert!(waited >= Duration::from_millis(40), "{setup:?}: {waited:?}");

            // Becomes ready during a 30s wait: wakes promptly.
            let thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(40));
                signal_eventfd(ev_raw);
            });
            let start = Instant::now();
            f.wait_write_sync(Duration::from_secs(30));
            let waited = start.elapsed();
            thread.join().unwrap();
            assert!(waited < Duration::from_secs(10), "{setup:?}: {waited:?}");

            // Already ready before the next wait arms its one-shot poll: ends at once.
            let start = Instant::now();
            f.wait_write_sync(Duration::from_secs(30));
            let waited = start.elapsed();
            assert!(waited < Duration::from_secs(10), "{setup:?}: {waited:?}");

            // Drain eventfd: wait lasts its time again.
            drain_eventfd(ev.as_raw_fd());
            let start = Instant::now();
            f.wait_write_sync(Duration::from_millis(80));
            let waited = start.elapsed();
            assert!(waited >= Duration::from_millis(40), "{setup:?}: {waited:?}");

            // Clear watched descriptor before dropping `ep` / `ev`.
            assert!(!f.watch_fd(None));
            let mut room = vec![0u8; full];
            std::io::Read::read_exact(&mut read, &mut room).unwrap();
            assert!(wait_done(&mut f).is_err());
            drop(f);
            drop(ep);
            drop(ev);
        }
    }

    #[test]
    fn a_ring_that_cannot_be_waited_in_waits_on_the_watched_descriptor_and_does_not_park() {
        let Some((dir, probe)) = file("watch-fallback") else {
            return;
        };
        drop(probe);
        fs::remove_dir_all(dir).unwrap();
        let bell = Doorbell::install().expect("a bell");
        bell.wait(Duration::ZERO);
        let (ep, ev) = epoll_over_eventfd();
        let ev_raw = ev.as_raw_fd();
        let (mut f, mut read, full) = stuck_pipe(RingSetup::default());
        assert!(f.watch_fd(Some(ep.as_raw_fd())));
        f.begin_write_sync(0, vec![1; 4096]).unwrap();

        // Push an unsubmitted Nop into the submission queue so `wait_in_ring`
        // sees `!sq.is_empty()` and cannot enter the ring.
        let nop = opcode::Nop::new().build().user_data(99);
        // SAFETY: `Nop` touches no memory; pushed solely to exercise the
        // non-empty SQ fallback path in `wait_in_ring`.
        assert!(unsafe { f.ring().submission().push(&nop).is_ok() });
        assert!(!f.ring().submission().is_empty());

        // Woken by the watched epoll descriptor via `ppoll(2)` (not parked).
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            signal_eventfd(ev_raw);
        });
        let start = Instant::now();
        f.wait_write_sync(Duration::from_secs(30));
        let waited = start.elapsed();
        thread.join().unwrap();
        assert!(
            waited < Duration::from_secs(10),
            "fallback parked instead of polling watch_fd: {waited:?}"
        );
        drain_eventfd(ev.as_raw_fd());

        // Also woken by the doorbell via `ppoll(2)` on the same fallback path.
        let ringer = bell.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            ringer.ring();
        });
        let start = Instant::now();
        f.wait_write_sync(Duration::from_secs(30));
        let waited = start.elapsed();
        thread.join().unwrap();
        assert!(
            waited < Duration::from_secs(10),
            "fallback did not wake on bell: {waited:?}"
        );

        assert!(!f.watch_fd(None));
        // Clean up the stuck pipe so `drop(f)` drains cleanly without entering
        // `wait_write_sync` while the test's unsubmitted `Nop` sits in the SQ.
        let mut room = vec![0u8; full];
        std::io::Read::read_exact(&mut read, &mut room).unwrap();
        assert!(finish(&mut f).expect("write ended").is_err());
        drop(f);
        drop(ep);
        drop(ev);
    }

    #[test]
    fn a_watched_ring_recovers_from_transient_flush_errors_on_poll_add() {
        let Some((dir, probe)) = file("watch-flush-recover") else {
            return;
        };
        drop(probe);
        fs::remove_dir_all(dir).unwrap();
        let bell = Doorbell::install().expect("a bell");
        bell.wait(Duration::ZERO);
        let (ep, ev) = epoll_over_eventfd();
        let ev_raw = ev.as_raw_fd();
        let (mut f, mut read, full) = stuck_pipe(RingSetup::default());
        assert!(!f.watch_fd(Some(-1)), "negative fds must be rejected");
        assert!(f.watch_fd(Some(ep.as_raw_fd())));
        f.begin_write_sync(0, vec![1; 4096]).unwrap();

        // First refusal skips the combined `submit_with_args` enter (leaving
        // `PollAdd` queued in the SQ); the second simulates a transient
        // `EAGAIN` on the recovery `submit_queued()` call before succeeding.
        f.refuse.extend([libc::EINTR, libc::EAGAIN]);
        f.wait_write_sync(Duration::from_millis(50));
        assert!(f.refuse.is_empty(), "both transient errors were exercised");
        assert!(!f.spoiled, "transient flush refusal must not spoil ring");
        assert!(f.watch_armed, "PollAdd remained armed after flush recovery");
        assert!(f.ring().submission().is_empty());
        assert!(f.wait_ends_on_bell());

        // The recovered one-shot poll still wakes a subsequent wait promptly.
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            signal_eventfd(ev_raw);
        });
        let start = Instant::now();
        f.wait_write_sync(Duration::from_secs(30));
        let waited = start.elapsed();
        thread.join().unwrap();
        assert!(
            waited < Duration::from_secs(10),
            "recovered PollAdd did not wake wait: {waited:?}"
        );
        drain_eventfd(ev.as_raw_fd());

        // Re-arm and verify `cancel_watch` also recovers from transient EAGAIN.
        f.wait_write_sync(Duration::from_millis(20));
        assert!(f.watch_armed);
        f.refuse.push_back(libc::EAGAIN);
        assert!(!f.watch_fd(None));
        assert!(f.refuse.is_empty());
        assert!(!f.spoiled);
        assert!(!f.watch_armed);
        assert!(f.ring().submission().is_empty());
        assert!(f.wait_ends_on_bell());

        let mut room = vec![0u8; full];
        std::io::Read::read_exact(&mut read, &mut room).unwrap();
        assert!(wait_done(&mut f).is_err());
        drop(f);
        drop(ep);
        drop(ev);
    }

    #[test]
    fn a_watched_ring_whose_flush_takes_zero_entries_spoils_and_clears_watch_armed() {
        let Some((dir, probe)) = file("watch-flush-zero") else {
            return;
        };
        drop(probe);
        fs::remove_dir_all(dir).unwrap();
        let bell = Doorbell::install().expect("a bell");
        bell.wait(Duration::ZERO);
        let (ep, ev) = epoll_over_eventfd();

        // Case 1: `wait_in_ring` leaves `PollAdd` in SQ when `submit_queued`
        // returns `Ok(0)` -> ring spoils, `watch_armed` clears, and
        // `wait_ends_on_bell` becomes `false`.
        {
            let (mut f, mut read, full) = stuck_pipe(RingSetup::default());
            assert!(f.watch_fd(Some(ep.as_raw_fd())));
            f.begin_write_sync(0, vec![1; 4096]).unwrap();
            assert!(f.wait_ends_on_bell());
            f.take_at_most = Some(0);
            f.wait_write_sync(Duration::from_millis(20));
            assert!(f.spoiled, "Ok(0) leaving PollAdd in SQ must spoil ring");
            assert!(!f.watch_armed, "spoiled ring must clear watch_armed");
            assert!(
                !f.wait_ends_on_bell(),
                "spoiled ring must report wait_ends_on_bell() == false"
            );
            assert!(!f.watch_fd(None));
            let mut room = vec![0u8; full];
            std::io::Read::read_exact(&mut read, &mut room).unwrap();
            assert!(finish(&mut f).expect("write ended").is_err());
            drop(f);
        }

        // Case 2: `cancel_watch` leaves `PollRemove` in SQ when `submit_queued`
        // returns `Ok(0)` -> ring spoils and `wait_ends_on_bell` becomes false.
        {
            let (mut f, mut read, full) = stuck_pipe(RingSetup::default());
            assert!(f.watch_fd(Some(ep.as_raw_fd())));
            f.begin_write_sync(0, vec![1; 4096]).unwrap();
            f.wait_write_sync(Duration::from_millis(20));
            assert!(f.watch_armed);
            assert!(f.wait_ends_on_bell());
            f.take_at_most = Some(0);
            assert!(!f.watch_fd(None));
            assert!(f.spoiled, "Ok(0) leaving PollRemove in SQ must spoil ring");
            assert!(!f.watch_armed);
            assert!(
                !f.wait_ends_on_bell(),
                "spoiled ring must report wait_ends_on_bell() == false"
            );
            let mut room = vec![0u8; full];
            std::io::Read::read_exact(&mut read, &mut room).unwrap();
            assert!(finish(&mut f).expect("write ended").is_err());
            drop(f);
        }

        drop(ep);
        drop(ev);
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
                    assert!(paused < least + Duration::from_secs(10), "{paused:?}");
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
        assert!(took < paused() + Duration::from_secs(10), "{took:?}");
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

    /// Whether every write `f` has in flight but the oldest is settled.
    fn later_settled(f: &UringFile) -> bool {
        (1..f.count).all(|n| {
            let slot = (f.head + n) % f.slots.len();
            f.slots[slot]
                .as_ref()
                .is_some_and(|op| op.outcome.is_some())
        })
    }

    #[test]
    fn writes_in_flight_at_once_each_with_its_sync_come_back_in_the_order_begun() {
        for k in [2, 4, MAX_WRITES_IN_FLIGHT] {
            let Some((dir, mut f)) = carrying(&std::env::temp_dir(), &format!("k{k}"), false, k)
            else {
                return;
            };
            assert_eq!(f.writes_in_flight(), k, "asked for, before the first write");
            let total = 4 * k as u8;
            let mut next = 0u8;
            for _ in 0..k {
                f.begin_write_sync(u64::from(next) * 4096, vec![next + 1; 4096])
                    .unwrap();
                next += 1;
            }
            assert_eq!(f.writes_in_flight(), k);
            assert_eq!(f.others.len(), k - 1, "a description for each slot");
            assert_eq!(
                f.begin_write_sync(u64::from(next) * 4096, vec![0; 4096])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock,
                "every slot is taken"
            );
            let entries = f.ring.as_ref().unwrap().params().sq_entries();
            assert_eq!(entries, super::entries(k));
            assert!(entries as usize > 2 * k);
            // Each outcome as it comes back, in the order begun, and a write
            // begun on the slot it leaves.
            for back in 0..total {
                let (mut buf, result) = wait_back(&mut f);
                result.unwrap();
                assert!(buf == vec![back + 1; 4096], "outcome {back} out of order");
                if next < total {
                    buf.fill(next + 1);
                    f.begin_write_sync(u64::from(next) * 4096, buf).unwrap();
                    next += 1;
                }
            }
            let stats = f.counters.snapshot();
            assert_eq!(stats.most_writes_in_flight, k as u64);
            assert_eq!(stats.paired_writes, u64::from(total));
            assert_eq!(stats.in_flight_refused, 0);
            let want: Vec<u8> = (0..total).flat_map(|i| vec![i + 1; 4096]).collect();
            assert_reads(&f, &want);
            drop(f);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn each_slot_writes_and_syncs_through_an_open_file_description_of_its_own() {
        let Some((dir, mut f)) = carrying(&std::env::temp_dir(), "descriptions", false, 2) else {
            return;
        };
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        wait_back(&mut f).1.unwrap();
        let (a, b) = (f.description(0), f.description(1));
        assert_ne!(a.as_raw_fd(), b.as_raw_fd());
        let (ma, mb) = (a.metadata().unwrap(), b.metadata().unwrap());
        assert_eq!((ma.dev(), ma.ino()), (mb.dev(), mb.ino()), "the same file");
        // SAFETY: `lseek` changes or reads the position of a description
        // that stays open across the call.
        let seek = |fd: RawFd, to: i64| unsafe { libc::lseek(fd, to, libc::SEEK_SET) };
        // SAFETY: as above.
        let at = |fd: RawFd| unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
        assert_eq!(seek(a.as_raw_fd(), 0), 0);
        assert_eq!(seek(b.as_raw_fd(), 1234), 1234);
        assert_eq!(
            at(a.as_raw_fd()),
            0,
            "a seek on one slot's description moved the other's"
        );
        assert_eq!(at(b.as_raw_fd()), 1234);
        // The check can fail: a description made with `dup` is the file's
        // own, and a seek on either moves both.
        let dup = a.try_clone().unwrap();
        assert_eq!(seek(dup.as_raw_fd(), 777), 777);
        assert_eq!(at(a.as_raw_fd()), 777, "the control did not share");
        drop(dup);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_later_write_done_first_waits_for_the_outcome_of_every_one_begun_before_it() {
        let Some((dir, mut f)) = carrying(&std::env::temp_dir(), "held", false, 3) else {
            return;
        };
        f.hold = Some(0);
        for i in 0..3u8 {
            f.begin_write_sync(u64::from(i) * 4096, vec![i + 1; 4096])
                .unwrap();
        }
        // The second and third are done, the first's completions held back.
        let start = Instant::now();
        while !later_settled(&f) {
            assert!(
                f.poll_write_sync().is_none(),
                "an outcome before the oldest's"
            );
            assert!(start.elapsed() < Duration::from_secs(10), "never done");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            f.poll_write_sync().is_none(),
            "an outcome before the oldest's"
        );
        assert_eq!(
            f.begin_write_sync(3 * 4096, vec![4; 4096])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "a slot frees only when its outcome is given, in order"
        );
        f.release();
        for i in 0..3u8 {
            let (buf, result) = wait_back(&mut f);
            result.unwrap();
            assert_eq!(buf[0], i + 1, "outcomes in the order begun");
        }
        assert_eq!(f.count, 0);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_write_between_two_that_succeed_is_reported_in_its_place() {
        let Some((dir, mut f)) = carrying(&std::env::temp_dir(), "middle", false, 3) else {
            return;
        };
        f.fed.push_back((tag(1, WRITE), -libc::EIO));
        f.fed.push_back((tag(1, SYNC), -libc::ECANCELED));
        for i in 0..3u8 {
            f.begin_write_sync(u64::from(i) * 4096, vec![i + 1; 4096])
                .unwrap();
        }
        let (first, second, third) = (wait_back(&mut f), wait_back(&mut f), wait_back(&mut f));
        assert_eq!(first.0[0], 1);
        first.1.unwrap();
        assert_eq!(second.0[0], 2);
        assert_eq!(second.1.unwrap_err().raw_os_error(), Some(libc::EIO));
        assert_eq!(third.0[0], 3);
        third.1.unwrap();
        assert!(f.fed.is_empty(), "both results were fed");
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_later_write_that_came_up_short_goes_on_before_the_oldest_is_done() {
        let Some((dir, mut f)) = carrying(&std::env::temp_dir(), "short-later", false, 2) else {
            return;
        };
        f.hold = Some(0);
        f.fed.push_back((tag(1, WRITE), 1000));
        f.fed.push_back((tag(1, SYNC), -libc::ECANCELED));
        f.begin_write_sync(0, vec![1; 4096]).unwrap();
        f.begin_write_sync(4096, vec![2; 4096]).unwrap();
        assert_eq!(f.pushed, 4);
        let start = Instant::now();
        while f.pushed < 6 {
            assert!(
                f.poll_write_sync().is_none(),
                "an outcome before the oldest's"
            );
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the rest never went"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(f.fed.is_empty(), "both results were fed");
        f.release();
        for i in 0..2u8 {
            let (buf, result) = wait_back(&mut f);
            result.unwrap();
            assert_eq!(buf[0], i + 1);
        }
        assert_eq!(
            f.pushed, 6,
            "the rest went out once, with a sync of its own"
        );
        let want: Vec<u8> = [vec![1; 4096], vec![2; 4096]].concat();
        assert_reads(&f, &want);
        drop(f);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_its_name_no_longer_names_carries_one_write_and_is_counted() {
        for replaced in [false, true] {
            let tag = if replaced { "replaced" } else { "renamed-away" };
            let Some((dir, mut f)) = carrying(&std::env::temp_dir(), tag, false, 2) else {
                return;
            };
            fs::rename(dir.join("log"), dir.join("moved")).unwrap();
            if replaced {
                fs::write(dir.join("log"), b"another").unwrap();
            }
            f.begin_write_sync(0, vec![1; 4096]).unwrap();
            assert_eq!(f.writes_in_flight(), 1, "{tag}");
            assert!(
                f.others.is_empty(),
                "{tag}: every description made is closed"
            );
            assert_eq!(
                f.begin_write_sync(4096, vec![2; 4096]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            wait_back(&mut f).1.unwrap();
            assert_eq!(f.counters.snapshot().in_flight_refused, 1, "{tag}");
            assert_eq!(f.ring.as_ref().unwrap().params().sq_entries(), ENTRIES);
            drop(f);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn direct_writes_in_flight_at_once_each_go_through_a_description_and_memory_of_their_own() {
        let base = std::env::temp_dir();
        let Some((dir, mut f)) = carrying(&base, "direct-slots", true, 2) else {
            return;
        };
        let Some(align) = f.direct().map(|d| d.align) else {
            assert_ne!(reports_direct(&base), Some(true), "direct writes expected");
            return;
        };
        assert_direct_flag(&f.direct().unwrap().file);
        // From memory off the alignment, so that each is copied, into the
        // staging memory of its own slot, while the other is in flight.
        let mut one = vec![0; align + 1];
        one[1..].fill(1);
        let mut two = vec![0; align + 1];
        two[1..].fill(2);
        f.begin_write_sync_from(0, one, 1, 0).unwrap();
        f.begin_write_sync_from(align as u64, two, 1, 0).unwrap();
        assert_eq!(
            f.direct_others.len(),
            1,
            "a direct description for the second slot"
        );
        for description in [&f.direct().unwrap().file, &f.direct_others[0]] {
            // SAFETY: `fcntl` reads the flags of a descriptor open across
            // the call.
            let flags = unsafe { libc::fcntl(description.as_raw_fd(), libc::F_GETFL) };
            assert!(
                flags >= 0 && flags & libc::O_DIRECT != 0,
                "opened past the page cache"
            );
        }
        assert!(f.staging.is_some() && f.others_staging[0].is_some());
        for i in 0..2u8 {
            let (buf, result) = wait_back(&mut f);
            result.unwrap();
            assert_eq!(buf[1], i + 1);
        }
        assert!(
            !f.fixed_buf,
            "memory is registered only for a file of one slot"
        );
        let stats = f.counters.snapshot();
        assert_eq!((stats.direct_writes, stats.direct_staged), (2, 2));
        assert_eq!(stats.most_writes_in_flight, 2);
        drop(f);
        let mut back = vec![0u8; 2 * align];
        fs::File::open(dir.join("log"))
            .unwrap()
            .read_exact_at(&mut back, 0)
            .unwrap();
        assert!(back == [vec![1; align], vec![2; align]].concat());
        fs::remove_dir_all(dir).unwrap();
    }
}
