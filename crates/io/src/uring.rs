//! Asynchronous write-and-sync through io_uring (Linux).
//!
//! The write and the data sync are submitted as a linked pair, so the kernel
//! starts the sync as soon as the write finishes, with no thread of ours in
//! between and no system call to collect the result: completions are read
//! from memory shared with the kernel. If the kernel does not take both,
//! the write fails rather than go out without its sync.
//!
//! A file's ring belongs to the thread that made it, which alone begins,
//! collects and waits for the file's writes, as the log's one thread does.
//! The ring is set up for that ([`RingSetup`]): the kernel is told that one
//! thread uses it, and leaves the work of finishing completions until that
//! thread asks for them instead of interrupting it (DX0605). A write begun on
//! another thread gets a ring of its own. A write collected on another
//! thread fails: its completion may never come there.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::thread::ThreadId;
use std::time::Duration;

use io_uring::{EnterFlags, IoUring, opcode, squeue, types};

use crate::fs::{File, IoBuf};
use crate::std_fs::RingSetup;

const WRITE: u64 = 1;
const SYNC: u64 = 2;

/// The size of a ring's submission queue: a write and its sync, with room
/// to spare.
const ENTRIES: u32 = 8;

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

struct InFlight {
    buf: IoBuf,
    offset: u64,
    /// Bytes of `buf` already written by earlier, short, writes.
    written: usize,
    /// Whether the completion of the write, and of the sync, of the pair
    /// submitted last has come, or never will.
    write_done: bool,
    sync_done: bool,
    error: Option<io::Error>,
    /// The number of bytes the last write reported.
    last_write: usize,
}

/// A file whose asynchronous write-and-sync goes through its own io_uring.
///
/// The ring is made at the first asynchronous write, so a file that is only
/// read, or written directly, holds none.
pub(crate) struct UringFile {
    file: fs::File,
    /// The most the ring is set up to do.
    setup: RingSetup,
    ring: Option<IoUring>,
    /// What the ring got: `setup`, or less where the kernel refused it.
    got: Option<RingSetup>,
    /// The thread that made the ring, the only one that may use it. `None`
    /// for a ring a test put in place, which any thread may use.
    owner: Option<ThreadId>,
    in_flight: Option<InFlight>,
    /// The submission queue may hold entries the kernel never took. They
    /// must never run, so the ring takes nothing more.
    spoiled: bool,
    /// Tests only: the most entries the next submission may hand the
    /// kernel. `Some(0)` refuses it as the kernel does when it is short of
    /// memory; `Some(1)` hands over the write alone.
    #[cfg(test)]
    take_at_most: Option<u32>,
}

impl UringFile {
    pub(crate) fn new(file: fs::File, setup: RingSetup) -> UringFile {
        UringFile {
            file,
            setup,
            ring: None,
            got: None,
            owner: None,
            in_flight: None,
            spoiled: false,
            #[cfg(test)]
            take_at_most: None,
        }
    }

    /// The ring. It exists from the first asynchronous write on, and nothing
    /// is submitted, collected or waited for before that.
    fn ring(&mut self) -> &mut IoUring {
        self.ring
            .as_mut()
            .expect("the ring is made before the first submission")
    }

    /// Queues a write of what is left of the buffer, linked to a data sync,
    /// and hands both to the kernel.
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
        if self.spoiled {
            return Err(io::Error::other(
                "io_uring takes nothing more after a failed submission",
            ));
        }
        let rest = &op.buf[op.written..];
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
        let taken = loop {
            match self.submit() {
                Ok(taken) => break taken,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.spoiled = true;
                    return Err(e);
                }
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

    /// Hands the queued entries to the kernel. Returns how many it took.
    #[cfg(not(test))]
    fn submit(&mut self) -> io::Result<usize> {
        self.ring().submit()
    }

    #[cfg(test)]
    fn submit(&mut self) -> io::Result<usize> {
        match self.take_at_most.take() {
            None => self.ring().submit(),
            Some(0) => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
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
            let Some(op) = op.as_deref_mut() else {
                continue;
            };
            match cqe.user_data() {
                WRITE => {
                    op.write_done = true;
                    if res < 0 {
                        op.error
                            .get_or_insert_with(|| io::Error::from_raw_os_error(-res));
                    } else {
                        op.last_write = res as usize;
                    }
                }
                SYNC => {
                    op.sync_done = true;
                    // A sync cancelled because the write before it came up
                    // short is not a failure of its own.
                    if res < 0 && res != -libc::ECANCELED {
                        op.error
                            .get_or_insert_with(|| io::Error::from_raw_os_error(-res));
                    }
                }
                _ => {}
            }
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
        if self.in_flight.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let me = std::thread::current().id();
        if self.owner.is_some_and(|owner| owner != me) {
            // The ring belongs to the thread that made it. Nothing is in
            // flight, so it can go, and this thread gets one of its own.
            self.ring = None;
            self.got = None;
            self.owner = None;
        }
        if self.ring.is_none() {
            let (ring, got) = build_ring(self.setup, &|_| false)?;
            self.ring = Some(ring);
            self.got = Some(got);
            self.owner = Some(me);
        }
        self.in_flight = Some(InFlight {
            buf,
            offset,
            written: 0,
            write_done: false,
            sync_done: false,
            error: None,
            last_write: 0,
        });
        if let Err(e) = self.submit_pair() {
            self.abandon();
            return Err(e);
        }
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.in_flight.as_ref()?;
        if !self.on_owner() {
            // The completion may never come to this thread, so rather than
            // wait for it forever the write fails. The kernel may still be
            // using the buffer, so it is left to it, and the ring takes
            // nothing more.
            let op = self.in_flight.take()?;
            std::mem::forget(op.buf);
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
        if op.error.is_none() {
            op.written += op.last_write;
            let stalled = op.last_write == 0;
            op.last_write = 0;
            if op.written < op.buf.len() {
                // A short write: the linked sync was cancelled. Write the
                // rest, with a new sync behind it.
                if stalled {
                    op.error = Some(io::ErrorKind::WriteZero.into());
                } else if let Err(e) = self.submit_pair() {
                    return Some((self.abandon(), Err(e)));
                } else {
                    return None;
                }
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
}

/// The longest a wait in the ring lasts. Unparking the thread does not end
/// it, so whatever else the thread is waiting for, such as a request to take,
/// waits this long at most.
const RING_WAIT: Duration = Duration::from_micros(10);

impl UringFile {
    /// Waits in the kernel for the completions still owed, for at most
    /// `timeout` and at most [`RING_WAIT`]. Nothing else wakes the thread
    /// when they come, so parking would sleep the whole timeout every time.
    fn wait_in_ring(&mut self, timeout: Duration) {
        self.collect();
        let Some(op) = self.in_flight.as_ref() else {
            return;
        };
        let owed = usize::from(!op.write_done) + usize::from(!op.sync_done);
        if owed == 0 {
            return;
        }
        // A wait through the ring hands the kernel whatever is queued. After
        // a failed submission something the kernel never took may be, and it
        // must never run, so such a ring is not waited on. Nor is one whose
        // kernel cannot take a timeout, nor one of another thread.
        let usable = !self.spoiled && self.on_owner();
        let ring = self.ring();
        if !usable || !ring.params().is_feature_ext_arg() || !ring.submission().is_empty() {
            std::thread::park_timeout(timeout);
            return;
        }
        let ts = types::Timespec::from(timeout.min(RING_WAIT));
        let args = types::SubmitArgs::new().timespec(&ts);
        // Returns once the completions are in, at the timeout (ETIME), or on
        // a signal. Whatever it returns, `poll_write_sync` says how things
        // stand.
        let _ = ring.submitter().submit_with_args(owed, &args);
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
    use std::time::{Duration, Instant};

    /// A file of its own in a directory of its own, or `None` where this
    /// process may not use io_uring and nobody said it would.
    fn file(tag: &str) -> Option<(std::path::PathBuf, UringFile)> {
        if !available() {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "io_uring was expected, and is not available"
            );
            return None;
        }
        let mut dir = std::env::temp_dir();
        dir.push(format!("zr-uring-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        Some((dir, UringFile::new(f, RingSetup::default())))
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
    fn a_submission_the_kernel_refuses_is_not_made_again() {
        let Some((dir, mut f)) = file("refused") else {
            return;
        };
        f.take_at_most = Some(0);
        assert!(f.begin_write_sync(0, vec![7; 4096]).is_err());
        assert!(f.poll_write_sync().is_none(), "nothing is in flight");
        // Nothing is written, and nothing waited for a write or a sync.
        assert_eq!(f.len().unwrap(), 0);
        drop(f);
        assert_eq!(fs::metadata(dir.join("log")).unwrap().len(), 0);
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
