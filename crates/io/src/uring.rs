//! Asynchronous write-and-sync through io_uring (Linux).
//!
//! The write and the data sync are submitted as a linked pair, so the kernel
//! starts the sync as soon as the write finishes, with no thread of ours in
//! between and no system call to collect the result: completions are read
//! from memory shared with the kernel. If the kernel does not take both,
//! the write fails rather than go out without its sync.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

use std::time::Duration;

use io_uring::{EnterFlags, IoUring, opcode, squeue, types};

use crate::fs::{File, IoBuf};

const WRITE: u64 = 1;
const SYNC: u64 = 2;

/// Whether this process may create an io_uring. Containers often forbid it.
pub(crate) fn available() -> bool {
    IoUring::new(4).is_ok()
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
    ring: Option<IoUring>,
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
    pub(crate) fn new(file: fs::File) -> UringFile {
        UringFile {
            file,
            ring: None,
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

    /// Reads completions that have arrived.
    fn collect(&mut self) {
        let (Some(op), Some(ring)) = (self.in_flight.as_mut(), self.ring.as_mut()) else {
            return;
        };
        for cqe in ring.completion() {
            let res = cqe.result();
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
        if self.ring.is_none() {
            self.ring = Some(IoUring::new(4)?);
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
        // kernel cannot take a timeout.
        let spoiled = self.spoiled;
        let ring = self.ring();
        if spoiled || !ring.params().is_feature_ext_arg() || !ring.submission().is_empty() {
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
        Some((dir, UringFile::new(f)))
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
