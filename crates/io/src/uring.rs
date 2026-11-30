//! Asynchronous write-and-sync through io_uring (Linux).
//!
//! The write and the data sync are submitted as a linked pair, so the kernel
//! starts the sync as soon as the write finishes, with no thread of ours in
//! between and no system call to collect the result: completions are read
//! from memory shared with the kernel.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

use io_uring::{IoUring, opcode, squeue, types};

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
    /// Completions still expected for the pair submitted last.
    write_done: bool,
    sync_done: bool,
    error: Option<io::Error>,
    /// The number of bytes the last write reported.
    last_write: usize,
}

/// A file whose asynchronous write-and-sync goes through its own io_uring.
pub(crate) struct UringFile {
    file: fs::File,
    ring: IoUring,
    in_flight: Option<InFlight>,
}

impl UringFile {
    pub(crate) fn new(file: fs::File) -> io::Result<UringFile> {
        Ok(UringFile {
            file,
            ring: IoUring::new(4)?,
            in_flight: None,
        })
    }

    /// Queues a write of what is left of the buffer, linked to a data sync.
    ///
    /// On an error, `write_done` and `sync_done` say which of the two never
    /// reached the queue, so that nobody waits for a completion that cannot
    /// come.
    fn submit_pair(&mut self) -> io::Result<()> {
        let op = self
            .in_flight
            .as_mut()
            .expect("called with an operation in flight");
        op.write_done = false;
        op.sync_done = false;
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
        unsafe {
            let mut sq = self.ring.submission();
            if sq.push(&write).is_err() {
                op.write_done = true;
                op.sync_done = true;
                return Err(io::Error::other("io_uring submission queue full"));
            }
            if sq.push(&sync).is_err() {
                op.sync_done = true;
                return Err(io::Error::other("io_uring submission queue full"));
            }
        }
        loop {
            match self.ring.submit() {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Reads completions that have arrived.
    fn collect(&mut self) {
        let Some(op) = self.in_flight.as_mut() else {
            return;
        };
        for cqe in self.ring.completion() {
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
}

impl UringFile {
    /// Blocks until the kernel holds no reference to the buffer in flight.
    /// Returns whether that was achieved.
    fn drain(&mut self) -> bool {
        loop {
            self.collect();
            let Some(op) = self.in_flight.as_ref() else {
                return true;
            };
            if op.write_done && op.sync_done {
                return true;
            }
            match self.ring.submit_and_wait(1) {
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
