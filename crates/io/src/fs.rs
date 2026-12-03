//! The storage interfaces: a directory of files, and a file.

use std::io;
use std::sync::Arc;
use std::time::Duration;

/// A buffer handed to an asynchronous write and handed back when it is done,
/// so the same allocation is used for every write.
pub type IoBuf = Vec<u8>;

/// A flat directory of files.
///
/// Changes to the directory itself (creating, removing, renaming and
/// linking files) are durable only after [`Dir::sync`] returns. File names
/// are single path components; see [`check_name`].
pub trait Dir: Send + Sync + 'static {
    /// The names of the files in the directory, in no particular order.
    fn list(&self) -> io::Result<Vec<String>>;

    /// Whether a file with this name exists.
    fn exists(&self, name: &str) -> io::Result<bool>;

    /// Opens an existing file for reading and writing.
    fn open(&self, name: &str) -> io::Result<Box<dyn File>>;

    /// Creates a new, empty file. Fails if the name is taken.
    fn create(&self, name: &str) -> io::Result<Box<dyn File>>;

    /// Removes a file.
    fn remove(&self, name: &str) -> io::Result<()>;

    /// Renames a file, replacing any file already at `to` atomically.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;

    /// Gives the file `name` a second name, `to`, in `subdir`, a
    /// subdirectory of this directory: a hard link. Both names stand for the
    /// same file until one of them is removed. Fails if `name` or `subdir`
    /// does not exist, and if `to` is taken. The new name is durable only
    /// after `subdir` is synced.
    ///
    /// The default fails with [`io::ErrorKind::Unsupported`], for a
    /// directory that cannot give a file a second name.
    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        let _ = (name, subdir, to);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory cannot give a file a second name",
        ))
    }

    /// Makes the changes to this directory so far durable: files created,
    /// removed, renamed, or linked into it.
    fn sync(&self) -> io::Result<()>;

    /// A directory inside this one, created if it does not exist.
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>>;

    /// Starts creating a file of `len` zero bytes that is durable, name and
    /// content, by the time the returned handle reports success. The work
    /// happens away from the caller's thread where the backend can manage it.
    /// Fails if the name is taken.
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending>;

    /// Whether each asynchronous write-and-sync of this directory's files
    /// waits for a full flush of its device that the files of other
    /// directories share (`StdOptions::shared_full_flush`, where it takes
    /// effect), which takes about as long however much was written. A log
    /// on such a directory says so to its writer (D419). False by default.
    fn shares_full_flushes(&self) -> bool {
        false
    }

    /// This directory as one whose files write past the page cache where
    /// they can (`StdOptions::direct_io`), found by trying: a direct write
    /// is made to a file of its own, which is then removed. Otherwise the
    /// error says why not.
    ///
    /// The default fails with [`io::ErrorKind::Unsupported`], for a
    /// directory whose files cannot be written so.
    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory's files cannot be written past the page cache",
        ))
    }
}

/// Work in progress on another thread.
pub trait Pending: Send {
    /// `None` while the work is going on, then its outcome, once.
    fn poll(&mut self) -> Option<io::Result<()>>;

    /// Waits until the work may be done, or until `timeout` has passed. It
    /// may return early, and says nothing of the outcome: [`Pending::poll`]
    /// does. The default parks the thread for `timeout`, or 100 µs if that
    /// is less, or until it is unparked.
    fn wait(&mut self, timeout: Duration) {
        std::thread::park_timeout(timeout.min(Duration::from_micros(100)));
    }
}

/// A [`Pending`] whose outcome is already known.
pub struct Ready(pub Option<io::Result<()>>);

impl Pending for Ready {
    fn poll(&mut self) -> Option<io::Result<()>> {
        self.0.take()
    }
}

/// An open file.
///
/// A write is durable only after a sync that follows it returns success.
/// When a write or a sync fails, the caller must treat everything since the
/// last successful sync as possibly lost, and must not sync again in the hope
/// of a better answer: a later sync can succeed without having saved it.
#[allow(
    clippy::len_without_is_empty,
    reason = "the length is a fallible query of the file, and an empty file is not a special case"
)]
pub trait File: Send {
    /// The size of the file in bytes.
    fn len(&self) -> io::Result<u64>;

    /// Reads into `buf` at `offset`. Returns the number of bytes read, which
    /// is less than `buf.len()` only at the end of the file. A read that the
    /// system answers in parts, or that a signal interrupts, is not seen
    /// here: the files of this crate read on until they have what they asked
    /// for or the end of the file, in one loop that the simulated disk's
    /// reads go through too.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes all of `data` at `offset`, extending the file if needed.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Makes the file's content durable.
    fn sync(&mut self) -> io::Result<()>;

    /// Sets the size of the file. New bytes read as zero.
    fn set_len(&mut self, len: u64) -> io::Result<()>;

    /// Starts writing `buf` at `offset` and then syncing the file, without
    /// waiting for either. Only one such operation may be in flight for a
    /// file; a second call before the first is collected fails with
    /// [`io::ErrorKind::WouldBlock`] and drops nothing.
    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()>;

    /// As [`File::begin_write_sync`], of `buf[from..]` only: the bytes
    /// before `from` are not written, and come back with the buffer. `pad`
    /// of the bytes written are padding, which a file may count. By default
    /// the bytes before `from` are taken out of the buffer first, so a
    /// caller asks for this with `from` more than 0 only where it is on
    /// [`File::direct_mem_align`], more than 1: a file that says so writes
    /// such a buffer from where it is.
    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        mut buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        let _ = pad;
        if from > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a write that starts past the end of its buffer",
            ));
        }
        buf.drain(..from);
        self.begin_write_sync(offset, buf)
    }

    /// The outcome of the operation in flight: `None` while it is pending,
    /// then once the buffer together with the result. Success means the data
    /// is durable.
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)>;

    /// Waits until the operation in flight may have finished, or until
    /// `timeout` has passed. It may return early, and says nothing of the
    /// outcome: [`File::poll_write_sync`] does. The default parks the thread
    /// for `timeout` or until it is unparked, which suits a file that unparks
    /// the thread that began the operation when the operation is done.
    fn wait_write_sync(&mut self, timeout: Duration) {
        std::thread::park_timeout(timeout);
    }

    /// Whether [`File::wait_write_sync`], called now on this thread, ends
    /// when the thread's [`Doorbell`](crate::Doorbell) rings, as well as
    /// when the operation in flight is done. Such a wait can last as long as
    /// the thread has nothing else to do: whoever has something for it rings
    /// the bell (D406). False by default, where a wait ends at its timeout
    /// or when the thread is unparked.
    fn wait_ends_on_bell(&self) -> bool {
        false
    }

    /// The alignment, in bytes, that an asynchronous write's offset and
    /// length must both have for the write to go to the device directly,
    /// past the page cache; 1 for a file that never writes so. A write that
    /// is not aligned still works, through the cache.
    ///
    /// A log pads its batches to it, so that each starts on it and no write
    /// touches a block that holds data written before (D401).
    fn direct_align(&self) -> usize {
        1
    }

    /// The alignment, in bytes, of the memory a write past the page cache
    /// is made from in place: a buffer given to
    /// [`File::begin_write_sync_from`] whose bytes to write start on it is
    /// written from where it is, and any other is first copied. 1 for a file
    /// that never writes so, or copies every such write.
    fn direct_mem_align(&self) -> usize {
        1
    }
}

/// Checks that `name` is a plain file name: not empty, at most 255 bytes, no
/// path separator, not `.` or `..`, no NUL.
pub fn check_name(name: &str) -> io::Result<()> {
    let bad = name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.bytes().any(|b| b == b'/' || b == b'\\' || b == 0);
    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid file name {name:?}"),
        ));
    }
    Ok(())
}

/// Reads `buf.len()` bytes at `offset` through `raw`, one read call of the
/// file as the system answers it: up to as many bytes as it is given room
/// for, fewer at the end of the file, and fewer anywhere, or an error of
/// the kind `Interrupted`, when a signal comes or the file system answers in
/// parts. Calls `raw` again for the rest until the buffer is full, `raw`
/// returns 0 at the end of the file, or it fails with another error, and
/// makes a call that was interrupted again. Returns the bytes read, fewer
/// than `buf.len()` only at the end of the file, as [`File::read_at`]
/// promises.
///
/// Every file of this crate reads through it, the simulated disk's too, so
/// that a read cut short is handled in one place and the simulator's short
/// reads test that place. What it costs a read that the first call answers
/// whole is one comparison besides that call; a read that ends at the end
/// of the file makes a second call, which returns 0.
pub(crate) fn read_whole(
    offset: u64,
    buf: &mut [u8],
    mut raw: impl FnMut(u64, &mut [u8]) -> io::Result<usize>,
) -> io::Result<usize> {
    let want = buf.len();
    let mut done = 0;
    loop {
        match raw(offset + done as u64, &mut buf[done..]) {
            // `raw` never returns more than it was given room for; `>=` only
            // keeps a call that broke that promise from indexing past the end.
            Ok(n) if n >= want - done => return Ok(want),
            Ok(0) => return Ok(done),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file of `len` bytes, each its own offset's low byte, read through
    /// [`read_whole`] by a raw read that answers with at most the next of
    /// `answers` bytes per call (0 standing for an interrupted call) and in
    /// full once they are used up. Returns what was read and the offsets of
    /// the calls made.
    fn read_through(
        len: u64,
        offset: u64,
        want: usize,
        answers: &[usize],
    ) -> (io::Result<usize>, Vec<u8>, Vec<u64>) {
        let mut calls = Vec::new();
        let mut answers = answers.iter();
        let mut buf = vec![0xeeu8; want];
        let read = read_whole(offset, &mut buf, |at, part| {
            calls.push(at);
            let there = (part.len() as u64).min(len.saturating_sub(at)) as usize;
            let n = match answers.next() {
                Some(0) if there > 0 => return Err(io::ErrorKind::Interrupted.into()),
                Some(&most) => there.min(most),
                None => there,
            };
            for (i, b) in part[..n].iter_mut().enumerate() {
                *b = (at + i as u64) as u8;
            }
            Ok(n)
        });
        (read, buf, calls)
    }

    #[test]
    fn a_read_answered_whole_takes_one_call_and_one_at_the_end_of_the_file_takes_two() {
        let (read, buf, calls) = read_through(10_000, 100, 4096, &[]);
        assert_eq!(read.unwrap(), 4096);
        assert_eq!(calls, [100]);
        assert!(buf.iter().enumerate().all(|(i, b)| *b == (100 + i) as u8));

        // Over the end: the first call returns what there is, the second 0.
        let (read, buf, calls) = read_through(1000, 900, 4096, &[]);
        assert_eq!(read.unwrap(), 100);
        assert_eq!(calls, [900, 1000]);
        assert!(
            buf[..100]
                .iter()
                .enumerate()
                .all(|(i, b)| *b == (900 + i) as u8)
        );
        assert!(buf[100..].iter().all(|b| *b == 0xee));

        // At or past the end, one call that returns 0.
        let (read, _, calls) = read_through(1000, 1000, 64, &[]);
        assert_eq!(read.unwrap(), 0);
        assert_eq!(calls, [1000]);
        let (read, _, calls) = read_through(1000, 5000, 64, &[]);
        assert_eq!(read.unwrap(), 0);
        assert_eq!(calls, [5000]);

        // An empty buffer: one call, which has no room to fill.
        let (read, _, calls) = read_through(1000, 10, 0, &[]);
        assert_eq!(read.unwrap(), 0);
        assert_eq!(calls, [10]);
    }

    #[test]
    fn a_read_cut_short_or_interrupted_reads_on_from_where_it_stopped() {
        let (read, buf, calls) = read_through(10_000, 7, 1000, &[300, 0, 1, 0, 0, 450]);
        assert_eq!(read.unwrap(), 1000);
        assert_eq!(calls, [7, 307, 307, 308, 308, 308, 758]);
        assert!(buf.iter().enumerate().all(|(i, b)| *b == (7 + i) as u8));

        // Cut short and then at the end of the file.
        let (read, buf, calls) = read_through(500, 0, 1000, &[200, 0]);
        assert_eq!(read.unwrap(), 500);
        assert_eq!(calls, [0, 200, 200, 500]);
        assert!(buf[..500].iter().enumerate().all(|(i, b)| *b == i as u8));
    }

    #[test]
    fn a_read_that_fails_is_given_up_with_its_error() {
        let mut calls = 0;
        let mut buf = [0u8; 100];
        let read = read_whole(0, &mut buf, |_, part| {
            calls += 1;
            if calls == 1 {
                Ok(part.len() / 2)
            } else {
                Err(io::Error::other("the device is gone"))
            }
        });
        assert_eq!(read.unwrap_err().to_string(), "the device is gone");
        assert_eq!(calls, 2);
    }

    #[test]
    fn names_must_be_single_components() {
        for good in ["a", "0000000001.seg", "snapshot.tmp", "a b"] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        let long = "x".repeat(256);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/etc/passwd",
            "a\\b",
            "a\0b",
            long.as_str(),
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }
}
