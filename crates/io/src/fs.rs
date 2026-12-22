//! The storage interfaces: a directory of files, and a file.

use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

/// A buffer handed to an asynchronous write and handed back when it is done,
/// so the same allocation is used for every write.
pub type IoBuf = Vec<u8>;

/// The most asynchronous write-and-syncs a file can have in flight at once
/// ([`File::writes_in_flight`], [`Dir::writes_in_flight`]).
pub const MAX_WRITES_IN_FLIGHT: usize = 16;

/// The most byte ranges a single multi-range read call accepts.
pub const MAX_READ_RANGES: usize = 20;

/// Checks that a multi-range read asks for at most 20 ranges.
pub(crate) fn check_read_ranges(count: usize) -> io::Result<()> {
    if count > MAX_READ_RANGES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "multi-range read asks for {count} ranges, past the limit of {MAX_READ_RANGES}"
            ),
        ));
    }
    Ok(())
}

/// A flat directory of files.
///
/// Changes to the directory itself (creating, removing, renaming and
/// linking files, and creating subdirectories) are durable only after
/// [`Dir::sync`] returns. File names are single path components; see
/// [`check_name`].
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

    /// Moves the file `from` out of `subdir`, a subdirectory of this
    /// directory, into this directory as `to`, replacing any file already at
    /// `to` atomically. Fails if `subdir` or `from` does not exist. The move
    /// is durable only after both `subdir` and this directory are synced.
    ///
    /// The default fails with [`io::ErrorKind::Unsupported`], for a
    /// directory that cannot move a file out of a subdirectory.
    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        let _ = (subdir, from, to);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory cannot move a file out of a subdirectory",
        ))
    }

    /// Makes the changes to this directory so far durable: files created,
    /// removed, renamed, or linked into it, and subdirectories created in
    /// it.
    fn sync(&self) -> io::Result<()>;

    /// Starts making the changes to this directory so far durable, as
    /// [`Dir::sync`] does, and returns at once where the directory can sync
    /// away from the calling thread: the returned handle reports the
    /// outcome, once. Changes made after the call may not be covered. A
    /// failure is final, as a failed [`Dir::sync`] is: the caller must not
    /// sync again in the hope of a better answer.
    ///
    /// The default syncs on the calling thread, with [`Dir::sync`], and
    /// returns the outcome as already known.
    fn begin_sync(&self) -> Box<dyn Pending> {
        Box::new(Ready(Some(self.sync())))
    }

    /// A directory inside this one, created if it does not exist. A new
    /// directory is on the disk only once this directory has been synced,
    /// which the caller does.
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>>;

    /// Opens a directory inside this one only if it already exists, never
    /// creating it. Returns `Ok(None)` when `name` is absent or is not a
    /// directory.
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory cannot probe subdirectories without creating them",
        ))
    }

    /// Removes the empty subdirectory `name` from this directory.
    #[doc(hidden)]
    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory cannot remove subdirectories",
        ))
    }

    /// Lists the names of immediate subdirectories in this directory in sorted
    /// order.
    #[doc(hidden)]
    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    /// Starts creating a file of `len` zero bytes that is durable, name and
    /// content, by the time the returned handle reports success. The work
    /// happens away from the caller's thread where the backend can manage it.
    /// Fails if the name is taken.
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending>;

    /// Starts renaming `from` to `to` and syncing this directory so that the
    /// new name is durable by the time the returned handle reports success.
    /// The work happens away from the caller's thread where the backend can
    /// manage it.
    ///
    /// The default runs [`Dir::rename`] and [`Dir::sync`] on the caller's
    /// thread and returns the outcome ready.
    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
        let result = self.rename(from, to).and_then(|()| {
            if let Err(e) = self.sync() {
                let _ = self.remove(to);
                return Err(e);
            }
            Ok(())
        });
        Box::new(Ready(Some(result)))
    }

    /// Whether each asynchronous write-and-sync of this directory's files
    /// waits for a full flush of its device that the files of other
    /// directories share (`StdOptions::shared_full_flush`, where it takes
    /// effect), which takes about as long however much was written. A log
    /// on such a directory says so to its writer (D419). False by default.
    fn shares_full_flushes(&self) -> bool {
        false
    }

    /// Available free bytes on the device holding this directory, when known.
    ///
    /// The default returns `None`, for a directory that does not report free
    /// space.
    fn free_bytes(&self) -> Option<u64> {
        None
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

    /// This directory as one whose files can each have `k` asynchronous
    /// write-and-syncs in flight at once, 1 to [`MAX_WRITES_IN_FLIGHT`]
    /// ([`File::writes_in_flight`]), found by trying where it takes more
    /// than 1. Otherwise the error says why not.
    ///
    /// The default fails with [`io::ErrorKind::Unsupported`], for a
    /// directory that does not say.
    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        let _ = k;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this directory does not say whether its files can have several writes in flight at \
             once",
        ))
    }

    /// Takes the exclusive lock on the file `name` of this directory,
    /// created empty if it is not there, without waiting: the lock is held
    /// until what this returns is dropped. Fails with
    /// [`io::ErrorKind::WouldBlock`] while it is held, by this process or
    /// another, and with [`io::ErrorKind::Unsupported`] where a lock of this
    /// directory may not keep out a process on another machine
    /// ([`Dir::lock_anywhere`] takes it there all the same).
    ///
    /// No default, so that no directory goes unlocked by leaving it out: a
    /// directory that wraps another passes it on; one with nothing to lock,
    /// as a simulated disk, returns `Ok(None)` and says why, and then
    /// excludes nothing.
    fn lock(&self, name: &str) -> io::Result<Option<DirLock>>;

    /// Takes the lock as [`Dir::lock`] does, also where a lock of this
    /// directory may not keep out a process on another machine, which
    /// `lock` refuses: there it is taken all the same, and returned with the
    /// type of the file system, so that the caller can say what it holds.
    /// Such a lock may not keep out a process on another machine, or may be
    /// lost without a word while it is held; whether it keeps out another
    /// process of this machine rests on that file system's lock. A
    /// directory of the operating system keeps out another taker of this
    /// process all the same, by a record of its own.
    ///
    /// No default, as for `lock`: a directory that wraps another passes it
    /// on; one whose lock no file system makes it refuse returns `lock`'s,
    /// with no type; one with nothing to lock returns `Ok((None, None))`.
    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)>;

    /// The write unit of this directory's files ([`File::write_unit`]),
    /// known before any of them is opened, so that a store can lay out its
    /// files on it when it starts (D501). Every file of the directory, open
    /// now or later, reports this same unit, whether it writes through the
    /// page cache or past it: where the two ways could differ, this is the
    /// larger, and a file whose direct writes would need a larger one writes
    /// through the page cache instead. A power of two, and a multiple of
    /// every alignment its files' way past the page cache asks for, so that
    /// a store can lay out and read its files on it (see
    /// [`File::write_unit`]).
    ///
    /// No default: a directory that wraps another reports the other's.
    fn write_unit(&self) -> usize;

    /// Reads up to 20 `(name, offset, buf)` ranges across one or more files in
    /// this directory in one call, returning one [`io::Result`] per range in
    /// the same order.
    ///
    /// A missing file, invalid file name, I/O error, or short read at end of
    /// file affects only that range's entry and leaves every other range intact.
    /// Passing more than 20 ranges fails the whole call with
    /// [`io::ErrorKind::InvalidInput`].
    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = self.open(name).and_then(|file| file.read_at(*offset, buf));
            out.push(res);
        }
        Ok(out)
    }

    /// Reads up to 20 `(name, offset, buf)` ranges past the system's page cache
    /// across one or more files in this directory in one call, returning one
    /// [`io::Result`] per range in the same order.
    ///
    /// A missing file, invalid file name, I/O error, or short read at end of
    /// file affects only that range's entry and leaves every other range intact.
    /// Passing more than 20 ranges fails the whole call with
    /// [`io::ErrorKind::InvalidInput`].
    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = self
                .open(name)
                .and_then(|file| file.read_direct(*offset, buf));
            out.push(res);
        }
        Ok(out)
    }
}

/// A lock that [`Dir::lock`] took, held until this is dropped.
pub struct DirLock {
    _held: Box<dyn Send + Sync>,
}

impl DirLock {
    /// A lock held for as long as `held` is: dropping it lets the lock go.
    pub fn new(held: Box<dyn Send + Sync>) -> DirLock {
        DirLock { _held: held }
    }
}

impl std::fmt::Debug for DirLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirLock")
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

    /// Reads into `buf` at `offset` past the system's page cache, from the
    /// device: what the device holds, not what was handed to the system to
    /// write, so that a write the device lost or put elsewhere shows. Returns
    /// the number of bytes read, which is less than `buf.len()` only at the
    /// end of the file.
    ///
    /// Any offset and length may be asked for: the file reads the blocks of
    /// [`File::direct_read_align`] around them and copies out what was
    /// asked. A read whose offset, length and memory all lie on that
    /// alignment, into an [`AlignedBuf`](crate::AlignedBuf) say, is made in
    /// place, without the copy.
    ///
    /// The default fails with [`io::ErrorKind::Unsupported`], for a file
    /// that cannot be read past the page cache. A file never answers it
    /// through the page cache instead.
    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let _ = (offset, buf);
        Err(no_direct_read())
    }

    /// Reads up to 20 `(offset, buf)` ranges from this file in one call,
    /// returning one [`io::Result`] per range in the same order.
    ///
    /// An I/O error or short read at end of file affects only that range's
    /// entry and does not discard the other ranges. Passing more than 20 ranges
    /// fails the whole call with [`io::ErrorKind::InvalidInput`].
    fn read_ranges(&self, ranges: &mut [(u64, &mut [u8])]) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        Ok(ranges
            .iter_mut()
            .map(|(offset, buf)| self.read_at(*offset, buf))
            .collect())
    }

    /// Reads up to 20 `(offset, buf)` ranges past the system's page cache from
    /// this file in one call, returning one [`io::Result`] per range in the
    /// same order.
    ///
    /// An I/O error or short read at end of file affects only that range's
    /// entry and does not discard the other ranges. Passing more than 20 ranges
    /// fails the whole call with [`io::ErrorKind::InvalidInput`].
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

    /// The alignment, in bytes, of the offset, the length and the memory of
    /// a [`File::read_direct`] made in place, found the first time it is
    /// asked. Fails with [`io::ErrorKind::Unsupported`], saying why, where
    /// the file cannot be read past the page cache, as the default does.
    /// It divides the file's [`File::write_unit`]: a file is not read past
    /// the cache where it would not, so a read on the unit is made in place
    /// and a store need not ask this.
    fn direct_read_align(&self) -> io::Result<usize> {
        Err(no_direct_read())
    }

    /// Writes all of `data` at `offset`, extending the file if needed.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Makes the file's content durable.
    fn sync(&mut self) -> io::Result<()>;

    /// Sets the size of the file. New bytes read as zero.
    fn set_len(&mut self, len: u64) -> io::Result<()>;

    /// Starts writing `buf` at `offset` and then syncing the file, without
    /// waiting for either. As many such operations may be in flight for a
    /// file as [`File::writes_in_flight`] says, one by default; a call past
    /// that, before the oldest is collected, fails with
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

    /// The outcome of the oldest operation in flight: `None` while it is
    /// pending, then once the buffer together with the result. Success means
    /// the data is durable. Outcomes come in the order the operations were
    /// begun: a later one's waits until every earlier one's has been given,
    /// however soon it is done, so that a later failure never overtakes an
    /// earlier success.
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)>;

    /// Waits until an operation in flight may have finished, or until
    /// `timeout` has passed. It may return early, and says nothing of the
    /// outcome: [`File::poll_write_sync`] does. The default parks the thread
    /// for `timeout` or until it is unparked, which suits a file that unparks
    /// the thread that began the operation when the operation is done.
    fn wait_write_sync(&mut self, timeout: Duration) {
        std::thread::park_timeout(timeout);
    }

    /// How many asynchronous write-and-syncs ([`File::begin_write_sync`])
    /// this file can have in flight at once, at most
    /// [`MAX_WRITES_IN_FLIGHT`]. 1 by default.
    ///
    /// A file that carries more than 1 writes and syncs each through an
    /// open file description of its own, made at its first asynchronous
    /// write: a writeback error is reported once per description, and so
    /// reaches the sync of every write in flight that it may concern. Until
    /// that write the file says what it was asked to carry; if a
    /// description cannot be made then, it carries 1 from that write on,
    /// and says so.
    fn writes_in_flight(&self) -> usize {
        1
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

    /// Installs (or clears, with `None`) a file descriptor that
    /// [`File::wait_write_sync`] watches alongside any write-and-sync in
    /// flight, returning whether waits on this file will watch it.
    ///
    /// A file backed by an `io_uring` ring returns `true` and watches the
    /// descriptor with a one-shot poll in the ring (or `ppoll(2)` whenever
    /// the wait cannot enter the ring). False by default, where the caller
    /// waits on the descriptor directly instead of calling
    /// [`File::wait_write_sync`].
    fn watch_fd(&mut self, fd: Option<RawFd>) -> bool {
        let _ = fd;
        false
    }

    /// Installs (or clears, with `None`) a wake callback invoked by any helper
    /// thread completing a write-and-sync for this file after unparking the
    /// calling thread. The default does nothing.
    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        let _ = wake;
    }

    /// The alignment, in bytes, that an asynchronous write's offset and
    /// length must both have for the write to go to the device directly,
    /// past the page cache; 1 for a file that never writes so. A write that
    /// is not aligned still works, through the cache. It is part of the
    /// file's [`File::write_unit`], which is what writers pad to.
    fn direct_align(&self) -> usize {
        1
    }

    /// The file's write unit, in bytes: the largest span of the file that a
    /// write may rewrite on its way to the medium, around the bytes it was
    /// given (D501). The page cache writes whole pages, a direct write whole
    /// blocks of [`File::direct_align`], and a drive its physical block, so
    /// the unit is the largest of those that the file's way has, and never
    /// less than [`MIN_WRITE_UNIT`](crate::MIN_WRITE_UNIT) for a file on a
    /// real disk. A power of two, and the same as its directory's
    /// ([`Dir::write_unit`]).
    ///
    /// It is a multiple of [`File::direct_align`] and of
    /// [`File::direct_mem_align`]: a file goes past the page cache only
    /// where the alignments that way asks for, of offsets and of memory, are
    /// at most the unit, and every way past the cache a back end adds keeps
    /// to that. So a read or a write whose offset and length are on the
    /// unit, made from memory aligned to it, meets them, and a store that
    /// reads past the cache can round its reads out to the unit without
    /// asking the alignments.
    ///
    /// The log, the view store's journal and the sinks never append into a
    /// unit that holds bytes they have acknowledged: each pads what it
    /// writes so that the next append starts on a unit (D401, D501). They
    /// take it through [`checked_write_unit`](crate::checked_write_unit),
    /// which refuses a unit their formats cannot pad to.
    ///
    /// No default: a file that wraps another reports the other's.
    fn write_unit(&self) -> usize;

    /// The alignment, in bytes, of the memory a write past the page cache
    /// is made from in place: a buffer given to
    /// [`File::begin_write_sync_from`] whose bytes to write start on it is
    /// written from where it is, and any other is first copied. 1 for a file
    /// that never writes so, or copies every such write.
    fn direct_mem_align(&self) -> usize {
        1
    }
}

/// The error of a file that cannot be read past the page cache.
fn no_direct_read() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "this file cannot be read past the page cache",
    )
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

    /// A file of no back end that reads past the page cache.
    struct Plain;

    impl File for Plain {
        fn len(&self) -> io::Result<u64> {
            Ok(4)
        }
        fn read_at(&self, _: u64, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(1);
            Ok(buf.len())
        }
        fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn set_len(&mut self, _: u64) -> io::Result<()> {
            Ok(())
        }
        fn begin_write_sync(&mut self, _: u64, _: IoBuf) -> io::Result<()> {
            Ok(())
        }
        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            None
        }
        fn write_unit(&self) -> usize {
            crate::MIN_WRITE_UNIT
        }
    }

    #[test]
    fn a_file_that_cannot_read_past_the_page_cache_says_so_and_reads_nothing() {
        let mut buf = [0u8; 4];
        let refused = Plain.read_direct(0, &mut buf).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
        assert_eq!(buf, [0; 4], "not read through the cache instead");
        let align = Plain.direct_read_align().unwrap_err();
        assert_eq!(align.kind(), io::ErrorKind::Unsupported);
    }

    /// A directory of no back end that gives only what a directory must,
    /// and counts its syncs.
    struct Bare {
        syncs: std::sync::atomic::AtomicU64,
        fails: bool,
    }

    impl Dir for Bare {
        fn list(&self) -> io::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn exists(&self, _: &str) -> io::Result<bool> {
            Ok(false)
        }
        fn open(&self, _: &str) -> io::Result<Box<dyn File>> {
            Ok(Box::new(Plain))
        }
        fn create(&self, _: &str) -> io::Result<Box<dyn File>> {
            Ok(Box::new(Plain))
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            Ok(())
        }
        fn rename(&self, _: &str, _: &str) -> io::Result<()> {
            Ok(())
        }
        fn sync(&self) -> io::Result<()> {
            self.syncs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.fails {
                return Err(io::Error::other("refused"));
            }
            Ok(())
        }
        fn subdir(&self, _: &str) -> io::Result<Arc<dyn Dir>> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn begin_prepare(&self, _: &str, _: u64) -> Box<dyn Pending> {
            Box::new(Ready(Some(Ok(()))))
        }
        fn write_unit(&self) -> usize {
            crate::MIN_WRITE_UNIT
        }
        fn lock(&self, _: &str) -> io::Result<Option<DirLock>> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn lock_anywhere(&self, _: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_directory_that_cannot_sync_away_from_the_caller_syncs_once_when_asked_and_tells_the_outcome_once()
     {
        for fails in [false, true] {
            let dir = Bare {
                syncs: std::sync::atomic::AtomicU64::new(0),
                fails,
            };
            let mut sync = dir.begin_sync();
            assert_eq!(
                dir.syncs.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "synced as it began"
            );
            sync.wait(Duration::from_secs(60));
            let outcome = sync.poll().expect("known at once");
            assert_eq!(outcome.is_err(), fails);
            assert!(sync.poll().is_none(), "told once");
            assert_eq!(
                dir.syncs.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "never synced again"
            );
        }
    }
}
