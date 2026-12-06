//! A run's file on a device: written once under a temporary name, read back from the device
//! and checked before it is named; read by blocks; repaired whole from its parity.
//!
//! **Writing.** [`RunWriter::write`] writes a built run's file from start to end under its
//! temporary name ([`FileId::temp_name`]) and syncs it. The file is written in pieces of one
//! stripe of its parity groups, at most 4 MiB, each a write of its own, so that a write the
//! device loses or puts astray takes at most one block of each group, which its parity
//! rebuilds. A file that writes past the page cache ([`File::direct_align`] more than 1) is
//! written so, each piece with its sync, the next piece copied while the last is in flight.
//! A write or a sync that fails is returned, the temporary file removed, and nothing is tried
//! again; a write the device has no room for is returned as [`RunError::Full`], which is a
//! refusal and not damage.
//!
//! **The read-back.** Once written, the file is read back whole from the device, past the
//! page cache ([`File::read_direct`]), and checked block by block ([`parity::check_written`])
//! on a thread of its own, while the writer writes the next file. A file that passes is
//! renamed to its id ([`FileId::file_name`]) and the directory synced; one that does not is
//! removed and its run is to be written again, and no list has named it.
//!
//! **Reading.** [`FileBlocks`] reads a file's blocks for [`Run`](super::Run), past the page
//! cache. A read that fails is made again, three times in all, and then taken for rot.
//!
//! **Repair.** [`repair`] reads a named file whole, finds its damaged blocks from the file
//! alone ([`parity::find_damage`]), rebuilds them from their groups, writes the whole file
//! under its temporary name, reads it back and renames it over the damaged one. It never
//! writes in place, and the bytes it names are those the list's hash names.

use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use zr_io::{AlignedBuf, Dir, File, IoBuf};

use super::{Blocks, BuiltRun, RunError};
use crate::footer;
use crate::format::{FileId, FormatError, Parity};
use crate::parity::{self, Layout, Trailer};

/// The most bytes one write of a file carries: the stripe of a file of 64 MiB in blocks of
/// 16 KiB.
const MOST_A_WRITE: usize = 4 << 20;

/// The most bytes one read of a whole file asks for.
const MOST_A_READ: usize = 4 << 20;

/// How many times a read that fails is made before what it reads is taken for rot.
pub const READ_TRIES: u32 = 3;

/// How a run's files are read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reads {
    /// Past the system's page cache, from the device ([`File::read_direct`]), as the store
    /// reads.
    #[default]
    Direct,
    /// Through the system's page cache, for a file system that cannot read past it: a setting
    /// for development and tests. A read-back then shows only that the system holds the bytes,
    /// not that the device does.
    ThroughCache,
}

/// Reads `buf.len()` bytes at `offset` of `file` as `reads` says. A read that fails is made
/// again, [`READ_TRIES`] times in all, and its error is returned after the last; a read the
/// file cannot make at all ([`io::ErrorKind::Unsupported`]) is not made again. A file that
/// ends first is an error.
pub(crate) fn read_exact(
    file: &dyn File,
    offset: u64,
    buf: &mut [u8],
    reads: Reads,
) -> io::Result<()> {
    let mut done = 0;
    let mut failed = 0;
    while done < buf.len() {
        let at = offset + done as u64;
        let read = match reads {
            Reads::Direct => file.read_direct(at, &mut buf[done..]),
            Reads::ThroughCache => file.read_at(at, &mut buf[done..]),
        };
        match read {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "a run's file ends before its layout does",
                ));
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(e),
            Err(e) => {
                failed += 1;
                if failed >= READ_TRIES {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// A run's file read by blocks for [`Run`](super::Run): each read made as `reads` says, and
/// made again when it fails, three times in all.
pub struct FileBlocks<'f> {
    file: &'f dyn File,
    block_size: usize,
    reads: Reads,
}

impl<'f> FileBlocks<'f> {
    /// The blocks of `file`, of `block_size` bytes, read as `reads` says.
    pub fn new(file: &'f dyn File, block_size: usize, reads: Reads) -> FileBlocks<'f> {
        FileBlocks {
            file,
            block_size,
            reads,
        }
    }
}

impl Blocks for FileBlocks<'_> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        let at = u64::from(slot) * self.block_size as u64;
        read_exact(self.file, at, out, self.reads).map_err(RunError::Io)
    }
}

/// The bytes of each write of a file of `layout`: one stripe of its groups, a block of each,
/// at most [`MOST_A_WRITE`] and at least one block.
fn piece_of(layout: &Layout) -> usize {
    let bs = layout.block_size();
    (layout.groups() as usize * bs).min(MOST_A_WRITE).max(bs) / bs * bs
}

/// Writes `image` to `file` from its start in pieces of `piece` bytes, each a write of its
/// own, and syncs it. A file that writes past the page cache, and whose pieces lie on its
/// alignment, is written so: each piece copied into a buffer of `spare` where its bytes start
/// on the memory's alignment, written and synced while the next is copied. Returns the first
/// error, with nothing in flight.
fn write_image(
    file: &mut dyn File,
    image: &[u8],
    piece: usize,
    spare: &mut Vec<IoBuf>,
) -> io::Result<()> {
    let align = file.direct_align();
    if align <= 1 || !image.len().is_multiple_of(align) || !piece.is_multiple_of(align) {
        for (i, chunk) in image.chunks(piece).enumerate() {
            file.write_at((i * piece) as u64, chunk)?;
        }
        return file.sync();
    }
    let mem = file.direct_mem_align().max(1);
    let mut in_flight = false;
    for (i, chunk) in image.chunks(piece).enumerate() {
        let mut buf = spare.pop().unwrap_or_default();
        buf.clear();
        buf.reserve(chunk.len() + mem);
        let from = buf.as_ptr().addr().next_multiple_of(mem) - buf.as_ptr().addr();
        buf.resize(from, 0);
        buf.extend_from_slice(chunk);
        if in_flight {
            spare.push(wait_write(file)?);
        }
        file.begin_write_sync_from((i * piece) as u64, buf, from, 0)?;
        in_flight = true;
    }
    if in_flight {
        spare.push(wait_write(file)?);
    }
    Ok(())
}

/// Waits for the write and sync of `file` in flight, and gives its buffer back.
fn wait_write(file: &mut dyn File) -> io::Result<IoBuf> {
    loop {
        if let Some((buf, done)) = file.poll_write_sync() {
            return done.map(|()| buf);
        }
        file.wait_write_sync(Duration::from_millis(10));
    }
}

/// The error of a write that failed: [`RunError::Full`] when the device had no room for it.
fn write_error(e: io::Error) -> RunError {
    if e.kind() == io::ErrorKind::StorageFull {
        RunError::Full(e)
    } else {
        RunError::Io(e)
    }
}

/// Writes `image`, the file of run `id` whose places are `layout`, to `dir` under its
/// temporary name, from start to end, and syncs it. A temporary file of the same name left
/// by an earlier write is removed first. When a write or the sync fails, the temporary file is
/// removed and the error returned.
fn write_temp(
    dir: &dyn Dir,
    id: FileId,
    image: &[u8],
    layout: &Layout,
    spare: &mut Vec<IoBuf>,
) -> Result<(), RunError> {
    let temp = id.temp_name();
    if dir.exists(&temp).map_err(RunError::Io)? {
        dir.remove(&temp).map_err(RunError::Io)?;
    }
    let mut file = dir.create(&temp).map_err(write_error)?;
    let written = write_image(&mut *file, image, piece_of(layout), spare);
    drop(file);
    written.map_err(|e| {
        // The file is of no use: it goes, and a removal that fails leaves it to the next
        // write of the run, which removes it first.
        let _ = dir.remove(&temp);
        write_error(e)
    })
}

/// Reads the file `name` of `dir` whole into `buf`, as `reads` says, a piece at a time, and
/// gives the blocks that could not be read: a piece that cannot be read is read again block by
/// block, and a block that cannot be read, its zeros left in `buf`, is listed. `buf` is made
/// again when it is shorter than the file or not on the file's alignment.
fn read_whole(
    file: &dyn File,
    layout: &Layout,
    reads: Reads,
    buf: &mut Option<AlignedBuf>,
) -> Result<Vec<u32>, RunError> {
    let len = layout.file_len() as usize;
    let bs = layout.block_size();
    // A read past the cache made on the file's write unit meets every alignment such a read
    // asks for (`File::write_unit`), so the store reads into memory on the unit without asking
    // the file for its alignments. A file that cannot be read past the cache says so at the
    // first read, which `read_exact` does not make again.
    let align = match reads {
        Reads::Direct => file.write_unit(),
        Reads::ThroughCache => 1,
    };
    if buf
        .as_ref()
        .is_none_or(|b| b.len() < len || !b.align().is_multiple_of(align))
    {
        *buf = None;
        *buf = Some(AlignedBuf::new(len, align));
    }
    let image = &mut buf.as_mut().expect("made above").as_mut_slice()[..len];
    let mut unread = Vec::new();
    for (i, piece) in image.chunks_mut(MOST_A_READ).enumerate() {
        let at = (i * MOST_A_READ) as u64;
        match read_exact(file, at, piece, reads) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(RunError::Io(e)),
            Err(_) => {
                for (j, block) in piece.chunks_mut(bs).enumerate() {
                    let off = at + (j * bs) as u64;
                    if read_exact(file, off, block, reads).is_err() {
                        block.fill(0);
                        unread.push((off / bs as u64) as u32);
                    }
                }
            }
        }
    }
    Ok(unread)
}

/// The damaged blocks of the file `name` of `dir`, run `id`'s of `layout`, read back whole as
/// `reads` says: those it could not read and those [`parity::find_damage`] finds; every block
/// when its length is not its layout's.
fn read_back(
    dir: &dyn Dir,
    name: &str,
    id: FileId,
    layout: &Layout,
    reads: Reads,
    buf: &mut Option<AlignedBuf>,
) -> Result<Vec<u32>, RunError> {
    let file = dir.open(name).map_err(RunError::Io)?;
    if file.len().map_err(RunError::Io)? != layout.file_len() {
        return Ok((0..layout.blocks()).collect());
    }
    let mut damaged = read_whole(&*file, layout, reads, buf)?;
    let len = layout.file_len() as usize;
    let image = &buf.as_ref().expect("read above").as_slice()[..len];
    if damaged.is_empty() && parity::check_written(image, layout, id).is_ok() {
        return Ok(damaged);
    }
    damaged.extend(parity::find_damage(image, layout, id));
    damaged.sort_unstable();
    damaged.dedup();
    Ok(damaged)
}

/// Reads back the temporary file of run `id` and, when it is whole, renames it to its id and
/// syncs the directory. When it is not, it is removed and the damage returned.
fn check_and_name(
    dir: &dyn Dir,
    id: FileId,
    layout: &Layout,
    reads: Reads,
    buf: &mut Option<AlignedBuf>,
) -> Result<(), RunError> {
    let temp = id.temp_name();
    let damaged = match read_back(dir, &temp, id, layout, reads, buf) {
        Ok(damaged) => damaged,
        Err(e) => {
            let _ = dir.remove(&temp);
            return Err(e);
        }
    };
    if !damaged.is_empty() {
        let _ = dir.remove(&temp);
        return Err(RunError::ReadBack { file: id, damaged });
    }
    dir.rename(&temp, &id.file_name()).map_err(RunError::Io)?;
    dir.sync().map_err(RunError::Io)
}

/// What became of a file a [`RunWriter`] wrote: named, or refused with why.
#[derive(Debug)]
pub struct Checked {
    /// The run.
    pub id: FileId,
    /// `Ok` once its file was read back whole, renamed to its id and its directory synced.
    /// [`RunError::ReadBack`] when the device does not hold what was written: the file was
    /// removed, and the run is to be written again. Any other error is one of the device or the
    /// file system, the file's name in doubt.
    pub outcome: Result<(), RunError>,
}

/// A read-back on its way: the run, and the thread that reads it back, which hands back its
/// outcome and its buffer.
type Checking = (
    FileId,
    JoinHandle<(Result<(), RunError>, Option<AlignedBuf>)>,
);

/// Writes the files of a job's runs, one after another, into one directory, each read back
/// while the next is written.
pub struct RunWriter {
    dir: Arc<dyn Dir>,
    reads: Reads,
    spare: Vec<IoBuf>,
    buf: Option<AlignedBuf>,
    checking: Option<Checking>,
    done: Vec<Checked>,
}

impl RunWriter {
    /// A writer of run files into `dir`, read back as `reads` says.
    pub fn new(dir: Arc<dyn Dir>, reads: Reads) -> RunWriter {
        RunWriter {
            dir,
            reads,
            spare: Vec::new(),
            buf: None,
            checking: None,
            done: Vec::new(),
        }
    }

    /// Writes `run`'s file under its temporary name, from start to end, and syncs it; then
    /// waits for the read-back of the file written before, if one is on its way, and starts
    /// this one's on a thread of its own, so that it overlaps the next file's write. The
    /// outcomes of read-backs come from [`RunWriter::take_checked`] and [`RunWriter::finish`].
    ///
    /// A write or a sync that fails is returned, the temporary file removed, and its read-back
    /// never started; it is not tried again. [`RunError::Full`] is a refusal: the device had
    /// no room, and the run may be written again once it has.
    pub fn write(&mut self, run: &BuiltRun) -> Result<(), RunError> {
        let id = run.footer.id;
        let written = write_temp(&*self.dir, id, &run.image, &run.layout, &mut self.spare);
        self.join();
        written?;
        let (dir, layout, reads) = (self.dir.clone(), run.layout, self.reads);
        let mut buf = self.buf.take();
        let spawned = std::thread::Builder::new()
            .name("run-read-back".into())
            .spawn(move || {
                let outcome = check_and_name(&*dir, id, &layout, reads, &mut buf);
                (outcome, buf)
            });
        match spawned {
            Ok(handle) => self.checking = Some((id, handle)),
            // No thread to be had: the read-back is made here.
            Err(_) => {
                let mut buf = None;
                let outcome = check_and_name(&*self.dir, id, &layout, reads, &mut buf);
                self.buf = buf;
                self.done.push(Checked { id, outcome });
            }
        }
        Ok(())
    }

    /// The outcomes of the read-backs done so far and not yet taken, in the order the files
    /// were written. The last file's read-back may still be on its way.
    pub fn take_checked(&mut self) -> Vec<Checked> {
        std::mem::take(&mut self.done)
    }

    /// Waits for the last read-back, and gives the outcomes not yet taken, in the order the
    /// files were written.
    pub fn finish(mut self) -> Vec<Checked> {
        self.join();
        std::mem::take(&mut self.done)
    }

    /// Waits for the read-back on its way, if any, and keeps its outcome.
    fn join(&mut self) {
        let Some((id, handle)) = self.checking.take() else {
            return;
        };
        let outcome = match handle.join() {
            Ok((outcome, buf)) => {
                self.buf = buf;
                outcome
            }
            Err(_) => Err(RunError::Io(io::Error::other(
                "the read-back of a run's file panicked",
            ))),
        };
        self.done.push(Checked { id, outcome });
    }
}

impl Drop for RunWriter {
    fn drop(&mut self) {
        self.join();
    }
}

/// Repairs the file of run `id` in `dir`, of blocks of `block_size` and `parity`, read as
/// `reads` says: reads it whole, finds its damaged blocks from the file alone, the blocks it
/// could not read among them, and when there are any, rebuilds them from their groups, checks
/// the file, and, when `footer_hash` is given, that its index and footer are those it names;
/// then writes it whole under its temporary name, reads it back from the device and renames
/// it over the damaged one, and syncs the directory. Returns the blocks rebuilt, none when the
/// file is whole, which is then not written.
///
/// The file is never written in place. A file whose damage its parity cannot rebuild, or
/// whose rebuilt bytes are not those its hash names, is refused and left as it was.
pub fn repair(
    dir: &dyn Dir,
    id: FileId,
    block_size: usize,
    parity: Parity,
    footer_hash: Option<&[u8; 32]>,
    reads: Reads,
) -> Result<Vec<u32>, RunError> {
    let name = id.file_name();
    let file = dir.open(&name).map_err(RunError::Io)?;
    let layout = Layout::for_file(file.len().map_err(RunError::Io)?, block_size, parity)?;
    let mut buf = None;
    let unread = read_whole(&*file, &layout, reads, &mut buf)?;
    drop(file);
    let len = layout.file_len() as usize;
    let image = &mut buf.as_mut().expect("read above").as_mut_slice()[..len];
    let mut damaged = parity::find_damage(image, &layout, id);
    damaged.extend(unread);
    damaged.sort_unstable();
    damaged.dedup();
    if damaged.is_empty() {
        return Ok(damaged);
    }
    parity::rebuild(image, &layout, id, &damaged)?;
    parity::check_written(image, &layout, id)?;
    if let Some(want) = footer_hash {
        let bs = layout.block_size();
        let at = layout.trailer_first() as usize * bs;
        let trailer = Trailer::read(&image[at..len], &layout, id)?;
        let span = trailer.index_first as usize * bs..layout.content() as usize * bs;
        if footer::footer_hash(&image[span]) != *want {
            return Err(FormatError::Damaged {
                what: "a run file rebuilt",
                why: "its index and footer are not those its list names",
            }
            .into());
        }
    }
    write_temp(dir, id, image, &layout, &mut Vec::new())?;
    let mut back = None;
    let found = read_back(dir, &id.temp_name(), id, &layout, reads, &mut back);
    match found {
        Ok(found) if found.is_empty() => {}
        Ok(found) => {
            let _ = dir.remove(&id.temp_name());
            return Err(RunError::ReadBack {
                file: id,
                damaged: found,
            });
        }
        Err(e) => {
            let _ = dir.remove(&id.temp_name());
            return Err(e);
        }
    }
    dir.rename(&id.temp_name(), &name).map_err(RunError::Io)?;
    dir.sync().map_err(RunError::Io)?;
    Ok(damaged)
}
