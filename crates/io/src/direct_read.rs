//! Reads past the system's page cache, for the files of [`StdDir`](crate::StdDir), with io_uring
//! and without.
//!
//! A file read so is opened a second time, for reading alone, the first time it is read so: on
//! Linux with `O_DIRECT`, so that each read goes to the device; on macOS with `F_NOCACHE` set,
//! which keeps what it reads out of the cache, the closest the system offers. Elsewhere no file
//! is read so. The second descriptor must name the same file as the first, or none is used.
//!
//! On Linux a read past the cache must have its offset, its length and its memory on the
//! alignment the file system states. That alignment is read in one place, [`unit`], from the same
//! source as the alignment of a write past the cache ([`File::direct_align`](crate::File) and
//! [`File::direct_mem_align`](crate::File)), and a file is read so only where it is at most the
//! file's write unit ([`File::write_unit`](crate::File::write_unit)), as for a write: a read on
//! the unit is on it too. A read off it is rounded out: the blocks around it are read into
//! aligned memory of the file's own, in pieces of at most [`STAGE`], and what was asked is copied
//! out. A read on it is made in place.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock};

use crate::aligned::AlignedBuf;
use crate::std_fs::Counters;

/// The most a read rounded out reads at once, into memory of its own.
const STAGE: usize = 1 << 20;

/// The most memory a file keeps for its next read rounded out; more is freed after the read.
const KEEP_STAGE: usize = 64 << 10;

/// The reads of one file past the page cache.
pub(crate) struct DirectReader {
    /// Where the file is, to open it again.
    path: PathBuf,
    /// The write unit of the file's directory, the most its alignment may be.
    unit: usize,
    /// The file opened again, once looked into, or why it cannot be.
    opened: OnceLock<Result<Opened, &'static str>>,
    /// The memory of the last read rounded out, kept for the next when small.
    stage: Mutex<Option<AlignedBuf>>,
}

/// A file opened again to be read past the page cache.
struct Opened {
    file: fs::File,
    /// What the offset, the length and the address of the memory of each read are multiples of.
    align: usize,
}

impl DirectReader {
    /// The reads past the page cache of the file at `path`, in a directory of write unit `unit`.
    /// Nothing is opened until the first.
    pub(crate) fn new(path: PathBuf, unit: usize) -> DirectReader {
        DirectReader {
            path,
            unit,
            opened: OnceLock::new(),
            stage: Mutex::new(None),
        }
    }

    /// The file opened again, the first time it is asked for, as `cached`, the file opened
    /// through the cache, is.
    fn opened(&self, cached: &fs::File) -> io::Result<&Opened> {
        self.opened
            .get_or_init(|| open(cached, &self.path, self.unit))
            .as_ref()
            .map_err(|why| io::Error::new(io::ErrorKind::Unsupported, *why))
    }

    /// [`File::direct_read_align`](crate::File::direct_read_align) of the file.
    pub(crate) fn align(&self, cached: &fs::File) -> io::Result<usize> {
        Ok(self.opened(cached)?.align)
    }

    /// [`File::read_direct`](crate::File::read_direct) of the file, counted in `counters`.
    pub(crate) fn read(
        &self,
        cached: &fs::File,
        offset: u64,
        buf: &mut [u8],
        counters: &Counters,
    ) -> io::Result<usize> {
        let opened = self.opened(cached)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let align = opened.align;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a read past 2^64"))?;
        counters.direct_reads.fetch_add(1, Relaxed);
        if on(offset, align)
            && on(buf.len() as u64, align)
            && buf.as_ptr().addr().is_multiple_of(align)
        {
            return read_full(&opened.file, offset, buf, align);
        }
        counters.direct_reads_staged.fetch_add(1, Relaxed);
        let first = offset - offset % align as u64;
        let last = end
            .checked_next_multiple_of(align as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a read past 2^64"))?;
        let span = usize::try_from(last - first)
            .unwrap_or(usize::MAX)
            .min(STAGE);
        let mut kept = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        let mut stage = match kept.take() {
            Some(stage) if stage.len() >= span && stage.align() == align => stage,
            _ => AlignedBuf::new(span, align),
        };
        let mut done = 0;
        let mut at = first;
        while at < end {
            let want = usize::try_from(last - at).map_or(stage.len(), |w| w.min(stage.len()));
            let got = read_full(&opened.file, at, &mut stage.as_mut_slice()[..want], align)?;
            let (from, to) = (offset.max(at), end.min(at + got as u64));
            if to > from {
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&stage.as_slice()[(from - at) as usize..(to - at) as usize]);
                done = (to - offset) as usize;
            }
            if got < want {
                break;
            }
            at += want as u64;
        }
        if stage.len() <= KEEP_STAGE {
            *kept = Some(stage);
        }
        Ok(done)
    }
}

/// The error of a file made without its path, which it needs to be read past the page cache.
pub(crate) fn no_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "this file was opened without its path, which a read past the page cache needs",
    )
}

fn on(n: u64, align: usize) -> bool {
    n.is_multiple_of(align as u64)
}

/// Reads `file` into all of `buf` at `offset`, both on `align`, until the end of the file: a
/// read that returns a count off the alignment, or none, has reached it.
fn read_full(file: &fs::File, offset: u64, buf: &mut [u8], align: usize) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                if n % align != 0 {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Whether `again` is the file `cached` is.
fn same_file(cached: &fs::File, again: &fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (cached.metadata(), again.metadata()) {
        (Ok(was), Ok(is)) => (was.dev(), was.ino()) == (is.dev(), is.ino()),
        _ => false,
    }
}

/// The alignment of a read past the page cache of `cached`, open at `path`: of its offset and
/// length, and of its memory. **The one place a read past the cache takes its alignment:** that
/// of a write past the cache, as the file system states it (`STATX_DIOALIGN`), read as for
/// [`File::direct_align`](crate::File::direct_align) and
/// [`File::direct_mem_align`](crate::File::direct_mem_align). `None` where the file system
/// states none, or one larger than `write_unit`, the file's write unit, which is so a multiple
/// of both: a store reads on the unit without asking this (D501).
#[cfg(target_os = "linux")]
fn unit(cached: &fs::File, path: &Path, write_unit: usize) -> Option<(usize, usize)> {
    crate::uring::direct_read_unit(cached, path, write_unit)
}

#[cfg(target_os = "linux")]
fn open(cached: &fs::File, path: &Path, write_unit: usize) -> Result<Opened, &'static str> {
    use std::os::unix::fs::OpenOptionsExt;
    let Some((align, mem_align)) = unit(cached, path, write_unit) else {
        return Err(
            "its file system does not say what a read past the page cache must be \
                    aligned to (statx, STATX_DIOALIGN), or says such a read cannot be made, \
                    or asks for more than the file's write unit",
        );
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(path)
        .map_err(|_| "it cannot be opened again to be read past the page cache")?;
    if !same_file(cached, &file) {
        return Err("its path no longer names it");
    }
    Ok(Opened {
        file,
        align: align.max(mem_align),
    })
}

/// On macOS a read past the cache takes any offset and length: alignment 1.
#[cfg(target_os = "macos")]
fn open(cached: &fs::File, path: &Path, write_unit: usize) -> Result<Opened, &'static str> {
    use std::os::unix::io::AsRawFd;
    let _ = write_unit;
    let file = fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| "it cannot be opened again to be read past the page cache")?;
    if !same_file(cached, &file) {
        return Err("its path no longer names it");
    }
    // SAFETY: `fcntl` with `F_NOCACHE` takes an int and changes only how the descriptor uses the
    // cache; the descriptor is open across the call, since `file` owns it and lives past it.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
    if rc == -1 {
        return Err("the system refuses to read it past its cache (F_NOCACHE)");
    }
    Ok(Opened { file, align: 1 })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open(cached: &fs::File, path: &Path, write_unit: usize) -> Result<Opened, &'static str> {
    let _ = (cached, path, write_unit, same_file);
    Err("this system offers no read past the page cache")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(tag: &str) -> Scratch {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
            "zr-io-direct-read-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }

    /// The write unit of the directory the file at `path` is in, as a [`StdDir`](crate::StdDir)
    /// of it reports.
    fn unit_of(path: &Path) -> usize {
        crate::unit::unit_of_dir(path.parent().expect("a file in a directory"))
    }

    /// Bytes that differ from place to place.
    fn bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// A file of `content` at `path`, open through the cache, and its reader; `None`, after
    /// saying so, where its file system takes no read past the cache, which on a machine where
    /// io_uring must be there (`ZR_EXPECT_URING`) the temporary directory must.
    fn file_with(path: &Path, content: &[u8]) -> Option<(fs::File, DirectReader)> {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(content).unwrap();
        let reader = DirectReader::new(path.to_path_buf(), unit_of(path));
        if let Err(why) = reader.align(&file) {
            assert_eq!(why.kind(), io::ErrorKind::Unsupported);
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none() || !cfg!(target_os = "linux"),
                "the temporary directory takes no read past the page cache: {why}"
            );
            println!("skipped: {why}");
            return None;
        }
        Some((file, reader))
    }

    #[test]
    fn a_direct_read_rounds_out_at_every_edge_of_a_file() {
        let dir = scratch("edges");
        // Longer than a piece of the stage, and ending in the middle of a block.
        let probe = dir.0.join("probe");
        let Some((file, reader)) = file_with(&probe, &[0; 1]) else {
            return;
        };
        let a = reader.align(&file).unwrap();
        drop((file, reader));
        let len = 2 * STAGE + 3 * a + 100;
        let content = bytes(len, 7);
        let (file, reader) = file_with(&dir.0.join("f"), &content).unwrap();
        let counters = Counters::default();
        let cases = [
            (0, 0),
            (1, 10),
            (a.saturating_sub(5), 10),
            (a, a + 1),
            (a - 1, 2 * a + 2),
            (STAGE - 3, STAGE + 7),
            (5, len - 10),
            (0, len),
            (len - 100, 100),
            (len - 1, 1),
            (len - 50, 100),
            (len - 50, 3 * STAGE),
            (len, 10),
            (len + 1, 10),
            (len + a, a),
        ];
        for (offset, ask) in cases {
            let mut buf = vec![0xa5u8; ask];
            let n = reader
                .read(&file, offset as u64, &mut buf, &counters)
                .unwrap();
            let want = &content[offset.min(len)..(offset + ask).min(len)];
            assert_eq!(n, want.len(), "{ask} at {offset}");
            assert!(buf[..n] == *want, "{ask} at {offset}");
            assert!(buf[n..].iter().all(|&b| b == 0xa5), "{ask} at {offset}");
        }
        let read = counters.direct_reads.load(Relaxed);
        assert_eq!(read, cases.iter().filter(|c| c.1 > 0).count() as u64);
        let staged = counters.direct_reads_staged.load(Relaxed);
        assert!(a == 1 || staged > 0, "{staged} of {read} rounded out");
    }

    #[test]
    fn a_direct_read_on_the_alignment_is_made_in_place() {
        let dir = scratch("in-place");
        let probe = dir.0.join("probe");
        let Some((file, reader)) = file_with(&probe, &[0; 1]) else {
            return;
        };
        let a = reader.align(&file).unwrap();
        drop((file, reader));
        let len = 4 * a + 100;
        let content = bytes(len, 9);
        let (file, reader) = file_with(&dir.0.join("f"), &content).unwrap();
        let counters = Counters::default();
        let mut buf = AlignedBuf::new(2 * a, a);
        // Whole blocks, the last block, which the file ends in the middle of, and past the end.
        for offset in [0, 2 * a, 4 * a, 6 * a] {
            let want = len.saturating_sub(offset).min(2 * a);
            let n = reader
                .read(&file, offset as u64, buf.as_mut_slice(), &counters)
                .unwrap();
            assert_eq!(n, want, "at {offset}");
            assert!(buf.as_slice()[..n] == content[offset.min(len)..][..n]);
        }
        assert_eq!(counters.direct_reads.load(Relaxed), 4);
        assert_eq!(counters.direct_reads_staged.load(Relaxed), 0);
        // Off the alignment in any of the three ways, it is rounded out.
        let mut off = vec![0u8; a + 1];
        reader.read(&file, 0, &mut off, &counters).unwrap();
        reader
            .read(&file, 1, &mut buf.as_mut_slice()[..a], &counters)
            .unwrap();
        reader
            .read(&file, 0, &mut buf.as_mut_slice()[1..=a], &counters)
            .unwrap();
        let off = if a > 1 { 3 } else { 0 };
        assert_eq!(counters.direct_reads_staged.load(Relaxed), off);
        assert!(buf.as_slice()[1..=a] == content[..a]);
    }

    /// The descriptor a read past the cache goes through is open with `O_DIRECT`, as the kernel
    /// reports it, and names the file the other names.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_direct_read_goes_through_a_descriptor_open_past_the_cache() {
        use std::os::unix::io::AsRawFd;
        let dir = scratch("descriptor");
        let Some((file, reader)) = file_with(&dir.0.join("f"), &bytes(10_000, 3)) else {
            return;
        };
        let mut buf = [0u8; 10];
        let counters = Counters::default();
        assert_eq!(reader.read(&file, 3, &mut buf, &counters).unwrap(), 10);
        let opened = reader.opened(&file).unwrap();
        let fd = opened.file.as_raw_fd();
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .map(|f| u32::from_str_radix(f.trim(), 8).unwrap())
            .unwrap();
        assert_ne!(flags & libc::O_DIRECT as u32, 0, "flags {flags:o}");
        assert_eq!(flags & libc::O_ACCMODE as u32, libc::O_RDONLY as u32);
        assert!(same_file(&file, &opened.file));
    }

    #[test]
    fn a_file_renamed_away_is_not_read_through_what_its_path_names_now() {
        let dir = scratch("renamed");
        let path = dir.0.join("f");
        let Some((file, reader)) = file_with(&path, &bytes(4096, 5)) else {
            return;
        };
        drop(reader);
        let reader = DirectReader::new(path.clone(), unit_of(&path));
        fs::rename(&path, dir.0.join("g")).unwrap();
        fs::write(&path, bytes(4096, 6)).unwrap();
        let why = reader.align(&file).unwrap_err();
        assert_eq!(why.kind(), io::ErrorKind::Unsupported);
        let mut buf = [0u8; 8];
        let counters = Counters::default();
        let again = reader.read(&file, 0, &mut buf, &counters).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::Unsupported);
        assert_eq!(counters.direct_reads.load(Relaxed), 0);
    }
}
