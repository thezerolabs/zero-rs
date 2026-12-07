//! Helpers shared by the file-backed stores.

use std::io;

use zr_core::{Lsn, StoreError};
use zr_io::{Dir, File};

/// A single issue reported while verifying a snapshot, view, or replica log
/// directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreFinding {
    /// File name within the directory.
    pub file: String,
    /// Byte offset where the issue was observed, or `0` for whole-file issues.
    pub offset: u64,
    /// Human-readable description of the issue.
    pub detail: String,
}

impl StoreFinding {
    pub(crate) fn new(file: impl Into<String>, offset: u64, detail: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            offset,
            detail: detail.into(),
        }
    }
}

/// Summary produced when verifying a replica's batch-file or segment log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplicaLogReport {
    /// Number of batch files or segment files checked.
    pub files_checked: u64,
    /// Number of valid batches checked.
    pub batches_checked: u64,
    /// Number of framed records checked across valid batches.
    pub records_checked: u64,
    /// Total bytes read and checked.
    pub bytes_checked: u64,
    /// First record position present in the replica log, if any.
    pub first_lsn: Option<Lsn>,
    /// Last record position present in the replica log, if any.
    pub last_lsn: Option<Lsn>,
    /// Findings detected; empty means the replica log directory is clean.
    pub findings: Vec<StoreFinding>,
}

impl ReplicaLogReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// The error a store returns for every call it refuses after one of its
/// writes or syncs has failed.
pub(crate) fn stopped(store: &str) -> StoreError {
    StoreError::Io(io::Error::other(format!(
        "the {store} store stopped after an earlier storage error and must be opened again"
    )))
}

/// The error for an allocation the machine cannot satisfy.
pub(crate) fn out_of_memory(bytes: usize) -> StoreError {
    StoreError::Io(io::Error::new(
        io::ErrorKind::OutOfMemory,
        format!("cannot allocate {bytes} bytes to read stored data"),
    ))
}

/// A zeroed buffer of `len` bytes, or an error if it cannot be allocated.
///
/// Sizes that come from a file go through here, so that a file claiming to
/// be enormous produces an error instead of ending the process.
pub(crate) fn zeroed(len: usize) -> Result<Vec<u8>, StoreError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| out_of_memory(len))?;
    buf.resize(len, 0);
    Ok(buf)
}

/// Fills `buf` from `file` starting at `offset`. Returns `false` if the file
/// ends before `buf` is full.
pub(crate) fn read_full(file: &dyn File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<bool> {
    while !buf.is_empty() {
        let n = file.read_at(offset, buf)?.min(buf.len());
        if n == 0 {
            return Ok(false);
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(true)
}

/// Whether `e` says the disk has no room: it is full, or the quota of the
/// user or the volume is used up.
pub(crate) fn no_room(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Removes a file. A file that is already gone is not an error.
pub(crate) fn remove_if_present(dir: &dyn Dir, name: &str) -> io::Result<()> {
    match dir.remove(name) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The little-endian `u32` at `bytes[at..at + 4]`.
pub(crate) fn le_u32(bytes: &[u8], at: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(raw)
}

/// The little-endian `u64` at `bytes[at..at + 8]`.
pub(crate) fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// Parses exactly twenty decimal digits, the form in which positions and
/// generations appear in file names.
pub(crate) fn parse_number(digits: &str) -> Option<u64> {
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Reads a file from front to back through a buffer, so that many small
/// pieces cost a few large reads.
pub(crate) struct Reader<'a> {
    file: &'a dyn File,
    /// The length of the file when reading began.
    len: u64,
    /// The offset of the next byte to hand out.
    pos: u64,
    buf: Vec<u8>,
    /// The offset in the file of `buf[0]`.
    buf_start: u64,
    capacity: usize,
}

impl<'a> Reader<'a> {
    /// A reader over the first `len` bytes of `file`, starting at `pos`.
    pub(crate) fn new(file: &'a dyn File, len: u64, pos: u64, capacity: usize) -> Reader<'a> {
        Reader {
            file,
            len,
            pos: pos.min(len),
            buf: Vec::new(),
            buf_start: 0,
            capacity: capacity.max(1),
        }
    }

    /// The number of bytes between the next byte and the end.
    pub(crate) fn remaining(&self) -> u64 {
        self.len - self.pos
    }

    /// Fills `out` with the next bytes and moves past them. Returns `false`,
    /// with the position unspecified, if fewer than `out.len()` bytes are
    /// left.
    pub(crate) fn read(&mut self, out: &mut [u8]) -> io::Result<bool> {
        if out.len() as u64 > self.remaining() {
            return Ok(false);
        }
        let mut done = 0;
        while done < out.len() {
            let buffered_to = self.buf_start + self.buf.len() as u64;
            if self.pos >= self.buf_start && self.pos < buffered_to {
                let at = (self.pos - self.buf_start) as usize;
                let n = (self.buf.len() - at).min(out.len() - done);
                out[done..done + n].copy_from_slice(&self.buf[at..at + n]);
                done += n;
                self.pos += n as u64;
                continue;
            }
            let want = out.len() - done;
            if want >= self.capacity {
                if !read_full(self.file, self.pos, &mut out[done..])? {
                    return Ok(false);
                }
                self.pos += want as u64;
                break;
            }
            let fill = (self.capacity as u64).min(self.remaining()) as usize;
            self.buf.resize(fill, 0);
            self.buf_start = self.pos;
            if !read_full(self.file, self.pos, &mut self.buf)? {
                self.buf.clear();
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;
    use zr_io::{SimClock, SimDisk};

    #[test]
    fn numbers_in_names_are_exactly_twenty_digits() {
        assert_eq!(parse_number("00000000000000000042"), Some(42));
        assert_eq!(parse_number("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_number("18446744073709551616"), None);
        assert_eq!(parse_number("0000000000000000042"), None);
        assert_eq!(parse_number("000000000000000000042"), None);
        assert_eq!(parse_number("+0000000000000000042"), None);
        assert_eq!(parse_number("0000000000000000004x"), None);
        assert_eq!(parse_number(""), None);
    }

    #[test]
    fn little_endian_fields() {
        let bytes = [0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(le_u32(&bytes, 1), 0x0403_0201);
        assert_eq!(le_u64(&bytes, 1), 0x0807_0605_0403_0201);
    }

    #[test]
    fn read_full_stops_at_the_end_of_the_file() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("d");
        let mut file = dir.create("f").unwrap();
        file.write_at(0, b"0123456789").unwrap();
        let mut buf = [0u8; 4];
        assert!(read_full(&*file, 6, &mut buf).unwrap());
        assert_eq!(&buf, b"6789");
        assert!(!read_full(&*file, 7, &mut buf).unwrap());
        assert!(!read_full(&*file, 100, &mut buf).unwrap());
        assert!(read_full(&*file, 100, &mut []).unwrap());
    }

    #[test]
    fn removing_a_missing_file_is_not_an_error() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("d");
        drop(dir.create("f").unwrap());
        remove_if_present(&*dir, "f").unwrap();
        remove_if_present(&*dir, "f").unwrap();
        assert!(!dir.exists("f").unwrap());
        assert!(remove_if_present(&*dir, "bad/name").is_err());
    }

    #[test]
    fn a_reader_returns_the_file_in_pieces_of_any_size() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("d");
        let mut content = vec![0u8; 10_000];
        Rng::new(3).fill(&mut content);
        let mut file = dir.create("f").unwrap();
        file.write_at(0, &content).unwrap();
        for capacity in [1usize, 7, 64, 4096, 100_000] {
            let mut rng = Rng::new(capacity as u64);
            let start = 13u64;
            let mut reader = Reader::new(&*file, content.len() as u64, start, capacity);
            let mut got = Vec::new();
            while reader.remaining() > 0 {
                let want = (1 + rng.below(300)).min(reader.remaining()) as usize;
                let mut piece = vec![0u8; want];
                assert!(reader.read(&mut piece).unwrap());
                got.extend_from_slice(&piece);
                assert_eq!(
                    reader.remaining(),
                    content.len() as u64 - start - got.len() as u64
                );
            }
            assert_eq!(got, content[start as usize..], "capacity {capacity}");
            assert!(!reader.read(&mut [0u8; 1]).unwrap());
            assert!(reader.read(&mut []).unwrap());
        }
    }

    #[test]
    fn a_reader_reports_a_file_that_shrank() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("d");
        let mut file = dir.create("f").unwrap();
        file.write_at(0, &[7u8; 100]).unwrap();
        // The reader is told the file is longer than it is.
        let mut reader = Reader::new(&*file, 200, 0, 64);
        let mut buf = [0u8; 150];
        assert!(!reader.read(&mut buf).unwrap());
        let mut reader = Reader::new(&*file, 200, 90, 64);
        let mut buf = [0u8; 20];
        assert!(!reader.read(&mut buf).unwrap());
    }

    #[test]
    fn zeroed_buffers() {
        assert_eq!(zeroed(5).unwrap(), vec![0u8; 5]);
        assert!(zeroed(usize::MAX).is_err());
    }
}
