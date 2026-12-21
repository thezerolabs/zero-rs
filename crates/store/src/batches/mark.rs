//! The unsynced doubt mark (`doubt.mark`) naming batches whose directory entry
//! a failed directory sync may have left in doubt.

use std::collections::BTreeSet;
use std::io;

use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_io::Dir;

use super::SECTOR;

/// The name of the doubt mark file inside a batch or park directory.
pub(crate) const MARK: &str = "doubt.mark";

/// Maximum batch first positions stored in one copy of the doubt mark.
pub(crate) const MARK_CAP: usize = 62;

/// Sentinel stored in `doubt.mark` when bulk staging or an overflowed boot
/// recovery leaves more than [`MARK_CAP`] entries potentially in doubt.
pub(crate) const BULK_MARK: u64 = 0;

const MAGIC: [u8; 8] = *b"zr-doubt";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 16;
/// Byte offset of copy B of the doubt mark, in its own 4 KiB block.
pub(crate) const MARK_COPY_B: u64 = 4096;
/// Total length of a complete two-copy `doubt.mark` file.
pub(crate) const MARK_LEN: usize = MARK_COPY_B as usize + SECTOR;

/// Which single-batch renames a directory marks before renaming.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkPolicy {
    /// Mark replaces, overwrites, and appends at or below the highest batch.
    BelowHighest,
    /// Mark every single-batch rename, including tail appends and relabels.
    Every,
    /// Mark nothing (used for bulk staging covered by another invariant).
    #[allow(dead_code)]
    None,
}

/// What a start read from `doubt.mark`.
#[derive(Default)]
pub(crate) struct MarkRead {
    /// Batch first positions recovered from whole copies.
    pub(crate) set: BTreeSet<u64>,
    /// Whether `doubt.mark` existed on disk.
    pub(crate) existed: bool,
    /// Whether the file needs rewriting even if `remaining == set`.
    pub(crate) needs_rewrite: bool,
    /// Whether `doubt.mark` existed with no whole copy.
    pub(crate) unread: bool,
}

/// In-memory view of `doubt.mark` for one directory.
#[derive(Default)]
pub(crate) struct DoubtMark {
    set: BTreeSet<u64>,
    existed: bool,
}

fn sector_crc(sector: &[u8; SECTOR]) -> u32 {
    crc32c_append(crc32c(&sector[..12]), &sector[HEADER_LEN..SECTOR])
}

/// Encodes `set` (at most [`MARK_CAP`] entries) into one 512-byte mark sector.
pub(crate) fn encode_mark_sector(set: &BTreeSet<u64>) -> [u8; SECTOR] {
    debug_assert!(set.len() <= MARK_CAP);
    let mut sector = [0u8; SECTOR];
    sector[0..8].copy_from_slice(&MAGIC);
    sector[8..10].copy_from_slice(&VERSION.to_le_bytes());
    sector[10..12].copy_from_slice(&(set.len() as u16).to_le_bytes());
    for (i, &first) in set.iter().enumerate() {
        let at = HEADER_LEN + i * 8;
        sector[at..at + 8].copy_from_slice(&first.to_le_bytes());
    }
    let crc = sector_crc(&sector);
    sector[12..16].copy_from_slice(&crc.to_le_bytes());
    sector
}

/// Decodes one 512-byte mark sector, returning `None` if any check fails.
pub(crate) fn decode_mark_sector(slice: &[u8]) -> Option<Vec<u64>> {
    let sector: &[u8; SECTOR] = slice.try_into().ok()?;
    if sector[0..8] != MAGIC {
        return None;
    }
    if u16::from_le_bytes([sector[8], sector[9]]) != VERSION {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([sector[10], sector[11]]));
    if count > MARK_CAP {
        return None;
    }
    let want = u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]);
    if want != sector_crc(sector) {
        return None;
    }
    let used = HEADER_LEN + count * 8;
    if sector[used..SECTOR].iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<u64> = None;
    for i in 0..count {
        let at = HEADER_LEN + i * 8;
        let first = u64::from_le_bytes(sector[at..at + 8].try_into().ok()?);
        if prev.is_some_and(|p| first <= p) {
            return None;
        }
        prev = Some(first);
        out.push(first);
    }
    Some(out)
}

/// Reads both copies of `doubt.mark` in one read through [`File::read_at`].
///
/// A missing file yields the empty set. Copies past the end of a short file
/// are treated as not whole (not an error). Any I/O error fails the start.
pub(crate) fn read_mark(dir: &dyn Dir) -> io::Result<MarkRead> {
    let file = match dir.open(MARK) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(MarkRead::default()),
        Err(e) => return Err(e),
    };
    let len = file.len()?;
    let want = len.min(MARK_LEN as u64) as usize;
    let mut buf = vec![0u8; want];
    let got = if want == 0 {
        0
    } else {
        file.read_at(0, &mut buf)?
    };
    buf.truncate(got);
    let copy_a = buf.get(0..SECTOR).and_then(decode_mark_sector);
    let copy_b = buf
        .get(MARK_COPY_B as usize..MARK_LEN)
        .and_then(decode_mark_sector);
    let short = len < MARK_LEN as u64 || got < MARK_LEN;
    match (copy_a, copy_b) {
        (Some(a), Some(b)) => {
            let differ = a != b;
            let mut set: BTreeSet<u64> = a.into_iter().collect();
            set.extend(b);
            Ok(MarkRead {
                set,
                existed: true,
                needs_rewrite: differ || short,
                unread: false,
            })
        }
        (Some(one), None) | (None, Some(one)) => Ok(MarkRead {
            set: one.into_iter().collect(),
            existed: true,
            needs_rewrite: true,
            unread: false,
        }),
        (None, None) => Ok(MarkRead {
            set: BTreeSet::new(),
            existed: true,
            needs_rewrite: true,
            unread: true,
        }),
    }
}

/// Writes the whole set to copy A (offset 0) then copy B (offset 4096) with no
/// sync. Copy B is not written if copy A fails.
fn write_mark(dir: &dyn Dir, set: &BTreeSet<u64>) -> io::Result<()> {
    let sector = encode_mark_sector(set);
    let mut file = if dir.exists(MARK)? {
        dir.open(MARK)?
    } else {
        dir.create(MARK)?
    };
    file.write_at(0, &sector)?;
    file.write_at(MARK_COPY_B, &sector)
}

impl DoubtMark {
    /// Finalises the doubt mark after a start's directory sync (W4).
    ///
    /// Fails with `StorageFull` (leaving `doubt.mark` untouched) if the union
    /// of both copies left more than [`MARK_CAP`] uncopied entries.
    pub(crate) fn finish_boot(
        dir: &dyn Dir,
        read: MarkRead,
        remaining: BTreeSet<u64>,
    ) -> io::Result<DoubtMark> {
        if remaining.len() > MARK_CAP {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "more than 62 entries remain in the doubt mark after start copies",
            ));
        }
        let changed = remaining != read.set;
        if read.existed && (changed || read.needs_rewrite) {
            let _ = write_mark(dir, &remaining);
        }
        Ok(DoubtMark {
            set: remaining,
            existed: read.existed,
        })
    }

    /// Whether `first` is in the set as last written.
    pub(crate) fn contains(&self, first: u64) -> bool {
        self.set.contains(&first)
    }

    /// Whether `doubt.mark` may exist in the directory.
    pub(crate) fn existed(&self) -> bool {
        self.existed
    }

    /// Entries currently recorded in the in-memory mark set.
    pub(crate) fn set(&self) -> &BTreeSet<u64> {
        &self.set
    }

    /// Clears in-memory state after the file was removed from an empty park.
    pub(crate) fn cleared(&mut self) {
        self.set.clear();
        self.existed = false;
    }

    /// Loads the set already read from disk so a boot-time rename that calls
    /// `add` keeps every existing entry in the mark.
    pub(crate) fn seed(&mut self, read: &MarkRead) {
        self.set = read.set.clone();
        self.existed = read.existed;
    }

    /// Adds `first` to `doubt.mark` in the cache without syncing (W1 or W2).
    /// Fails if the set already holds [`MARK_CAP`] other entries or the write
    /// fails, leaving the in-memory set unchanged.
    pub(crate) fn add(&mut self, dir: &dyn Dir, first: u64) -> io::Result<()> {
        let mut next = self.set.clone();
        next.insert(first);
        if next.len() > MARK_CAP {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "the doubt mark is full",
            ));
        }
        write_mark(dir, &next)?;
        self.set = next;
        self.existed = true;
        Ok(())
    }

    /// Writes [`BULK_MARK`] alone to `doubt.mark` in the cache without syncing
    /// when it is not already present, marking every entry in the directory as
    /// potentially in doubt.
    pub(crate) fn add_bulk(&mut self, dir: &dyn Dir) -> io::Result<()> {
        if self.set.contains(&BULK_MARK) {
            return Ok(());
        }
        let next = BTreeSet::from([BULK_MARK]);
        write_mark(dir, &next)?;
        self.set = next;
        self.existed = true;
        Ok(())
    }

    /// Adds `first` to `doubt.mark` without syncing, releasing `drop_if_full`
    /// only when the set is already at [`MARK_CAP`] so a relabel of a marked
    /// entry fits within the fixed-size mark sector.
    pub(crate) fn add_replacing(
        &mut self,
        dir: &dyn Dir,
        drop_if_full: u64,
        first: u64,
    ) -> io::Result<()> {
        let mut next = self.set.clone();
        next.insert(first);
        if next.len() > MARK_CAP && drop_if_full != first {
            next.remove(&drop_if_full);
        }
        if next.len() > MARK_CAP {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "the doubt mark is full",
            ));
        }
        write_mark(dir, &next)?;
        self.set = next;
        self.existed = true;
        Ok(())
    }

    /// Removes `first` from `doubt.mark` without syncing when it is present
    /// (W3), ignoring any write error.
    pub(crate) fn remove_best_effort(&mut self, dir: &dyn Dir, first: u64) {
        if !self.set.contains(&first) {
            return;
        }
        let mut next = self.set.clone();
        next.remove(&first);
        if next.len() <= MARK_CAP {
            let _ = write_mark(dir, &next);
        }
        self.set = next;
    }
}
