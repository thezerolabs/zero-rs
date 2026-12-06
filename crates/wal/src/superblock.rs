//! The superblock: what a replica of the replicated cluster has to remember
//! across a crash besides its log, kept in two copies.

use std::io;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{LogError, Lsn};
use zr_io::{Dir, File, MAX_WRITE_UNIT, check_write_unit};

/// The name of the superblock's file in its directory.
pub const SUPERBLOCK_NAME: &str = "superblock";
/// The name the file is made under, and renamed from once it is durable.
const NEW_NAME: &str = "superblock.new";
/// The name of the mark: an empty file that a write makes before it writes
/// a copy and removes once the copy's sync has succeeded, never synced
/// itself. An open that finds it makes the file anew (D516).
pub const SUPERBLOCK_MARK_NAME: &str = "superblock.unsynced";
/// The size of one copy: one sector, so that a crash leaves each copy as it
/// was or as it was written, never a mixture. Each copy starts a unit of
/// its own, so that no write of one shares a sector or a block with the
/// other (D515).
const COPY: usize = 512;
const MAGIC: [u8; 8] = *b"ZRSUP\0\0\x01";
/// The magic of a copy that records a released log: format version 2.
const MAGIC_RELEASED: [u8; 8] = *b"ZRSUP\0\0\x02";
/// The magic of a copy written by a replica that is recovering: format
/// version 3.
const MAGIC_RECOVERING: [u8; 8] = *b"ZRSUP\0\0\x03";
/// Where the checksum of a copy lies.
const CRC_AT: usize = COPY - 4;

/// What the superblock records. A superblock that was never written holds
/// zeros throughout.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SuperblockState {
    /// The cluster the replica belongs to.
    pub cluster_id: u64,
    /// The partition whose log the replica keeps.
    pub partition: u32,
    /// The view the replica is in.
    pub view: u64,
    /// The highest view the replica has voted in.
    pub voted_view: u64,
    /// The highest position the replica knows to be committed.
    pub commit_lsn: Lsn,
    /// The chain hash of the log at `commit_lsn`: that of the batch whose
    /// last record it is.
    pub commit_chain_hash: u64,
    /// The last position the replica released: its log starts after it.
    /// 0 when nothing was released.
    pub base: Lsn,
    /// The chain hash of the log at `base`: the parent of the first batch
    /// kept. 0 when nothing was released.
    pub base_chain_hash: u64,
    /// Whether the replica is recovering: it lost what it knew of the views
    /// it took part in, with its disk or with a superblock it could not
    /// trust, and has not yet caught up with a primary since. Such a state
    /// says only where the log starts, at `base`; its views and commit point
    /// say nothing, and a replica that starts from it recovers first.
    pub recovering: bool,
}

impl SuperblockState {
    /// Whether the state records a released log, which only format
    /// version 2 can hold.
    fn released(&self) -> bool {
        self.base != Lsn::ZERO || self.base_chain_hash != 0
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

/// The bytes of the copy of `state` at `generation`.
fn encode(generation: u64, state: &SuperblockState) -> [u8; COPY] {
    let mut b = [0u8; COPY];
    b[0..8].copy_from_slice(if state.recovering {
        &MAGIC_RECOVERING
    } else if state.released() {
        &MAGIC_RELEASED
    } else {
        &MAGIC
    });
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&state.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&state.partition.to_le_bytes());
    b[32..40].copy_from_slice(&state.view.to_le_bytes());
    b[40..48].copy_from_slice(&state.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&state.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&state.commit_chain_hash.to_le_bytes());
    if state.released() || state.recovering {
        b[64..72].copy_from_slice(&state.base.0.to_le_bytes());
        b[72..80].copy_from_slice(&state.base_chain_hash.to_le_bytes());
    }
    let crc = crc32c(&b[..CRC_AT]);
    b[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
    b
}

/// The generation and state a copy holds, if it is whole and in its place:
/// the copy of generation `g` is copy `g % 2`, and one found in the other
/// place was not written there.
fn decode(b: &[u8], slot: u64) -> Option<(u64, SuperblockState)> {
    let (released, recovering) = match b[0..8].try_into() {
        Ok(MAGIC) => (false, false),
        Ok(MAGIC_RELEASED) => (true, false),
        Ok(MAGIC_RECOVERING) => (true, true),
        _ => return None,
    };
    if crc32c(&b[..CRC_AT]) != u32_at(b, CRC_AT) {
        return None;
    }
    // Bytes the copy's version does not give a meaning to.
    let known = if released { 80 } else { 64 };
    if b[28..32].iter().chain(&b[known..CRC_AT]).any(|x| *x != 0) {
        return None;
    }
    let generation = u64_at(b, 8);
    if generation % 2 != slot {
        return None;
    }
    let state = SuperblockState {
        cluster_id: u64_at(b, 16),
        partition: u32_at(b, 24),
        view: u64_at(b, 32),
        voted_view: u64_at(b, 40),
        commit_lsn: Lsn(u64_at(b, 48)),
        commit_chain_hash: u64_at(b, 56),
        base: Lsn(if released { u64_at(b, 64) } else { 0 }),
        base_chain_hash: if released { u64_at(b, 72) } else { 0 },
        recovering,
    };
    // A version 2 copy records a release; one that records none is not
    // one this code writes.
    if !recovering && released != state.released() {
        return None;
    }
    Some((generation, state))
}

fn corrupt(detail: impl Into<String>) -> LogError {
    LogError::Corrupt {
        lsn: Lsn::ZERO,
        detail: detail.into(),
    }
}

/// Removes `name` from `dir`, if it is there.
fn remove_if_there(dir: &dyn Dir, name: &str) -> io::Result<()> {
    match dir.remove(name) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Makes the mark, unless it is there already.
fn mark(dir: &dyn Dir) -> io::Result<()> {
    match dir.create(SUPERBLOCK_MARK_NAME) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// The error of an open whose directory refuses an empty file. Every write
/// makes one, the mark, so the open is refused at the start, rather than
/// the superblock stopping at its first write, which may come long after.
fn refuses_empty(e: io::Error) -> LogError {
    LogError::Io(io::Error::new(
        e.kind(),
        format!(
            "the superblock cannot be opened: its directory refuses an empty file, which \
             every write of it makes as its mark ({e})"
        ),
    ))
}

/// Whether `e` says the disk has no room: it is full, or a quota is used
/// up.
fn no_room(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Makes the superblock's file anew, holding `bytes`, and returns it. It is
/// made under another name and renamed over the file once it is durable, so
/// that a crash at any point leaves the file as it was or as it is made, and
/// no sector of the file it replaces is written over (D516).
fn replace(dir: &dyn Dir, bytes: &[u8]) -> io::Result<Box<dyn File>> {
    // Left by a crash or a failure while the file was being made.
    remove_if_there(dir, NEW_NAME)?;
    let mut file = dir.create(NEW_NAME)?;
    file.write_at(0, bytes)?;
    file.sync()?;
    dir.rename(NEW_NAME, SUPERBLOCK_NAME)?;
    dir.sync()?;
    Ok(file)
}

/// The bytes of the superblock's file on `unit`: each copy of `copies` at
/// the start of a unit of its own, and zeros after it.
fn lay_out(unit: usize, copies: [&[u8]; 2]) -> Vec<u8> {
    let mut bytes = vec![0u8; 2 * unit];
    for (slot, copy) in copies.into_iter().enumerate() {
        bytes[slot * unit..slot * unit + COPY].copy_from_slice(copy);
    }
    bytes
}

/// Fills `buf` from `file` at `at`.
fn read_exact_at(file: &mut dyn File, at: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let n = file.read_at(at + got as u64, &mut buf[got..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n;
    }
    Ok(())
}

/// Whether the 8 bytes of `file` at `at` are the magic of a copy, of any
/// state.
fn copy_at(file: &mut dyn File, at: u64) -> io::Result<bool> {
    let mut b = [0u8; 8];
    read_exact_at(file, at, &mut b)?;
    Ok([MAGIC, MAGIC_RELEASED, MAGIC_RECOVERING].contains(&b))
}

/// A [`SuperblockState`] kept in a file of two copies of 512 bytes each,
/// written in turn, for the replicated cluster. A log on its own does not
/// use it: its clean close is the `closed` file (D201).
///
/// Each write is numbered by a generation, one more than the last, and goes
/// to copy `g % 2` of generation `g`. It never touches the copy written
/// before it, so a write that a crash tears, that fails part of the way, or
/// whose sync fails leaves that copy as it was. Opening takes the copy that
/// is whole and has the higher generation: the last write whose sync
/// succeeded, or a later one that reached the disk all the same. When
/// neither copy is whole, opening reports it, and does not guess (D300).
///
/// The file is two units long, of the write unit of its directory: copy 0
/// starts the first unit and copy 1 the second, and the rest of each unit
/// is zero. A crash that tears a write of one copy, even one that leaves
/// whole sectors or blocks as noise, so reaches only the unit of that copy
/// (D515). A file whose units are of another size, a power of two from 512
/// bytes to 64 KiB, or one of 1024 bytes, its two copies side by side,
/// stops the open as unsupported when a copy's magic starts either half,
/// and is left as it is: no release holds one.
///
/// Each copy, all integers little-endian:
///
/// | bytes | content |
/// |---|---|
/// | 0..8 | magic `ZRSUP\0\0` and format version 1, 2 for a released log, or 3 for a replica that is recovering |
/// | 8..16 | generation |
/// | 16..24 | cluster |
/// | 24..28 | partition |
/// | 28..32 | zero |
/// | 32..40 | view |
/// | 40..48 | the highest view voted in |
/// | 48..56 | the highest position known to be committed |
/// | 56..64 | the chain hash at that position |
/// | 64..72 | versions 2 and 3: the last position released (zero in version 1) |
/// | 72..80 | versions 2 and 3: the chain hash at that position (zero in version 1) |
/// | 80..508 | zero |
/// | 508..512 | CRC-32C of bytes 0..508 |
///
/// A state that records no release is written as version 1, exactly as
/// before releases existed, so that a replica that never released keeps a
/// superblock any earlier version reads. One that records a release is
/// written as version 2, which an earlier version refuses rather than
/// misreads as a log that starts at position 1. One of a replica that is
/// recovering is written as version 3, which an earlier version refuses
/// rather than takes for views the replica vouches for.
pub struct Superblock {
    files: Box<Files>,
    /// The unit the file is laid out on: at most [`MAX_WRITE_UNIT`].
    unit: u32,
    generation: u64,
    state: SuperblockState,
    /// One of the two copies was not whole when the superblock was opened.
    damaged_copy: bool,
    /// A write or a sync failed: nothing more is written.
    stopped: bool,
}

/// The superblock's file and its directory, in which a write makes and
/// removes the mark. Boxed, so that a store that holds a superblock is no
/// larger for it.
struct Files {
    dir: Arc<dyn Dir>,
    file: Box<dyn File>,
}

impl Superblock {
    /// Opens the superblock in `dir`, making it if there is none. A new
    /// superblock is at generation 0, and its state is all zeros.
    ///
    /// No open writes over a copy: a write over the copy it takes, cut short
    /// by a crash, could leave the only copy of the newest generation as
    /// noise, and a write over the other could take the only copy on the
    /// disk when the one taken was read from the cache after a sync that
    /// failed (D516).
    ///
    /// A file laid out on another unit than the write unit of `dir`, or with
    /// its copies side by side, stops the open with [`LogError::Io`] of kind
    /// [`io::ErrorKind::Unsupported`] when a copy's magic starts either half,
    /// and nothing is written: no release holds one. One with no such magic
    /// holds no copy, and is reported as two damaged copies.
    ///
    /// A file with no mark beside it is not written. The open syncs it and
    /// takes the newer whole copy:
    /// with no mark, each copy written since the last crash was synced, or
    /// is synced now. A `superblock.new` that a crash left is removed, and an
    /// empty one is made and removed: every write makes an empty file, the
    /// mark, so a directory that refuses one is found at the start, and the
    /// open is refused with an error that names the superblock, as it is
    /// when the mark cannot be made.
    ///
    /// Otherwise the mark is made, if it is not there, and the file is made
    /// again under another name, both copies as they were read, whole or not,
    /// each at the start of a unit of the directory's write unit, renamed over
    /// the old one once it is durable, so that a crash at any step leaves one
    /// of the two whole, and then the mark is removed: a making whose sync of
    /// the directory fails leaves the mark, and the next open makes the file
    /// again. So it is with a mark, which says that a write began and its sync
    /// did not succeed, so that the copy it wrote may be in the cache and not
    /// on the disk; and with no superblock, made new. When the file cannot
    /// be made for want of room, the open is refused with the error of a full
    /// disk, which names the superblock, and leaves the mark: it never gives
    /// out a copy the disk may not hold, and once there is room the next open
    /// makes the file.
    ///
    /// An open that finds the file of a length it does not read, or neither
    /// copy whole, reports it and writes nothing.
    pub fn open(dir: Arc<dyn Dir>) -> Result<Superblock, LogError> {
        let unit = check_write_unit(dir.write_unit())?.max(COPY);
        let (found, bytes) = if dir.exists(SUPERBLOCK_NAME)? {
            let mut file = dir.open(SUPERBLOCK_NAME)?;
            let len = file.len()?;
            let half = len / 2;
            if !len.is_multiple_of(2)
                || !half.is_power_of_two()
                || !(COPY as u64..=MAX_WRITE_UNIT as u64).contains(&half)
            {
                return Err(corrupt(format!(
                    "the superblock is {len} bytes long, not two units of a power of two from \
                     {COPY} to {MAX_WRITE_UNIT} bytes"
                )));
            }
            // No release holds a superblock laid out otherwise: only
            // builds made before this layout did, and the file is left as
            // it is. One with no copy's magic at the start of either half
            // holds no copy and is read as before.
            if len != 2 * unit as u64 && (copy_at(&mut *file, 0)? || copy_at(&mut *file, half)?) {
                let laid = if len == 2 * COPY as u64 {
                    "with its copies side by side".to_string()
                } else {
                    format!("on units of {half} bytes")
                };
                return Err(LogError::Io(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "the superblock is laid out {laid}, not on the {unit} bytes of its \
                         directory's unit, which this build does not read: remove the replica's \
                         directory, then start the replica without new_group, so that it \
                         recovers from its peers"
                    ),
                )));
            }
            let mut bytes = vec![0u8; len as usize];
            read_exact_at(&mut *file, 0, &mut bytes)?;
            (Some(file), Some(bytes))
        } else {
            (None, None)
        };
        let new = encode(0, &SuperblockState::default());
        let zeros = [0u8; COPY];
        let copies: [&[u8]; 2] = match &bytes {
            Some(bytes) => {
                let half = bytes.len() / 2;
                [&bytes[..COPY], &bytes[half..half + COPY]]
            }
            None => [&new, &zeros],
        };
        let whole: Vec<(u64, SuperblockState)> = [0, 1]
            .into_iter()
            .filter_map(|slot| decode(copies[slot as usize], slot))
            .collect();
        let damaged_copy = whole.len() < 2;
        let (generation, state) = whole
            .into_iter()
            .max_by_key(|(generation, _)| *generation)
            .ok_or_else(|| corrupt("both copies of the superblock are damaged"))?;
        let marked = dir.exists(SUPERBLOCK_MARK_NAME)?;
        let file = match found {
            Some(mut file) if !marked => {
                // Left by a making that a crash cut short, which took the
                // mark with it.
                if dir.exists(NEW_NAME)? {
                    dir.remove(NEW_NAME)?;
                }
                // Every write makes an empty file, the mark: a directory
                // that refuses one is found here, at the start. The file
                // made to find it is the one a making uses, which the next
                // open removes if a crash leaves it.
                dir.create(NEW_NAME).map_err(refuses_empty)?;
                dir.remove(NEW_NAME)?;
                file.sync()?;
                file
            }
            _ => {
                // The mark first: a making whose sync of the directory
                // fails leaves it, and the next open makes the file again
                // rather than take a name the disk may never hold.
                if !marked {
                    mark(&*dir).map_err(refuses_empty)?;
                }
                match replace(&*dir, &lay_out(unit, copies)) {
                    Ok(file) => {
                        remove_if_there(&*dir, SUPERBLOCK_MARK_NAME)?;
                        file
                    }
                    Err(e) if no_room(&e) => {
                        // Best effort: the room what was made holds. A file
                        // left is removed before the next one is made.
                        let _ = dir.remove(NEW_NAME);
                        // A mark with no file beside it was left by a
                        // making refused before this one: nothing of it was
                        // ever given out.
                        let why = if marked && bytes.is_some() {
                            "a write or a making of it did not end in a good sync, so it must \
                             be made anew before it is given out"
                        } else {
                            "it must be made"
                        };
                        return Err(LogError::Io(io::Error::new(
                            e.kind(),
                            format!(
                                "the superblock cannot be opened: {why}, and the disk has no \
                                 room for it ({e}); make room and start again"
                            ),
                        )));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        Ok(Superblock {
            files: Box::new(Files { dir, file }),
            unit: unit as u32,
            generation,
            state,
            damaged_copy,
            stopped: false,
        })
    }

    /// Whether one of the two copies was not whole when the superblock was
    /// opened. A new superblock, whose second copy is zeros, says yes.
    ///
    /// The copy that was not whole may be a write that a crash cut short, or
    /// a newer generation damaged since, and the two cannot be told apart
    /// (D300). A replica of the replicated cluster does not trust a state
    /// that may be older than the last it acted on (D310).
    pub fn damaged_copy(&self) -> bool {
        self.damaged_copy
    }

    /// The generation of the state held: 0 for a superblock that was never
    /// written.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The state held.
    pub fn state(&self) -> &SuperblockState {
        &self.state
    }

    /// Records `state` as the next generation, over the older copy, and
    /// syncs it. Returns the generation.
    ///
    /// The write makes the mark first, writes the whole unit of the copy,
    /// syncs the file, and removes the mark; neither change to the
    /// directory is synced. A mark left, by a failure or by a process that
    /// stopped, makes the next open make the file anew, so that a copy the
    /// cache holds and the disk may not is made durable before it is given
    /// out (D516). A mark a crash brings back costs that open the same.
    ///
    /// After any of these steps fails, the state is not written again and
    /// its sync is not tried again: every later write fails with
    /// [`LogError::Stopped`]. The state written may or may not be on the
    /// disk; opening the superblock again tells.
    ///
    /// A superblock opened at generation `u64::MAX` takes no write, and each
    /// fails with [`LogError::Corrupt`]: no number of writes reaches that
    /// generation, so the copy was not written by a superblock, and the next
    /// generation would have been 0, which an open passes over (D473).
    pub fn write(&mut self, state: &SuperblockState) -> Result<u64, LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| corrupt("the superblock is at its last generation"))?;
        let unit = self.unit as usize;
        let at = (generation % 2) * unit as u64;
        // The whole unit, so that the write covers no sector of it in part.
        let mut page = vec![0u8; unit];
        page[..COPY].copy_from_slice(&encode(generation, state));
        let Files { dir, file } = &mut *self.files;
        if let Err(e) = mark(&**dir)
            .and_then(|()| file.write_at(at, &page))
            .and_then(|()| file.sync())
            .and_then(|()| remove_if_there(&**dir, SUPERBLOCK_MARK_NAME))
        {
            self.stopped = true;
            return Err(LogError::Io(e));
        }
        self.generation = generation;
        self.state = *state;
        Ok(generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> SuperblockState {
        SuperblockState {
            cluster_id: 0x0c1a_57e4,
            partition: 7,
            view: 12,
            voted_view: 13,
            commit_lsn: Lsn(1001),
            commit_chain_hash: 0xfeed_f00d_dead_beef,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
        }
    }

    fn released() -> SuperblockState {
        SuperblockState {
            base: Lsn(640),
            base_chain_hash: 0x0bad_cafe_0123_4567,
            ..state()
        }
    }

    #[test]
    fn a_copy_is_laid_out_as_documented() {
        let b = encode(5, &state());
        assert_eq!(&b[0..8], b"ZRSUP\0\0\x01");
        assert_eq!(u64_at(&b, 8), 5);
        assert_eq!(u64_at(&b, 16), 0x0c1a_57e4);
        assert_eq!(u32_at(&b, 24), 7);
        assert!(b[28..32].iter().all(|x| *x == 0));
        assert_eq!(u64_at(&b, 32), 12);
        assert_eq!(u64_at(&b, 40), 13);
        assert_eq!(u64_at(&b, 48), 1001);
        assert_eq!(u64_at(&b, 56), 0xfeed_f00d_dead_beef);
        assert!(b[64..508].iter().all(|x| *x == 0));
        assert_eq!(u32_at(&b, 508), crc32c(&b[..508]));
        assert_eq!(decode(&b, 1), Some((5, state())));
    }

    #[test]
    fn a_copy_with_any_bit_flipped_is_refused() {
        let b = encode(4, &state());
        assert_eq!(decode(&b, 0), Some((4, state())));
        for i in 0..COPY {
            for bit in 0..8 {
                let mut damaged = b;
                damaged[i] ^= 1 << bit;
                assert_eq!(decode(&damaged, 0), None, "byte {i} bit {bit}");
            }
        }
        assert_eq!(decode(&[0u8; COPY], 0), None);
    }

    #[test]
    fn a_copy_in_the_place_of_the_other_generation_is_refused() {
        assert_eq!(decode(&encode(4, &state()), 1), None);
        assert_eq!(decode(&encode(5, &state()), 0), None);
    }

    #[test]
    fn a_copy_with_bytes_set_that_this_version_does_not_know_is_refused() {
        for at in (28..32).chain(64..508) {
            let mut b = encode(2, &state());
            b[at] = 1;
            let crc = crc32c(&b[..CRC_AT]);
            b[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(decode(&b, 0), None, "byte {at}");
        }
    }

    #[test]
    fn a_copy_of_a_released_log_is_laid_out_as_version_2_and_reads_back() {
        let b = encode(7, &released());
        assert_eq!(&b[0..8], b"ZRSUP\0\0\x02");
        assert_eq!(u64_at(&b, 48), 1001);
        assert_eq!(u64_at(&b, 64), 640);
        assert_eq!(u64_at(&b, 72), 0x0bad_cafe_0123_4567);
        assert!(b[80..508].iter().all(|x| *x == 0));
        assert_eq!(decode(&b, 1), Some((7, released())));
        // A state without a release keeps version 1, byte for byte.
        assert_eq!(&encode(7, &state())[0..8], b"ZRSUP\0\0\x01");
    }

    #[test]
    fn a_copy_of_a_recovering_replica_is_laid_out_as_version_3_and_reads_back() {
        for base in [Lsn::ZERO, Lsn(640)] {
            let recovering = SuperblockState {
                recovering: true,
                base,
                ..released()
            };
            let b = encode(9, &recovering);
            assert_eq!(&b[0..8], b"ZRSUP\0\0\x03");
            assert_eq!(u64_at(&b, 64), base.0);
            assert_eq!(u64_at(&b, 72), 0x0bad_cafe_0123_4567);
            assert!(b[80..508].iter().all(|x| *x == 0));
            assert_eq!(decode(&b, 1), Some((9, recovering)));
            for at in (28..32).chain(80..508) {
                let mut b = b;
                b[at] = 1;
                let crc = crc32c(&b[..CRC_AT]);
                b[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
                assert_eq!(decode(&b, 1), None, "byte {at}");
            }
        }
    }

    #[test]
    fn a_version_2_copy_that_records_no_release_or_sets_unknown_bytes_is_refused() {
        let mut b = encode(2, &state());
        b[0..8].copy_from_slice(b"ZRSUP\0\0\x02");
        let crc = crc32c(&b[..CRC_AT]);
        b[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode(&b, 0), None);
        for at in (28..32).chain(80..508) {
            let mut b = encode(2, &released());
            b[at] = 1;
            let crc = crc32c(&b[..CRC_AT]);
            b[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(decode(&b, 0), None, "byte {at}");
        }
    }
}
