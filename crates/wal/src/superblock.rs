//! The superblock: what a replica of the replicated cluster has to remember
//! across a crash besides its log, kept in two copies.

use std::io;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{LogError, Lsn};
use zr_io::{Dir, File};

/// The name of the superblock's file in its directory.
pub const SUPERBLOCK_NAME: &str = "superblock";
/// The name the file is made under, and renamed from once it is durable.
const NEW_NAME: &str = "superblock.new";
/// The size of one copy: one sector, so that a crash leaves each copy as it
/// was or as it was written, never a mixture.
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

/// Makes the superblock's file, holding generation 0 in its first copy and
/// zeros in its second. It is made under another name and renamed once it
/// is durable, so that a crash leaves it whole or not there at all.
fn make(dir: &dyn Dir) -> io::Result<()> {
    // Left by a crash while the file was being made.
    match dir.remove(NEW_NAME) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = dir.create(NEW_NAME)?;
    let mut bytes = vec![0u8; 2 * COPY];
    bytes[..COPY].copy_from_slice(&encode(0, &SuperblockState::default()));
    file.write_at(0, &bytes)?;
    file.sync()?;
    dir.rename(NEW_NAME, SUPERBLOCK_NAME)?;
    dir.sync()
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
/// neither copy is whole, opening reports it, and does not guess (DX0410).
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
    file: Box<dyn File>,
    generation: u64,
    state: SuperblockState,
    /// One of the two copies was not whole when the superblock was opened.
    damaged_copy: bool,
    /// A write or a sync failed: nothing more is written.
    stopped: bool,
}

impl Superblock {
    /// Opens the superblock in `dir`, making it if there is none. A new
    /// superblock is at generation 0, and its state is all zeros.
    ///
    /// The copy that is taken is written and synced again before this
    /// returns. The next write goes over the other copy, and if the copy
    /// taken was read from the cache after a sync that failed, it may not be
    /// on the disk: then the other copy would be the only one there, and the
    /// write would put the last durable generation at risk (as D133 does for
    /// the log).
    pub fn open(dir: Arc<dyn Dir>) -> Result<Superblock, LogError> {
        if !dir.exists(SUPERBLOCK_NAME)? {
            make(&*dir)?;
        }
        let mut file = dir.open(SUPERBLOCK_NAME)?;
        let len = file.len()?;
        if len != 2 * COPY as u64 {
            return Err(corrupt(format!(
                "the superblock is {len} bytes long, not {}",
                2 * COPY
            )));
        }
        let mut bytes = vec![0u8; 2 * COPY];
        let mut got = 0;
        while got < bytes.len() {
            let n = file.read_at(got as u64, &mut bytes[got..])?;
            if n == 0 {
                return Err(LogError::Io(io::ErrorKind::UnexpectedEof.into()));
            }
            got += n;
        }
        let copies: Vec<(u64, SuperblockState)> = [0, 1]
            .into_iter()
            .filter_map(|slot| {
                let at = slot as usize * COPY;
                decode(&bytes[at..at + COPY], slot)
            })
            .collect();
        let damaged_copy = copies.len() < 2;
        let (generation, state) = copies
            .into_iter()
            .max_by_key(|(generation, _)| *generation)
            .ok_or_else(|| corrupt("both copies of the superblock are damaged"))?;
        let at = (generation % 2) as usize * COPY;
        file.write_at(at as u64, &bytes[at..at + COPY])?;
        file.sync()?;
        Ok(Superblock {
            file,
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
    /// (DX0410). A replica of the replicated cluster does not trust a state
    /// that may be older than the last it acted on (DX0509).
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
    /// After a write or a sync fails nothing more is written, and above all
    /// the sync is not tried again: every later write fails with
    /// [`LogError::Stopped`]. The state written may or may not be on the
    /// disk; opening the superblock again tells.
    ///
    /// A superblock opened at generation `u64::MAX` takes no write, and each
    /// fails with [`LogError::Corrupt`]: no number of writes reaches that
    /// generation, so the copy was not written by a superblock, and the next
    /// generation would have been 0, which an open passes over (DX0870).
    pub fn write(&mut self, state: &SuperblockState) -> Result<u64, LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| corrupt("the superblock is at its last generation"))?;
        let at = (generation % 2) * COPY as u64;
        let copy = encode(generation, state);
        if let Err(e) = self
            .file
            .write_at(at, &copy)
            .and_then(|()| self.file.sync())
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
