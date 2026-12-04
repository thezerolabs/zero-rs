//! The superblock: what a replica of the replicated cluster has to remember
//! across a crash besides its log, kept in two files of one copy each.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Dir, File};

/// The name of the file that holds the copies of even generations.
pub const SUPERBLOCK_NAME: &str = "superblock";
/// The name of the file that holds the copies of odd generations.
pub const SUPERBLOCK_TWIN_NAME: &str = "superblock.1";
/// The name a file is made under, and renamed from to [`SUPERBLOCK_NAME`]
/// once it is durable.
const NEW_NAME: &str = "superblock.new";
/// The file of each copy: a copy of generation `g` is in `NAMES[g % 2]`.
const NAMES: [&str; 2] = [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME];

/// A physical block of the disk.
const BLOCK: usize = 4096;
/// The length of a copy, and of each of the two files: three blocks.
const COPY: usize = 3 * BLOCK;
/// The first seven bytes of a copy of every version.
const PREFIX: [u8; 7] = *b"ZRSUP\0\0";
/// The version this build reads and writes, in byte 7.
const VERSION: u8 = 4;
/// Where the checksum lies.
const CRC_AT: usize = 4092;
/// Where the group area begins: blocks 1 and 2.
const AREA_AT: usize = BLOCK;
/// The longest group area a copy holds.
pub const GROUP_AREA_MAX: usize = COPY - AREA_AT;
/// Where the length of the group area lies.
const AREA_LEN_AT: usize = 80;
/// Where the incarnation lies: a field placed, with no code in this build.
const INCARNATION_AT: usize = 84;
/// Where the time the incarnation was decided lies, in milliseconds since
/// the Unix epoch: a field placed, with no code in this build.
const INCARNATION_TIME_AT: usize = 88;
/// The area for later fields that a build must understand to start.
const UNDERSTOOD_AT: usize = 96;
/// The area for later fields that a build carries without understanding
/// them, up to the checksum.
const CARRIED_AT: usize = 2048;
const CARRIED_LEN: usize = CRC_AT - CARRIED_AT;
/// The length of the file of formats 1 to 3: two copies of 512 bytes.
const OLD_FILE: u64 = 1024;
const OLD_COPY: usize = 512;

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
    /// The fields a replica relies on: all but the commit point, which a
    /// write of one copy may change.
    fn relied(&self) -> SuperblockState {
        SuperblockState {
            commit_lsn: Lsn::ZERO,
            commit_chain_hash: 0,
            ..*self
        }
    }
}

/// Which store the log directory holds, as the superblock records it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum StoreKind {
    /// A log of batch files: byte 0.
    #[default]
    BatchFiles,
    /// A log in segments: byte 1.
    Segments,
}

impl StoreKind {
    fn byte(self) -> u8 {
        match self {
            StoreKind::BatchFiles => 0,
            StoreKind::Segments => 1,
        }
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

/// The checksum of a copy: every byte of it but the checksum's own.
fn checksum(b: &[u8]) -> u32 {
    crc32c_append(crc32c(&b[..CRC_AT]), &b[AREA_AT..])
}

/// The bytes of a copy of version 4.
fn encode(
    generation: u64,
    state: &SuperblockState,
    store: StoreKind,
    carried: &[u8],
    area: &[u8],
) -> Vec<u8> {
    let mut b = vec![0u8; COPY];
    b[..7].copy_from_slice(&PREFIX);
    b[7] = VERSION;
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&state.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&state.partition.to_le_bytes());
    b[28] = store.byte();
    b[29] = u8::from(state.recovering);
    b[32..40].copy_from_slice(&state.view.to_le_bytes());
    b[40..48].copy_from_slice(&state.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&state.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&state.commit_chain_hash.to_le_bytes());
    b[64..72].copy_from_slice(&state.base.0.to_le_bytes());
    b[72..80].copy_from_slice(&state.base_chain_hash.to_le_bytes());
    // An area is never longer than `GROUP_AREA_MAX`, which fits.
    b[AREA_LEN_AT..AREA_LEN_AT + 4].copy_from_slice(&(area.len() as u32).to_le_bytes());
    b[CARRIED_AT..CRC_AT].copy_from_slice(carried);
    b[AREA_AT..AREA_AT + area.len()].copy_from_slice(area);
    let crc = checksum(&b);
    b[CRC_AT..AREA_AT].copy_from_slice(&crc.to_le_bytes());
    b
}

/// What a whole copy holds that this build reads, once it has passed
/// [`not_understood`].
struct Taken {
    generation: u64,
    state: SuperblockState,
    store: StoreKind,
    carried: Vec<u8>,
    area: Vec<u8>,
}

fn decode(b: &[u8]) -> Taken {
    let len = u32_at(b, AREA_LEN_AT) as usize;
    Taken {
        generation: u64_at(b, 8),
        state: SuperblockState {
            cluster_id: u64_at(b, 16),
            partition: u32_at(b, 24),
            view: u64_at(b, 32),
            voted_view: u64_at(b, 40),
            commit_lsn: Lsn(u64_at(b, 48)),
            commit_chain_hash: u64_at(b, 56),
            base: Lsn(u64_at(b, 64)),
            base_chain_hash: u64_at(b, 72),
            recovering: b[29] & 1 == 1,
        },
        store: if b[28] == 1 {
            StoreKind::Segments
        } else {
            StoreKind::BatchFiles
        },
        carried: b[CARRIED_AT..CRC_AT].to_vec(),
        area: b[AREA_AT..AREA_AT + len].to_vec(),
    }
}

/// Why a whole copy holds something this build does not understand, if it
/// does: a field placed with no code here yet, a byte that is zero by rule
/// and is not, or a byte of the area that must be understood. With `area`,
/// the caller reads a group area; without, it refuses one.
fn not_understood(b: &[u8], area: bool) -> Option<String> {
    let len = u32_at(b, AREA_LEN_AT) as usize;
    if b[28] > 1 {
        return Some(format!("its store's byte is {}", b[28]));
    }
    if b[29] & !1 != 0 {
        return Some(format!("its state byte is {:#04x}", b[29]));
    }
    if b[30] != 0 || b[31] != 0 {
        return Some(format!("its bytes 30 and 31 are {} and {}", b[30], b[31]));
    }
    if len > GROUP_AREA_MAX {
        return Some(format!(
            "its group area is {len} bytes long, more than {GROUP_AREA_MAX}"
        ));
    }
    if len > 0 && !area {
        return Some(format!(
            "it holds a group area of {len} bytes, which this open does not read"
        ));
    }
    let incarnation = u32_at(b, INCARNATION_AT);
    if incarnation != 0 {
        return Some(format!("its incarnation is {incarnation}"));
    }
    let decided = u64_at(b, INCARNATION_TIME_AT);
    if decided != 0 {
        return Some(format!("its incarnation_at is {decided}"));
    }
    if let Some(at) = (UNDERSTOOD_AT..CARRIED_AT).find(|at| b[*at] != 0) {
        return Some(format!(
            "its byte {at}, in the area that must be understood, is set"
        ));
    }
    if let Some(at) = (AREA_AT + len..COPY).find(|at| b[*at] != 0) {
        return Some(format!("its byte {at}, past its group area, is set"));
    }
    None
}

/// The version of a copy of formats 1 to 3 that the file of 1,024 bytes
/// `b` holds, if it holds one at 0 or at 512.
fn old_version(b: &[u8]) -> Option<u8> {
    b.as_chunks::<OLD_COPY>().0.iter().find_map(|c| {
        let sealed = crc32c(&c[..OLD_COPY - 4]) == u32_at(c, OLD_COPY - 4);
        (c[..7] == PREFIX && (1..=3).contains(&c[7]) && sealed).then_some(c[7])
    })
}

fn corrupt(detail: impl Into<String>) -> LogError {
    LogError::Corrupt {
        lsn: Lsn::ZERO,
        detail: detail.into(),
    }
}

fn refused(kind: io::ErrorKind, detail: String) -> LogError {
    LogError::Io(io::Error::new(kind, detail))
}

/// Reads `buf.len()` bytes of `file` at `at`.
fn read_exact(file: &dyn File, at: u64, buf: &mut [u8]) -> io::Result<()> {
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

/// What a file of the superblock holds.
enum Found {
    /// No file of that name.
    Missing,
    /// A file that holds no copy: empty, short, of another length, or
    /// damaged.
    NoCopy { len: u64 },
    /// A whole copy of version 4, as read.
    Whole(Vec<u8>),
    /// A copy of formats 1 to 3 in a `superblock` of 1,024 bytes, of that
    /// version.
    Old(u8),
    /// A copy of a later version, of that version.
    Later(u8),
}

impl Found {
    /// Whether a write to the file must make it again: it is missing, or of
    /// another length than a copy.
    fn fresh(&self) -> bool {
        match self {
            Found::Missing => true,
            Found::NoCopy { len } => *len != COPY as u64,
            Found::Whole(_) | Found::Old(_) | Found::Later(_) => false,
        }
    }
}

/// Reads the file of copy `copy`. A read that fails is an error, never "no
/// copy".
fn read(dir: &dyn Dir, copy: usize) -> io::Result<(Option<Box<dyn File>>, Found)> {
    let name = NAMES[copy];
    if !dir.exists(name)? {
        return Ok((None, Found::Missing));
    }
    let file = dir.open(name)?;
    let len = file.len()?;
    let found = if copy == 0 && len == OLD_FILE {
        let mut b = vec![0u8; OLD_FILE as usize];
        read_exact(&*file, 0, &mut b)?;
        old_version(&b).map_or(Found::NoCopy { len }, Found::Old)
    } else if len >= BLOCK as u64 && len.is_multiple_of(BLOCK as u64) {
        let mut b = vec![0u8; BLOCK];
        read_exact(&*file, 0, &mut b)?;
        if b[..7] != PREFIX {
            Found::NoCopy { len }
        } else if b[7] == VERSION && len == COPY as u64 {
            b.resize(COPY, 0);
            read_exact(&*file, BLOCK as u64, &mut b[BLOCK..])?;
            // A copy found in the other file was not written there.
            let placed = u64_at(&b, 8) % 2 == copy as u64;
            if placed && checksum(&b) == u32_at(&b, CRC_AT) {
                Found::Whole(b)
            } else {
                Found::NoCopy { len }
            }
        } else if b[7] > VERSION {
            // Whole by the rule every version keeps: the checksum at 4092
            // matches every other byte of the file. One flipped bit of the
            // version byte is damage, and fails it.
            let mut crc = crc32c(&b[..CRC_AT]);
            let mut chunk = vec![0u8; 16 * BLOCK];
            let mut at = BLOCK as u64;
            while at < len {
                let n = (len - at).min(chunk.len() as u64) as usize;
                read_exact(&*file, at, &mut chunk[..n])?;
                crc = crc32c_append(crc, &chunk[..n]);
                at += n as u64;
            }
            if crc == u32_at(&b, CRC_AT) {
                Found::Later(b[7])
            } else {
                Found::NoCopy { len }
            }
        } else {
            Found::NoCopy { len }
        }
    } else {
        Found::NoCopy { len }
    };
    Ok((Some(file), found))
}

/// The refusal of what file `copy` holds, if it holds something this build
/// does not read.
fn refusal(found: &Found, copy: usize, area: bool) -> Option<LogError> {
    let unsupported = |detail| Some(refused(io::ErrorKind::Unsupported, detail));
    match found {
        Found::Old(version) => unsupported(format!(
            "the superblock is of version {version}, which this build does not read: \
             remove the replica's directory, then start the replica without new_group, \
             so that it recovers from its peers"
        )),
        Found::Later(version) => unsupported(format!(
            "the superblock's file {} holds a copy of version {version}, which this build \
             does not read: run a build that reads it",
            NAMES[copy]
        )),
        Found::Whole(b) => not_understood(b, area).and_then(|why| {
            unsupported(format!(
                "the copy of the superblock in {} at generation {} holds what this build does \
                 not understand: {why}; run a build that reads it",
                NAMES[copy],
                u64_at(b, 8)
            ))
        }),
        Found::Missing | Found::NoCopy { .. } => None,
    }
}

/// One call of a write: each step makes exactly one.
enum Step {
    /// Remove the file of a copy, of another length than a copy.
    Remove(usize),
    /// Create the file of a copy.
    Create(usize),
    /// Write a copy, whole, at the start of its file.
    Write(usize, Vec<u8>),
    /// Sync the file of a copy.
    Sync(usize),
    /// Sync the directory: after a file was created, and first of the
    /// writes of an open.
    SyncDir,
}

/// A write begun: the steps left, and what the superblock holds once the
/// last of them is done.
struct Plan {
    steps: VecDeque<Step>,
    generation: u64,
    state: SuperblockState,
    store: StoreKind,
    /// The group area written, or `None` for the one held.
    area: Option<Vec<u8>>,
}

/// How an open treats what it finds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// Refuse a group area, and make a superblock only where none is.
    Plain,
    /// Take a group area, and make a superblock only where none is.
    WithArea,
    /// Refuse a group area, and make a superblock wherever no copy is
    /// whole.
    Remake,
}

/// A [`SuperblockState`] kept in two files of one copy each, written in
/// turn, for the replicated cluster. A log on its own does not use it: its
/// clean close is the `closed` file (D201).
///
/// Each write is numbered by a generation, one more than the last, and the
/// copy of generation `g` is the file [`SUPERBLOCK_NAME`] when `g` is even
/// and [`SUPERBLOCK_TWIN_NAME`] when it is odd. A write that changes a field
/// a replica relies on goes to both copies in turn, the older first, each
/// synced before the next is written; so does every write while the other
/// copy is not known to be whole. A write of the commit point alone goes to
/// the older copy only. So every whole copy holds every relied-on field at
/// its last relied-on value or a newer one, and a write that a crash tears,
/// that fails part of the way or whose sync fails leaves a whole copy that
/// a replica may act on.
///
/// Opening takes the whole copy of the highest generation, and writes it to
/// both copies again before it returns. When neither copy is whole, opening
/// reports it, and does not guess (D300).
///
/// Each copy is 12,288 bytes, the whole of its file, all integers
/// little-endian:
///
/// | bytes | content |
/// |---|---|
/// | 0..8 | magic `ZRSUP\0\0` and format version 4 |
/// | 8..16 | generation: even in `superblock`, odd in `superblock.1` |
/// | 16..24 | cluster |
/// | 24..28 | partition |
/// | 28 | the store: 0 batch files, 1 segments |
/// | 29 | the state: bit 0, recovering; bit 1, `exposed`; the others zero |
/// | 30 | `q_rec` |
/// | 31 | zero |
/// | 32..40 | view |
/// | 40..48 | the highest view voted in |
/// | 48..56 | the highest position known to be committed |
/// | 56..64 | the chain hash at that position |
/// | 64..72 | the last position released (0 when nothing was released) |
/// | 72..80 | the chain hash at that position (0 when nothing was released) |
/// | 80..84 | L, the length of the group area, 0 to 8,192 |
/// | 84..88 | `incarnation` |
/// | 88..96 | `incarnation_at`: when the incarnation was decided, in milliseconds since the Unix epoch |
/// | 96..2048 | for later fields that a build must understand: zero when absent |
/// | 2048..4092 | for later fields that a build carries unchanged: zero when absent |
/// | 4092..4096 | CRC-32C of every other byte of the copy: 0..4092, then 4096..12,288 |
/// | 4096..4096+L | the group area, which the wal does not read |
/// | 4096+L..12,288 | zero |
///
/// A copy is whole when its file is 12,288 bytes long, its magic says
/// version 4, its checksum matches, and its generation is of its file's
/// parity. A whole copy that holds anything this build does not
/// understand, in either file, stops the open with [`LogError::Io`] of kind
/// [`io::ErrorKind::Unsupported`] before anything is written: a store's
/// byte above 1, a state bit other than bit 0, bytes 30 and 31, the
/// incarnation, `incarnation_at`, a byte of 96..2048, a group area longer
/// than 8,192 bytes or
/// a byte past it, and, under [`Superblock::open`], any group area. So
/// does a file of formats 1 to 3, a `superblock` of 1,024 bytes, and a copy
/// of a later version: one whose magic says a version above 4 and whose
/// checksum at 4092 matches every other byte of its file, whose length is
/// a multiple of 4,096. Bytes 2048..4092 are carried: every write writes
/// back the ones the copy taken held.
pub struct Superblock {
    dir: Arc<dyn Dir>,
    /// The file of each copy, while it is there.
    files: [Option<Box<dyn File>>; 2],
    /// Whether a write to each file must make it again: it is missing, or
    /// of another length than a copy.
    fresh: [bool; 2],
    generation: u64,
    state: SuperblockState,
    store: StoreKind,
    /// The store's byte for the next write.
    next_store: StoreKind,
    /// Bytes 2048..4092, as the copy taken held them.
    carried: Vec<u8>,
    area: Vec<u8>,
    /// Whether both copies are known to be whole: the copy a write of one
    /// copy leaves as it is holds the relied-on fields held.
    both_whole: bool,
    trusted: bool,
    /// One of the two copies was not whole when the superblock was opened.
    damaged_copy: bool,
    /// A write or a sync failed: nothing more is written.
    stopped: bool,
    plan: Option<Plan>,
}

impl Superblock {
    /// Opens the superblock in `dir`, making it if there is none. A new
    /// superblock is at generation 0, and its state is all zeros.
    ///
    /// Both files are read before anything is written. A read that fails
    /// fails the open with [`LogError::Io`], and nothing is made or written.
    /// When no copy is whole and `superblock` is there, the open fails with
    /// [`LogError::Corrupt`]. When no copy is whole and `superblock` is not
    /// there, it is made: under another name, at generation 0, and renamed
    /// once it is durable, so that a crash leaves it at generation 0 or not
    /// there at all.
    ///
    /// Above generation 0, the open first syncs the directory: a write that
    /// stopped may have made a file of a copy and not synced the directory,
    /// and the name of a copy must not be forgotten at a crash once the other
    /// copy is written over. Then the copy taken, of generation `t`, is
    /// written to both copies before this returns, each write synced before
    /// the next:
    /// - when the other copy is whole, the copy taken again in its place,
    ///   as it was read, and then its state at `t + 1` over the other;
    /// - when the other is not, its state at `t + 1` in the other's place
    ///   first, and then at `t + 2` in its own.
    ///
    /// So a copy read from the cache after a sync that failed is on the disk
    /// before the other copy is written over (as D133 does for the log), and
    /// a copy that was not whole is whole again. A superblock at generation
    /// 0 was made and never written by a replica, and the open writes
    /// nothing to it; nor does an open whose writes would pass generation
    /// `u64::MAX`.
    ///
    /// A copy that holds a group area stops this open: see
    /// [`Superblock::open_with_area`].
    pub fn open(dir: Arc<dyn Dir>) -> Result<Superblock, LogError> {
        Superblock::start(dir, Opening::Plain)
    }

    /// Opens the superblock in `dir` as [`Superblock::open`] does, taking
    /// the group area of the copy taken, which [`Superblock::area`] hands up.
    pub fn open_with_area(dir: Arc<dyn Dir>) -> Result<Superblock, LogError> {
        Superblock::start(dir, Opening::WithArea)
    }

    /// Opens the superblock in `dir` as [`Superblock::open`] does, but makes
    /// it again at generation 0 when no copy is whole, though `superblock`
    /// is there. A whole copy is taken, never made over, and what this build
    /// does not understand is refused as by an open.
    pub fn remake(dir: Arc<dyn Dir>) -> Result<Superblock, LogError> {
        Superblock::start(dir, Opening::Remake)
    }

    /// Makes the superblock of a new replica in `dir`, holding `state` and
    /// `store` at generations 1 and 2, so that generation 0 always means a
    /// superblock made again. The superblock is trusted.
    ///
    /// Fails with [`LogError::Io`] of kind [`io::ErrorKind::AlreadyExists`],
    /// and writes nothing, when `dir` is [formatted](Superblock::formatted).
    /// `superblock.1` is made first, and `superblock` is made under another
    /// name and renamed once it is durable. So a crash leaves `dir` not
    /// formatted, or formatted with a whole copy of `state`.
    pub fn format(
        dir: Arc<dyn Dir>,
        state: &SuperblockState,
        store: StoreKind,
    ) -> Result<Superblock, LogError> {
        if Superblock::formatted(&*dir)? {
            return Err(refused(
                io::ErrorKind::AlreadyExists,
                "the superblock is already formatted".to_string(),
            ));
        }
        // Left by a format or a make that a crash cut short. Not formatted,
        // `superblock.1` holds no whole copy.
        for name in [NEW_NAME, SUPERBLOCK_TWIN_NAME] {
            if dir.exists(name)? {
                dir.remove(name)?;
            }
        }
        let carried = vec![0u8; CARRIED_LEN];
        let mut twin = dir.create(SUPERBLOCK_TWIN_NAME)?;
        twin.write_at(0, &encode(1, state, store, &carried, &[]))?;
        twin.sync()?;
        let mut new = dir.create(NEW_NAME)?;
        new.write_at(0, &encode(2, state, store, &carried, &[]))?;
        new.sync()?;
        drop(new);
        dir.rename(NEW_NAME, SUPERBLOCK_NAME)?;
        dir.sync()?;
        let first = dir.open(SUPERBLOCK_NAME)?;
        Ok(Superblock {
            dir,
            files: [Some(first), Some(twin)],
            fresh: [false, false],
            generation: 2,
            state: *state,
            store,
            next_store: store,
            carried,
            area: Vec::new(),
            both_whole: true,
            trusted: true,
            damaged_copy: false,
            stopped: false,
            plan: None,
        })
    }

    /// Whether `dir` holds a superblock that a replica may have relied on:
    /// `superblock` is there, whatever it holds, or `superblock.1` holds a
    /// whole copy of version 4 or one of a later version.
    pub fn formatted(dir: &dyn Dir) -> Result<bool, LogError> {
        if dir.exists(SUPERBLOCK_NAME)? {
            return Ok(true);
        }
        let (_, found) = read(dir, 1)?;
        Ok(matches!(found, Found::Whole(_) | Found::Later(_)))
    }

    fn start(dir: Arc<dyn Dir>, opening: Opening) -> Result<Superblock, LogError> {
        let (first, first_found) = read(&*dir, 0)?;
        let (twin, twin_found) = read(&*dir, 1)?;
        let found = [first_found, twin_found];
        // Every refusal, in either file, comes before anything is written:
        // writing over a copy this build does not understand would lose what
        // a later build relied on.
        for (copy, f) in found.iter().enumerate() {
            if let Some(e) = refusal(f, copy, opening == Opening::WithArea) {
                return Err(e);
            }
        }
        let fresh = [found[0].fresh(), found[1].fresh()];
        let first_missing = matches!(found[0], Found::Missing);
        let whole = found.map(|f| match f {
            Found::Whole(b) => Some(b),
            _ => None,
        });
        // The copy taken, the file it is in, and whether the other is whole.
        let (t_copy, t_bytes, other_whole) = match whole {
            [Some(a), Some(b)] if u64_at(&b, 8) > u64_at(&a, 8) => (1, b, true),
            [Some(a), Some(_)] => (0, a, true),
            [Some(a), None] => (0, a, false),
            [None, Some(b)] => (1, b, false),
            [None, None] => {
                if opening == Opening::Remake || first_missing {
                    drop(first);
                    return Superblock::make(dir, twin, fresh[1]);
                }
                return Err(corrupt("both copies of the superblock are damaged"));
            }
        };
        let held = decode(&t_bytes);
        let t = held.generation;
        let mut sb = Superblock {
            dir,
            files: [first, twin],
            fresh,
            generation: t,
            state: held.state,
            store: held.store,
            next_store: held.store,
            carried: held.carried,
            area: held.area,
            both_whole: false,
            trusted: t > 0,
            damaged_copy: !other_whole,
            stopped: false,
            plan: None,
        };
        if t == 0 {
            return Ok(sb);
        }
        // A write that stopped may have made a file and not yet synced the
        // directory: the name of the copy taken, or of the other, could then
        // be forgotten at a crash after this writes over one of them.
        let mut steps = VecDeque::from([Step::SyncDir]);
        let last = if other_whole {
            let Some(next) = t.checked_add(1) else {
                return Ok(sb);
            };
            steps.push_back(Step::Write(t_copy, t_bytes));
            steps.push_back(Step::Sync(t_copy));
            sb.plan_copy(&mut steps, next, sb.copy_of(next, &sb.state, None));
            next
        } else {
            let Some(last) = t.checked_add(2) else {
                return Ok(sb);
            };
            for generation in [t + 1, last] {
                sb.plan_copy(
                    &mut steps,
                    generation,
                    sb.copy_of(generation, &sb.state, None),
                );
            }
            last
        };
        sb.plan = Some(Plan {
            steps,
            generation: last,
            state: sb.state,
            store: sb.store,
            area: None,
        });
        while sb.plan.is_some() {
            sb.write_step()?;
        }
        Ok(sb)
    }

    /// Makes the superblock at generation 0, under another name, renamed
    /// once it is durable. The twin, which holds no whole copy, is left as
    /// it is: the first write goes to both copies.
    fn make(
        dir: Arc<dyn Dir>,
        twin: Option<Box<dyn File>>,
        twin_fresh: bool,
    ) -> Result<Superblock, LogError> {
        // Left by a make or a format that a crash cut short.
        if dir.exists(NEW_NAME)? {
            dir.remove(NEW_NAME)?;
        }
        let carried = vec![0u8; CARRIED_LEN];
        let state = SuperblockState::default();
        let mut new = dir.create(NEW_NAME)?;
        new.write_at(0, &encode(0, &state, StoreKind::BatchFiles, &carried, &[]))?;
        new.sync()?;
        drop(new);
        dir.rename(NEW_NAME, SUPERBLOCK_NAME)?;
        dir.sync()?;
        let first = dir.open(SUPERBLOCK_NAME)?;
        Ok(Superblock {
            dir,
            files: [Some(first), twin],
            fresh: [false, twin_fresh],
            generation: 0,
            state,
            store: StoreKind::BatchFiles,
            next_store: StoreKind::BatchFiles,
            carried,
            area: Vec::new(),
            both_whole: false,
            trusted: false,
            damaged_copy: true,
            stopped: false,
            plan: None,
        })
    }

    /// Whether the open took a whole copy of a generation above 0, so a
    /// state at least as new as the last one a replica relied on. A
    /// superblock made at generation 0 is not trusted; one formatted is.
    pub fn trusted(&self) -> bool {
        self.trusted
    }

    /// Whether one of the two copies was not whole when the superblock was
    /// opened. A superblock made at generation 0 says yes. The open wrote
    /// that copy again.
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

    /// The store the copy taken, or the last write, says the directory
    /// holds.
    pub fn store(&self) -> StoreKind {
        self.store
    }

    /// Sets the store's byte for the next write, which then goes to both
    /// copies.
    pub fn set_store(&mut self, kind: StoreKind) {
        self.next_store = kind;
    }

    /// The group area held: the one the copy taken held, or the last one
    /// written. Only [`Superblock::open_with_area`] takes one from the disk.
    pub fn area(&self) -> &[u8] {
        &self.area
    }

    /// Records `state` as the next generation, and syncs it. Returns the
    /// generation of the last copy written: one more than the one held for a
    /// write of the commit point alone, two more for one of both copies. The
    /// steps are those of [`Superblock::begin_write`] given no area, made in
    /// a row.
    ///
    /// After a write or a sync fails nothing more is written, and above all
    /// the sync is not tried again: every later write fails with
    /// [`LogError::Stopped`]. The state written may or may not be on the
    /// disk; opening the superblock again tells.
    ///
    /// A write whose generation would pass `u64::MAX` fails with
    /// [`LogError::Corrupt`] and writes nothing: no number of writes reaches
    /// that generation, so the copy was not written by a superblock (D473).
    pub fn write(&mut self, state: &SuperblockState) -> Result<u64, LogError> {
        self.begin_write(state, None)?;
        loop {
            if let Some(generation) = self.write_step()? {
                return Ok(generation);
            }
        }
    }

    /// Begins a write of `state` as the next generation, which
    /// [`Superblock::write_step`] makes one call at a time. Makes no call
    /// itself.
    ///
    /// The write goes to the older copy alone when it changes nothing but
    /// the commit point and its hash, the state is not marked as recovering,
    /// no area is given, the store's byte is unchanged, and both copies are
    /// known to be whole. Every other write goes to both copies in turn, the
    /// older first. Given `area`, the write writes it as the group area; given
    /// none, it writes the area held. A file of a copy that is missing or of
    /// another length is removed, created, written and synced, and then the
    /// directory is synced.
    ///
    /// Fails with [`LogError::Stopped`] after a failed step; with
    /// [`LogError::Io`] of kind [`io::ErrorKind::InvalidInput`] for an area
    /// longer than [`GROUP_AREA_MAX`] or while another write is begun; and
    /// with [`LogError::Corrupt`] when a generation would pass `u64::MAX`.
    /// None of these stops the superblock.
    pub fn begin_write(
        &mut self,
        state: &SuperblockState,
        area: Option<&[u8]>,
    ) -> Result<(), LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        if self.plan.is_some() {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                "a write of the superblock is already begun".to_string(),
            ));
        }
        if let Some(a) = area
            && a.len() > GROUP_AREA_MAX
        {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                format!(
                    "a group area of {} bytes is longer than the {GROUP_AREA_MAX} a copy holds",
                    a.len()
                ),
            ));
        }
        let one = self.both_whole
            && area.is_none()
            && !state.recovering
            && self.next_store == self.store
            && state.relied() == self.state.relied();
        let last = self
            .generation
            .checked_add(if one { 1 } else { 2 })
            .ok_or_else(|| corrupt("the superblock is at its last generation"))?;
        let mut steps = VecDeque::new();
        for generation in self.generation + 1..=last {
            let bytes = self.copy_of(generation, state, area);
            self.plan_copy(&mut steps, generation, bytes);
        }
        self.plan = Some(Plan {
            steps,
            generation: last,
            state: *state,
            store: self.next_store,
            area: area.map(<[u8]>::to_vec),
        });
        Ok(())
    }

    /// Makes the next call of the write begun: one write, sync, creation,
    /// removal or directory sync. Returns the generation written once the
    /// last call is done, and `None` before.
    ///
    /// The state held changes only when the last call succeeds. A call that
    /// fails stops the superblock, as in [`Superblock::write`]. Fails with
    /// [`LogError::Io`] of kind [`io::ErrorKind::InvalidInput`] when no
    /// write is begun.
    pub fn write_step(&mut self) -> Result<Option<u64>, LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        let Some(step) = self.plan.as_mut().and_then(|p| p.steps.pop_front()) else {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                "no write of the superblock is begun".to_string(),
            ));
        };
        if let Err(e) = self.call(step) {
            self.stopped = true;
            self.plan = None;
            return Err(LogError::Io(e));
        }
        match self.plan.take_if(|p| p.steps.is_empty()) {
            Some(done) => {
                self.generation = done.generation;
                self.state = done.state;
                self.store = done.store;
                if let Some(area) = done.area {
                    self.area = area;
                }
                self.both_whole = true;
                Ok(Some(done.generation))
            }
            None => Ok(None),
        }
    }

    /// The bytes of the copy of `state` at `generation`, with the store's
    /// byte of the next write, the carried area held, and `area` or the
    /// group area held.
    fn copy_of(&self, generation: u64, state: &SuperblockState, area: Option<&[u8]>) -> Vec<u8> {
        encode(
            generation,
            state,
            self.next_store,
            &self.carried,
            area.unwrap_or(&self.area),
        )
    }

    /// Adds the steps that write `bytes`, the copy of `generation`, to its
    /// file.
    fn plan_copy(&self, steps: &mut VecDeque<Step>, generation: u64, bytes: Vec<u8>) {
        let copy = (generation % 2) as usize;
        if self.fresh[copy] {
            if self.files[copy].is_some() {
                steps.push_back(Step::Remove(copy));
            }
            steps.push_back(Step::Create(copy));
            steps.push_back(Step::Write(copy, bytes));
            steps.push_back(Step::Sync(copy));
            steps.push_back(Step::SyncDir);
        } else {
            steps.push_back(Step::Write(copy, bytes));
            steps.push_back(Step::Sync(copy));
        }
    }

    fn call(&mut self, step: Step) -> io::Result<()> {
        match step {
            Step::Remove(copy) => {
                self.files[copy] = None;
                self.dir.remove(NAMES[copy])
            }
            Step::Create(copy) => {
                self.files[copy] = Some(self.dir.create(NAMES[copy])?);
                self.fresh[copy] = false;
                Ok(())
            }
            Step::Write(copy, bytes) => self.file(copy)?.write_at(0, &bytes),
            Step::Sync(copy) => self.file(copy)?.sync(),
            Step::SyncDir => self.dir.sync(),
        }
    }

    fn file(&mut self, copy: usize) -> io::Result<&mut (dyn File + 'static)> {
        self.files[copy]
            .as_deref_mut()
            .ok_or_else(|| io::Error::other(format!("the file {} is not open", NAMES[copy])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flip_of_any_bit_of_a_copy_fails_its_checksum() {
        let state = SuperblockState {
            cluster_id: 0x0c1a_57e4,
            partition: 7,
            view: 12,
            voted_view: 13,
            commit_lsn: Lsn(1001),
            commit_chain_hash: 0xfeed_f00d_dead_beef,
            base: Lsn(900),
            base_chain_hash: 0x0dd_ba11,
            recovering: true,
        };
        // The carried area set, and a group area of the greatest length.
        let carried: Vec<u8> = (0..CARRIED_LEN).map(|i| i as u8 ^ 0x5a).collect();
        let area: Vec<u8> = (0..GROUP_AREA_MAX).map(|i| (i * 7) as u8).collect();
        let mut b = encode(5, &state, StoreKind::Segments, &carried, &area);
        assert_eq!(checksum(&b), u32_at(&b, CRC_AT));
        for bit in 0..COPY * 8 {
            b[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(checksum(&b), u32_at(&b, CRC_AT), "bit {bit}");
            b[bit / 8] ^= 1 << (bit % 8);
        }
    }
}
