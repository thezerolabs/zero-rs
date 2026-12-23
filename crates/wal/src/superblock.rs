//! The superblock: what a replica of the replicated cluster has to remember
//! across a crash besides its log, kept in two files of one copy each.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Dir, File, check_write_unit};

use crate::format::LogSecret;

/// The name of the file that holds the copies of even generations.
pub const SUPERBLOCK_NAME: &str = "superblock";
/// The name of the file that holds the copies of odd generations.
pub const SUPERBLOCK_TWIN_NAME: &str = "superblock.1";
/// The name a file is made under, and renamed from once it is durable.
const NEW_NAME: &str = "superblock.new";
/// The name of the mark: an empty file that a write makes before it writes
/// a copy and removes once its last sync has succeeded, never synced
/// itself. An open that finds it makes both files anew (D516).
pub const SUPERBLOCK_MARK_NAME: &str = "superblock.unsynced";
/// The file of each copy: a copy of generation `g` is in `NAMES[g % 2]`.
const NAMES: [&str; 2] = [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME];

/// A physical block of the disk.
const BLOCK: usize = 4096;
/// The length of a copy: three blocks.
const COPY: usize = 3 * BLOCK;
/// The lengths of a file that holds a whole copy: the copy rounded up to a
/// write unit, of 4 KiB to 64 KiB.
const LENGTHS: [u64; 4] = [COPY as u64, 16_384, 32_768, 65_536];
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
/// Where the recorded incarnation lies (`u32`, bytes `84..88`).
const INCARNATION_AT: usize = 84;
/// Where the decision time of `incarnation` lies (`u64`, bytes `88..96`), in
/// milliseconds since the Unix epoch (`0` when `incarnation == 0`).
const INCARNATION_TIME_AT: usize = 88;
/// The area for later fields that a build must understand to start.
const UNDERSTOOD_AT: usize = 96;
/// The area for later fields that a build carries without understanding
/// them, up to the checksum.
const CARRIED_AT: usize = 2048;
const CARRIED_LEN: usize = CRC_AT - CARRIED_AT;
/// Magic prefix marking persisted [`SuperblockWireVersions`] inside the
/// superblock's carried extension area (`bytes 2048..2060`).
const WIRE_VERSIONS_MAGIC: [u8; 4] = *b"ZRWV";
/// Byte length of the encoded [`SuperblockWireVersions`] record in the
/// carried area: 4-byte magic + `u16` `min_supported_ver` + `u16`
/// `active_wire_ver` + 4-byte CRC-32C.
const WIRE_VERSIONS_LEN: usize = 12;
/// Where the record of the secret of a replica's log in segments lies in
/// the carried area (bytes 2192..2208 of a copy, D602), after the wire
/// versions at 2048..2060. The give-up record, which no code writes yet, is
/// placed after it, at 2208..2352 (D631).
const SEGMENT_SECRET_AT: usize = 2192 - CARRIED_AT;
/// Magic prefix of the record of the secret of a replica's log in segments.
const SEGMENT_SECRET_MAGIC: [u8; 4] = *b"ZRSS";
/// Byte length of that record: 4-byte magic, the `u64` secret and a 4-byte
/// CRC-32C of the twelve bytes before it.
const SEGMENT_SECRET_LEN: usize = 16;
/// Where the persisted read-only fence record lies in the carried area
/// (bytes 2352..2376 of a copy, D657), after the reserved give-up record
/// at 2208..2352.
const READ_ONLY_FENCE_AT: usize = 2352 - CARRIED_AT;
/// Magic prefix marking persisted [`SuperblockReadOnlyFence`] inside the
/// superblock's carried extension area (`bytes 2352..2376`).
const READ_ONLY_FENCE_MAGIC: [u8; 4] = *b"ZRRF";
/// Byte length of the encoded [`SuperblockReadOnlyFence`] record:
/// 4-byte magic (`*b"ZRRF"`), 1-byte `flags` (`bit 0 = fenced`), 7 zero bytes,
/// `u64` `current_epoch` LE, and 4-byte CRC-32C LE.
const READ_ONLY_FENCE_LEN: usize = 24;
/// The units a file of formats 1 to 3 was laid out on: its second copy
/// starts at half its length, a power of two in this range.
const OLD_UNITS: std::ops::RangeInclusive<u64> = 512..=65_536;

/// Persisted VSR wire-protocol version bounds stored in the superblock for
/// two-phase rolling upgrades.
///
/// Stored inside the superblock's forward-compatible carried area
/// (`bytes 2048..2060`) under a magic-tagged CRC-32C record. When absent
/// (such as in pre-existing `0.2.0`/`0.3.0` superblocks where those bytes are
/// zero), [`Superblock::wire_versions`] returns [`Self::DEFAULT`]
/// (`min_supported_ver = 1`, `active_wire_ver = 1`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SuperblockWireVersions {
    /// Minimum peer wire protocol version accepted by this replica.
    pub min_supported_ver: u16,
    /// Active wire protocol version emitted by the VSR group.
    pub active_wire_ver: u16,
}

impl SuperblockWireVersions {
    /// Default wire version bounds when not explicitly recorded in the
    /// superblock (`min_supported_ver = 1`, `active_wire_ver = 1`).
    pub const DEFAULT: SuperblockWireVersions = SuperblockWireVersions {
        min_supported_ver: 1,
        active_wire_ver: 1,
    };

    /// Constructs validated wire version bounds, returning `None` when
    /// `min_supported_ver == 0` or `active_wire_ver < min_supported_ver`.
    pub const fn new(
        min_supported_ver: u16,
        active_wire_ver: u16,
    ) -> Option<SuperblockWireVersions> {
        if min_supported_ver == 0 || active_wire_ver < min_supported_ver {
            None
        } else {
            Some(SuperblockWireVersions {
                min_supported_ver,
                active_wire_ver,
            })
        }
    }

    /// Encodes these bounds into the front 12 bytes of a superblock carried
    /// buffer (`carried.len() >= 12`).
    pub fn encode_into_carried(self, carried: &mut [u8]) {
        assert!(
            carried.len() >= WIRE_VERSIONS_LEN,
            "carried buffer too small for wire versions"
        );
        carried[0..4].copy_from_slice(&WIRE_VERSIONS_MAGIC);
        carried[4..6].copy_from_slice(&self.min_supported_ver.to_le_bytes());
        carried[6..8].copy_from_slice(&self.active_wire_ver.to_le_bytes());
        let crc = crc32c(&carried[0..8]);
        carried[8..12].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decodes wire version bounds from a superblock carried buffer, returning
    /// `None` when no valid magic-tagged record is present.
    pub fn decode_from_carried(carried: &[u8]) -> Option<SuperblockWireVersions> {
        if carried.len() < WIRE_VERSIONS_LEN || carried[0..4] != WIRE_VERSIONS_MAGIC {
            return None;
        }
        let stored = u32_at(carried, 8);
        if crc32c(&carried[0..8]) != stored {
            return None;
        }
        let min_supported_ver = u16::from_le_bytes([carried[4], carried[5]]);
        let active_wire_ver = u16::from_le_bytes([carried[6], carried[7]]);
        Self::new(min_supported_ver, active_wire_ver)
    }
}

impl Default for SuperblockWireVersions {
    fn default() -> SuperblockWireVersions {
        Self::DEFAULT
    }
}

/// Persisted cluster-wide monotonic epoch-gated read-only write fence stored
/// in the Format 4 superblock carried area (`bytes 2352..2376`, magic `ZRRF`).
///
/// When absent (such as in pre-existing Format 4 superblocks or freshly
/// formatted unfenced superblocks at epoch `0`), [`SuperblockState::read_only_fence`]
/// decodes as [`Self::DEFAULT`] (`current_epoch = 0`, `fenced = false`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SuperblockReadOnlyFence {
    /// Highest monotonic fence/unfence or membership epoch persisted on disk.
    pub current_epoch: u64,
    /// Whether the cluster cell is currently hard-fenced read-only at `current_epoch`.
    pub fenced: bool,
}

impl SuperblockReadOnlyFence {
    /// Default unfenced state at epoch `0`.
    pub const DEFAULT: SuperblockReadOnlyFence = SuperblockReadOnlyFence {
        current_epoch: 0,
        fenced: false,
    };

    /// Constructs a [`SuperblockReadOnlyFence`] state.
    pub const fn new(current_epoch: u64, fenced: bool) -> SuperblockReadOnlyFence {
        SuperblockReadOnlyFence {
            current_epoch,
            fenced,
        }
    }

    /// Encodes this record into `carried[304..328]` (`bytes 2352..2376` of the
    /// Format 4 superblock copy).
    pub fn encode_into_carried(self, carried: &mut [u8]) {
        assert!(
            carried.len() >= READ_ONLY_FENCE_AT + READ_ONLY_FENCE_LEN,
            "carried buffer too small for read-only fence"
        );
        let rec = &mut carried[READ_ONLY_FENCE_AT..READ_ONLY_FENCE_AT + READ_ONLY_FENCE_LEN];
        rec[0..4].copy_from_slice(&READ_ONLY_FENCE_MAGIC);
        rec[4] = u8::from(self.fenced);
        rec[5..12].fill(0);
        rec[12..20].copy_from_slice(&self.current_epoch.to_le_bytes());
        let crc = crc32c(&rec[0..20]);
        rec[20..24].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decodes a persisted read-only fence record from a superblock carried
    /// buffer (`carried[304..328]`), returning `None` when no valid `ZRRF`
    /// record is present.
    pub fn decode_from_carried(carried: &[u8]) -> Option<SuperblockReadOnlyFence> {
        let rec = carried.get(READ_ONLY_FENCE_AT..READ_ONLY_FENCE_AT + READ_ONLY_FENCE_LEN)?;
        if rec[0..4] != READ_ONLY_FENCE_MAGIC
            || (rec[4] & !1) != 0
            || rec[5..12] != [0u8; 7]
            || crc32c(&rec[0..20]) != u32_at(rec, 20)
        {
            return None;
        }
        Some(SuperblockReadOnlyFence {
            current_epoch: u64_at(rec, 12),
            fenced: (rec[4] & 1) != 0,
        })
    }
}

/// Writes the record of `secret`, the secret of a replica's log in
/// segments, into a carried area.
fn encode_segment_secret(secret: LogSecret, carried: &mut [u8]) {
    let rec = &mut carried[SEGMENT_SECRET_AT..SEGMENT_SECRET_AT + SEGMENT_SECRET_LEN];
    rec[0..4].copy_from_slice(&SEGMENT_SECRET_MAGIC);
    rec[4..12].copy_from_slice(&secret.to_le_bytes());
    let crc = crc32c(&rec[0..12]);
    rec[12..16].copy_from_slice(&crc.to_le_bytes());
}

/// The secret of a replica's log in segments that a carried area records,
/// or `None` where it holds no whole record.
fn decode_segment_secret(carried: &[u8]) -> Option<LogSecret> {
    let rec = carried.get(SEGMENT_SECRET_AT..SEGMENT_SECRET_AT + SEGMENT_SECRET_LEN)?;
    if rec[0..4] != SEGMENT_SECRET_MAGIC || crc32c(&rec[0..12]) != u32_at(rec, 12) {
        return None;
    }
    let mut bits = [0u8; 8];
    bits.copy_from_slice(&rec[4..12]);
    Some(LogSecret::new(u64::from_le_bytes(bits)))
}

/// State byte bit 0: replica is recovering.
const STATE_RECOVERING: u8 = 1 << 0;
/// State byte bit 1: replica may have acknowledged a batch from memory before
/// its disk write completed.
const STATE_EXPOSED: u8 = 1 << 1;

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
    /// Whether the replica may hold memory-acknowledged batches whose disk
    /// writes were not yet synced (`byte 29`, bit 1). Always `false` when
    /// `q_rec` is `0`, and `true` only when `q_rec` is non-zero.
    pub exposed: bool,
    /// Least memory-acknowledgement quorum `Q` used since `exposed` was set
    /// (`byte 30`). `0` when `exposed` is `false`; non-zero when `exposed` is
    /// `true`.
    pub q_rec: u8,
    /// Incarnation of the replica's log at its head as of the last write that
    /// set `view` (`bytes 84..88`). Recorded for operators and older builds;
    /// replicas derive the authoritative incarnation from their log and base
    /// snapshot list.
    pub incarnation: u32,
    /// Wall-clock decision time of `incarnation` in milliseconds since the
    /// Unix epoch (`bytes 88..96`). Must be `0` when `incarnation` is `0`.
    pub incarnation_at: u64,
    /// Persisted cluster-wide monotonic epoch-gated read-only write fence
    /// (`bytes 2352..2376` in the carried extension area, magic `ZRRF`).
    pub read_only_fence: SuperblockReadOnlyFence,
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

fn check_exposure(state: &SuperblockState) -> Result<(), LogError> {
    if state.exposed != (state.q_rec != 0) {
        return Err(refused(
            io::ErrorKind::InvalidInput,
            format!(
                "inconsistent superblock exposure: exposed={}, q_rec={}",
                state.exposed, state.q_rec
            ),
        ));
    }
    if state.incarnation == 0 && state.incarnation_at != 0 {
        return Err(refused(
            io::ErrorKind::InvalidInput,
            format!(
                "inconsistent superblock incarnation_at={} with incarnation=0",
                state.incarnation_at
            ),
        ));
    }
    Ok(())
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

/// The checksum of a file of a copy: every byte of it but the checksum's
/// own, the zeros past the copy included.
fn checksum(b: &[u8]) -> u32 {
    crc32c_append(crc32c(&b[..CRC_AT]), &b[AREA_AT..])
}

/// The length of each file in a directory of write unit `unit`: the copy
/// rounded up to it. Fails as [`check_write_unit`] does for a unit that is
/// not a power of two or is larger than 64 KiB.
fn file_len(unit: usize) -> io::Result<usize> {
    Ok(COPY.next_multiple_of(check_write_unit(unit)?))
}

/// The bytes of a file of `len` bytes, one of [`LENGTHS`], holding a copy
/// of version 4 and then zeros.
fn encode(
    generation: u64,
    state: &SuperblockState,
    store: StoreKind,
    carried: &[u8],
    area: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..7].copy_from_slice(&PREFIX);
    b[7] = VERSION;
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&state.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&state.partition.to_le_bytes());
    b[28] = store.byte();
    b[29] = u8::from(state.recovering) | (u8::from(state.exposed) << 1);
    b[30] = state.q_rec;
    b[32..40].copy_from_slice(&state.view.to_le_bytes());
    b[40..48].copy_from_slice(&state.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&state.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&state.commit_chain_hash.to_le_bytes());
    b[64..72].copy_from_slice(&state.base.0.to_le_bytes());
    b[72..80].copy_from_slice(&state.base_chain_hash.to_le_bytes());
    // An area is never longer than `GROUP_AREA_MAX`, which fits.
    b[AREA_LEN_AT..AREA_LEN_AT + 4].copy_from_slice(&(area.len() as u32).to_le_bytes());
    b[INCARNATION_AT..INCARNATION_AT + 4].copy_from_slice(&state.incarnation.to_le_bytes());
    b[INCARNATION_TIME_AT..INCARNATION_TIME_AT + 8]
        .copy_from_slice(&state.incarnation_at.to_le_bytes());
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
    let carried_slice = &b[CARRIED_AT..CRC_AT];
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
            recovering: b[29] & STATE_RECOVERING != 0,
            exposed: b[29] & STATE_EXPOSED != 0,
            q_rec: b[30],
            incarnation: u32_at(b, INCARNATION_AT),
            incarnation_at: u64_at(b, INCARNATION_TIME_AT),
            read_only_fence: SuperblockReadOnlyFence::decode_from_carried(carried_slice)
                .unwrap_or_default(),
        },
        store: if b[28] == 1 {
            StoreKind::Segments
        } else {
            StoreKind::BatchFiles
        },
        carried: carried_slice.to_vec(),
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
    if b[29] & !(STATE_RECOVERING | STATE_EXPOSED) != 0 {
        return Some(format!("its state byte is {:#04x}", b[29]));
    }
    let exposed = b[29] & STATE_EXPOSED != 0;
    if !exposed && b[30] != 0 {
        return Some(format!("its q_rec is {} with exposed clear", b[30]));
    }
    if exposed && b[30] == 0 {
        return Some("its exposed bit is set with q_rec 0".to_string());
    }
    if b[31] != 0 {
        return Some(format!("its byte 31 is {}", b[31]));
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
    let decided = u64_at(b, INCARNATION_TIME_AT);
    if incarnation == 0 && decided != 0 {
        return Some(format!(
            "its incarnation_at is {decided} with incarnation 0"
        ));
    }
    if let Some(at) = (UNDERSTOOD_AT..CARRIED_AT).find(|at| b[*at] != 0) {
        return Some(format!(
            "its byte {at}, in the area that must be understood, is set"
        ));
    }
    if let Some(at) = (AREA_AT + len..b.len()).find(|at| b[*at] != 0) {
        return Some(format!("its byte {at}, past its group area, is set"));
    }
    None
}

/// The format, 1 to 3, whose magic the eight bytes `b` are, if they are
/// one.
fn old_magic(b: &[u8; 8]) -> Option<u8> {
    (b[..7] == PREFIX && (1..=3).contains(&b[7])).then_some(b[7])
}

/// The format, 1 to 3, of `superblock` when it is a file of those
/// formats: its first eight bytes are the magic of one; or they are not
/// the magic of format 4 or later, the file is two units of a power of two
/// from 512 bytes to 64 KiB long, and the eight bytes at half its length
/// are. A copy need not be whole: the magic is enough to say what wrote the
/// file.
fn old_format(file: &dyn File, len: u64) -> io::Result<Option<u8>> {
    if len < 8 {
        return Ok(None);
    }
    let mut head = [0u8; 8];
    read_exact(file, 0, &mut head)?;
    if let Some(format) = old_magic(&head) {
        return Ok(Some(format));
    }
    let half = len / 2;
    let newer = head[..7] == PREFIX && head[7] >= VERSION;
    if newer || !len.is_multiple_of(2) || !half.is_power_of_two() || !OLD_UNITS.contains(&half) {
        return Ok(None);
    }
    read_exact(file, half, &mut head)?;
    Ok(old_magic(&head))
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

/// The error of an open that must make a file of the superblock and found
/// no room: it names the superblock and says to make room.
fn full(e: io::Error, marked: bool) -> LogError {
    let why = if marked {
        "a write or a making of it did not end in a good sync, so it must be made anew before it \
         is given out"
    } else {
        "it must be made"
    };
    LogError::Io(io::Error::new(
        e.kind(),
        format!(
            "the superblock cannot be opened: {why}, and the disk has no room for it ({e}); \
             make room and start again"
        ),
    ))
}

/// Makes the file `name` anew, holding `bytes`, and returns it. It is made
/// under another name and renamed over `name` once it is durable, and the
/// directory is then synced, so that a crash at any point leaves the file
/// as it was or as it is made, and no block of the file it replaces is
/// written over (D516).
fn replace(dir: &dyn Dir, name: &str, bytes: &[u8]) -> io::Result<Box<dyn File>> {
    // Left by a crash or a failure while a file was being made.
    remove_if_there(dir, NEW_NAME)?;
    let mut file = dir.create(NEW_NAME)?;
    file.write_at(0, bytes)?;
    file.sync()?;
    dir.rename(NEW_NAME, name)?;
    dir.sync()?;
    Ok(file)
}

/// [`replace`] for an open: a disk with no room fails it with [`full`],
/// after removing what was made, at best.
fn remake_file(
    dir: &dyn Dir,
    name: &str,
    bytes: &[u8],
    marked: bool,
) -> Result<Box<dyn File>, LogError> {
    replace(dir, name, bytes).map_err(|e| {
        if no_room(&e) {
            // Best effort: the room what was made holds. A file left is
            // removed before the next one is made.
            let _ = dir.remove(NEW_NAME);
            full(e, marked)
        } else {
            LogError::Io(e)
        }
    })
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
    /// A whole copy of version 4: the whole file, as read.
    Whole(Vec<u8>),
    /// A `superblock` of formats 1 to 3, of that format.
    Old(u8),
    /// A copy of a later version, of that version.
    Later(u8),
}

impl Found {
    /// Whether a write to the file must make it anew: it is missing, or not
    /// `len` bytes long, the length of a file in its directory.
    fn fresh(&self, len: usize) -> bool {
        match self {
            Found::Missing => true,
            Found::NoCopy { len: found } => *found != len as u64,
            Found::Whole(b) => b.len() != len,
            Found::Old(_) | Found::Later(_) => false,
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
    // First, before the length is looked at: what a build of formats 1 to
    // 3 wrote is refused as such, whatever its length.
    let old = if copy == 0 {
        old_format(&*file, len)?
    } else {
        None
    };
    let found = if let Some(format) = old {
        Found::Old(format)
    } else if len >= BLOCK as u64 && len.is_multiple_of(BLOCK as u64) {
        let mut b = vec![0u8; BLOCK];
        read_exact(&*file, 0, &mut b)?;
        if b[..7] != PREFIX {
            Found::NoCopy { len }
        } else if b[7] == VERSION && LENGTHS.contains(&len) {
            b.resize(len as usize, 0);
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
        Found::Old(format) => unsupported(format!(
            "the superblock is of format {format}, which this build does not read: \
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
    /// Make the mark, unless it is there: first of every write.
    Mark,
    /// Remove the mark: last of every write, once its last sync succeeded.
    Unmark,
    /// Create `superblock.new`, the file of a copy being made anew. None is
    /// there: every open removes one a crash or a failure left, and a write
    /// that fails stops the superblock.
    CreateNew(usize),
    /// Write a copy, whole, at the start of its file, then zeros to its end.
    Write(usize, Vec<u8>),
    /// Sync the file of a copy.
    Sync(usize),
    /// Rename `superblock.new` over the file of a copy, once it is durable.
    Rename(usize),
    /// Sync the directory: after a file was made, and first of an open.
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
    /// The updated carried bytes written, or `None` for the ones held.
    carried: Option<Vec<u8>>,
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
/// Every write makes the mark, the empty file [`SUPERBLOCK_MARK_NAME`],
/// before its first call, and removes it after its last sync. Opening takes
/// the whole copy of the highest generation and never writes over it. With
/// no mark, it writes the other copy only when that one is not whole or
/// lacks what the copy taken holds but the commit point: a field relied
/// on, the store's byte, the group area or the carried bytes; with the
/// mark, it makes both files anew (D516). When neither
/// copy is whole, opening reports it, and does not guess (D300).
///
/// Each file is one copy of 12,288 bytes, rounded up with zeros to the write
/// unit of its directory: 12,288, 16,384, 32,768 or 65,536 bytes long. A
/// write writes the whole file; a file that holds a whole copy keeps its
/// length until a write comes to it. All integers little-endian:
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
/// | 4092..4096 | CRC-32C of every other byte of the file: 0..4092, then 4096 to its end |
/// | 4096..4096+L | the group area, which the wal does not read |
/// | 4096+L..the end of the file | zero |
///
/// A copy is whole when its file is of one of those four lengths, its magic
/// says version 4, its checksum matches, and its generation is of its file's
/// parity. A whole copy that holds anything this build does not
/// understand, in either file, stops the open with [`LogError::Io`] of kind
/// [`io::ErrorKind::Unsupported`] before anything is written: a store's
/// byte above 1, a state bit other than bits 0 and 1, an exposed bit that
/// disagrees with `q_rec`, byte 31, a non-zero `incarnation_at` with
/// `incarnation == 0`, a byte of 96..2048, a group area longer
/// than 8,192 bytes or
/// a byte past it, and, under [`Superblock::open`], any group area. So
/// does a file of formats 1 to 3, in any layout they had, and a copy
/// of a later version: one whose magic says a version above 4 and whose
/// checksum at 4092 matches every other byte of its file, whose length is
/// a multiple of 4,096. Bytes 2048..4092 are carried: every write writes
/// back the ones the copy taken held.
pub struct Superblock {
    inner: Box<Inner>,
    generation: u64,
    state: SuperblockState,
    store: StoreKind,
    /// The store's byte for the next write.
    next_store: StoreKind,
    /// Pending wire version bounds queued for the next write, if updated via
    /// [`Superblock::set_wire_versions`].
    next_wire_versions: Option<SuperblockWireVersions>,
    /// The secret of a replica's log in segments to record at the next
    /// write, if set via [`Superblock::set_segment_secret`].
    next_segment_secret: Option<LogSecret>,
    /// Whether both copies are known to be whole: the copy a write of one
    /// copy leaves as it is holds the relied-on fields held.
    both_whole: bool,
    trusted: bool,
    /// One of the two copies was not whole when the superblock was opened.
    damaged_copy: bool,
    /// A write or a sync failed: nothing more is written.
    stopped: bool,
}

/// The superblock's directory and files, what a write carries over, and
/// the write begun. Boxed, so that a store that holds a superblock is no
/// larger for it.
struct Inner {
    dir: Arc<dyn Dir>,
    /// The file of each copy, while it is there.
    files: [Option<Box<dyn File>>; 2],
    /// Whether a write to each file must make it anew: it is missing, not
    /// `len` bytes long, or `superblock.1` after an open at generation 0,
    /// whose name a failed directory sync may have left in doubt.
    fresh: [bool; 2],
    /// The length of a file in `dir`: a copy rounded up to its write unit.
    len: usize,
    /// Bytes 2048..4092, as the copy taken held them.
    carried: Vec<u8>,
    area: Vec<u8>,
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
    /// there, it is made: with the mark made first, under another name, at
    /// generation 0, renamed once it is durable, the directory synced, and
    /// the mark then removed, so that a crash leaves it at generation 0 or
    /// not there at all.
    ///
    /// No open writes over the copy it takes, of generation `t`: a write
    /// over it, cut short by a crash, could leave the only copy of the
    /// newest generation as noise (D516).
    ///
    /// With no mark beside the files, each copy written since the last crash
    /// was synced, and every file made since then ended in a good sync of
    /// the directory. The open makes and removes an empty `superblock.new`,
    /// so that a directory that refuses an empty file, which every write
    /// makes as its mark, is found at the start, then syncs the directory
    /// and the file of the copy taken. When the other copy is not whole, or
    /// does not hold all that the copy taken holds but the commit point and
    /// its hash (every field a replica relies on, the store's byte, the
    /// group area and the carried bytes), the open writes the copy taken's
    /// state at `t + 1` over it, under a mark of its own, made in place of
    /// the empty file; otherwise it writes nothing.
    ///
    /// With the mark, a write began and its last sync did not succeed: the
    /// copy it wrote may be in the cache and not on the disk, and after a
    /// sync of the directory that failed, so may the name of a file. The
    /// open then writes over neither file. It makes the file of the copy
    /// taken anew, holding the bytes read, then the other anew, holding the
    /// copy taken's state at `t + 1`, each under another name, synced,
    /// renamed over the file and the directory synced, and then removes the
    /// mark. At generation 0 it makes `superblock` anew and nothing more; any
    /// `superblock.1` already there is left as it is, and the first write
    /// makes it anew so that its name is durable before `superblock` is
    /// written over.
    ///
    /// Every failure fails the open and leaves the mark, and the next open
    /// makes the files again. An open that must make a file and finds no
    /// room is refused with the error of a full disk, which names the
    /// superblock: it never gives out a copy the disk may not hold, and once
    /// there is room the next open makes the file. An open in a directory
    /// that refuses an empty file is refused with an error that names the
    /// superblock. An open whose write would pass generation `u64::MAX`
    /// writes nothing over the other copy. No open writes a file for its
    /// length alone: the next write to it makes it anew at the length of a
    /// file in `dir`. A directory whose write unit is not a power of two, or
    /// is larger than 64 KiB, fails the open, and nothing is written.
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
    /// The mark is made first; then `superblock.1`, and `superblock` under
    /// another name, renamed once it is durable; then the directory is
    /// synced and the mark removed. So a crash leaves `dir` not formatted,
    /// or formatted with a whole copy of `state`, and a format that fails
    /// leaves the mark, so that the next open makes the files again.
    pub fn format(
        dir: Arc<dyn Dir>,
        state: &SuperblockState,
        store: StoreKind,
    ) -> Result<Superblock, LogError> {
        check_exposure(state)?;
        if Superblock::formatted(&*dir)? {
            return Err(refused(
                io::ErrorKind::AlreadyExists,
                "the superblock is already formatted".to_string(),
            ));
        }
        let len = file_len(dir.write_unit())?;
        // The mark first: a format whose sync of the directory fails leaves
        // it, and the next open makes the files again rather than take a
        // name the disk may never hold.
        mark(&*dir)?;
        // Left by a format or a make that a crash cut short. Not formatted,
        // `superblock.1` holds no whole copy.
        for name in [NEW_NAME, SUPERBLOCK_TWIN_NAME] {
            if dir.exists(name)? {
                dir.remove(name)?;
            }
        }
        let mut carried = vec![0u8; CARRIED_LEN];
        if state.read_only_fence != SuperblockReadOnlyFence::DEFAULT {
            state.read_only_fence.encode_into_carried(&mut carried);
        }
        let mut twin = dir.create(SUPERBLOCK_TWIN_NAME)?;
        twin.write_at(0, &encode(1, state, store, &carried, &[], len))?;
        twin.sync()?;
        let mut new = dir.create(NEW_NAME)?;
        new.write_at(0, &encode(2, state, store, &carried, &[], len))?;
        new.sync()?;
        drop(new);
        dir.rename(NEW_NAME, SUPERBLOCK_NAME)?;
        dir.sync()?;
        remove_if_there(&*dir, SUPERBLOCK_MARK_NAME)?;
        let first = dir.open(SUPERBLOCK_NAME)?;
        Ok(Superblock {
            inner: Box::new(Inner {
                dir,
                files: [Some(first), Some(twin)],
                fresh: [false, false],
                len,
                carried,
                area: Vec::new(),
                plan: None,
            }),
            generation: 2,
            state: *state,
            store,
            next_store: store,
            next_wire_versions: None,
            next_segment_secret: None,
            both_whole: true,
            trusted: true,
            damaged_copy: false,
            stopped: false,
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
        let len = file_len(dir.write_unit())?;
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
        let mut fresh = [found[0].fresh(len), found[1].fresh(len)];
        let first_missing = matches!(found[0], Found::Missing);
        let whole = found.map(|f| match f {
            Found::Whole(b) => Some(b),
            _ => None,
        });
        let marked = dir.exists(SUPERBLOCK_MARK_NAME)?;
        // The copy taken, the file it is in, and the other copy, if whole.
        let (t_copy, t_bytes, other) = match whole {
            [Some(a), Some(b)] if u64_at(&b, 8) > u64_at(&a, 8) => (1, b, Some(a)),
            [Some(a), b] => (0, a, b),
            [None, Some(b)] => (1, b, None),
            [None, None] => {
                if opening == Opening::Remake || first_missing {
                    drop(first);
                    drop(twin);
                    return Superblock::make(dir, len, marked);
                }
                return Err(corrupt("both copies of the superblock are damaged"));
            }
        };
        let held = decode(&t_bytes);
        let t = held.generation;
        // At generation 0 an open leaves any `superblock.1` alone even with
        // the mark, so a damaged twin left by a failed directory sync may have
        // a name only in the cache. Force the first write to make it anew and
        // sync the directory before writing over `superblock`.
        let mut twin = twin;
        if t == 0 {
            twin = None;
            fresh[1] = true;
        }
        // Whether the other copy holds all that a write of one copy leaves
        // in it as the copy taken holds it: every field relied on, the
        // store's byte, the group area and the carried bytes.
        let other_holds = other.as_ref().is_some_and(|b| {
            let o = decode(b);
            o.state.relied() == held.state.relied()
                && o.store == held.store
                && o.area == held.area
                && o.carried == held.carried
        });
        let mut sb = Superblock {
            inner: Box::new(Inner {
                dir,
                files: [first, twin],
                fresh,
                len,
                carried: held.carried,
                area: held.area,
                plan: None,
            }),
            generation: t,
            state: held.state,
            store: held.store,
            next_store: held.store,
            next_wire_versions: None,
            next_segment_secret: None,
            both_whole: false,
            trusted: t > 0,
            damaged_copy: other.is_none(),
            stopped: false,
        };
        if marked {
            sb.make_both(t_copy, &t_bytes)?;
            return Ok(sb);
        }
        let dir = Arc::clone(&sb.inner.dir);
        // Left by a making that a crash cut short, which took the mark with
        // it.
        if dir.exists(NEW_NAME)? {
            dir.remove(NEW_NAME)?;
        }
        // The copy taken's state written over the other, which lacks it.
        let next = t.checked_add(1).filter(|_| t > 0 && !other_holds);
        // Every write makes an empty file, the mark: a directory that
        // refuses one is found here, at the start.
        if next.is_some() {
            // The mark of the write over the other copy is that empty file.
            mark(&*dir).map_err(refuses_empty)?;
        } else {
            // The file made to find it is the one a making uses, which the
            // next open removes if a crash leaves it.
            dir.create(NEW_NAME).map_err(refuses_empty)?;
            dir.remove(NEW_NAME)?;
        }
        // With no mark, every name is on the disk and every copy synced
        // since the last crash; the syncs again make sure of the copy taken
        // before the other is written over.
        let mut steps = VecDeque::from([Step::SyncDir, Step::Sync(t_copy)]);
        if let Some(next) = next {
            sb.plan_copy(&mut steps, next, sb.copy_of(next, &sb.state, None, None));
            steps.push_back(Step::Unmark);
        }
        sb.inner.plan = Some(Plan {
            steps,
            generation: next.unwrap_or(t),
            state: sb.state,
            store: sb.store,
            area: None,
            carried: None,
        });
        while sb.inner.plan.is_some() {
            sb.write_step()?;
        }
        sb.both_whole = other_holds || next.is_some();
        Ok(sb)
    }

    /// The open with the mark: makes the file of the copy taken anew,
    /// holding `t_bytes` as read, then, above generation 0 and below the
    /// last, the other anew, holding the state taken at the next
    /// generation; then removes the mark. Every failure leaves the mark.
    fn make_both(&mut self, t_copy: usize, t_bytes: &[u8]) -> Result<(), LogError> {
        let dir = Arc::clone(&self.inner.dir);
        self.inner.files[t_copy] = Some(remake_file(&*dir, NAMES[t_copy], t_bytes, true)?);
        self.inner.fresh[t_copy] = t_bytes.len() != self.inner.len;
        if let Some(next) = self
            .generation
            .checked_add(1)
            .filter(|_| self.generation > 0)
        {
            let other = 1 - t_copy;
            let bytes = self.copy_of(next, &self.state, None, None);
            self.inner.files[other] = Some(remake_file(&*dir, NAMES[other], &bytes, true)?);
            self.inner.fresh[other] = false;
            self.generation = next;
            self.both_whole = true;
        }
        remove_if_there(&*dir, SUPERBLOCK_MARK_NAME)?;
        Ok(())
    }

    /// Makes the superblock at generation 0, in a file of `len` bytes: the
    /// mark first, unless it is there, then the file under another name,
    /// renamed once it is durable, the directory synced, and then the mark
    /// removed. The twin, which holds no whole copy, is left as it is: the
    /// first write makes it anew before writing over `superblock`.
    fn make(dir: Arc<dyn Dir>, len: usize, marked: bool) -> Result<Superblock, LogError> {
        // The mark first: a making whose sync of the directory fails leaves
        // it, and the next open makes the file again rather than take a
        // name the disk may never hold.
        if !marked {
            mark(&*dir).map_err(refuses_empty)?;
        }
        let carried = vec![0u8; CARRIED_LEN];
        let state = SuperblockState::default();
        let bytes = encode(0, &state, StoreKind::BatchFiles, &carried, &[], len);
        // A mark with no whole file beside it was left by a making refused
        // before this one: nothing of it was ever given out.
        let first = remake_file(&*dir, SUPERBLOCK_NAME, &bytes, false)?;
        remove_if_there(&*dir, SUPERBLOCK_MARK_NAME)?;
        Ok(Superblock {
            inner: Box::new(Inner {
                dir,
                files: [Some(first), None],
                fresh: [false, true],
                len,
                carried,
                area: Vec::new(),
                plan: None,
            }),
            generation: 0,
            state,
            store: StoreKind::BatchFiles,
            next_store: StoreKind::BatchFiles,
            next_wire_versions: None,
            next_segment_secret: None,
            both_whole: false,
            trusted: false,
            damaged_copy: true,
            stopped: false,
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
        &self.inner.area
    }

    /// Returns the persisted wire-protocol version bounds (`min_supported_ver`,
    /// `active_wire_ver`), defaulting to [`SuperblockWireVersions::DEFAULT`]
    /// (`(1, 1)`) when absent.
    pub fn wire_versions(&self) -> SuperblockWireVersions {
        SuperblockWireVersions::decode_from_carried(&self.inner.carried).unwrap_or_default()
    }

    /// Returns the explicitly persisted `ZRWV` wire-protocol version bounds
    /// stored in the superblock's carried area (`bytes 2048..2060`), or `None`
    /// when this superblock has not yet recorded a `ZRWV` entry (such as a
    /// newly formatted superblock or a pre-`0.4.1` directory).
    pub fn stored_wire_versions(&self) -> Option<SuperblockWireVersions> {
        SuperblockWireVersions::decode_from_carried(&self.inner.carried)
    }

    /// Stages updated wire-protocol version bounds for the next superblock
    /// write, which then writes both copies durably in turn.
    ///
    /// Fails with [`LogError::Io`] of kind [`io::ErrorKind::InvalidInput`] if
    /// `versions.min_supported_ver == 0`,
    /// `versions.active_wire_ver < versions.min_supported_ver`, or either
    /// bound moves backwards relative to the currently staged or persisted
    /// wire versions.
    pub fn set_wire_versions(&mut self, versions: SuperblockWireVersions) -> Result<(), LogError> {
        if SuperblockWireVersions::new(versions.min_supported_ver, versions.active_wire_ver)
            .is_none()
        {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid superblock wire versions: min_supported_ver={}, active_wire_ver={}",
                    versions.min_supported_ver, versions.active_wire_ver
                ),
            ));
        }
        let current = self
            .next_wire_versions
            .unwrap_or_else(|| self.wire_versions());
        if versions.min_supported_ver < current.min_supported_ver
            || versions.active_wire_ver < current.active_wire_ver
        {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                format!(
                    "superblock wire versions cannot move backwards from ({}, {}) to ({}, {})",
                    current.min_supported_ver,
                    current.active_wire_ver,
                    versions.min_supported_ver,
                    versions.active_wire_ver
                ),
            ));
        }
        self.next_wire_versions = Some(versions);
        Ok(())
    }

    /// Atomically persists `versions` alongside the current [`SuperblockState`]
    /// to both copies of the superblock, returning the new generation.
    pub fn write_wire_versions(
        &mut self,
        versions: SuperblockWireVersions,
    ) -> Result<u64, LogError> {
        self.set_wire_versions(versions)?;
        let state = self.state;
        self.write(&state)
    }

    /// The secret of the replica's log in segments that the copy taken
    /// records, or `None` where it records none: a superblock written by a
    /// build without the record, or made again (D602).
    pub fn segment_secret(&self) -> Option<LogSecret> {
        decode_segment_secret(&self.inner.carried)
    }

    /// Stages `secret` as the secret of the replica's log in segments for
    /// the next write, which then writes both copies durably in turn. The
    /// record is carried by every write after it, by builds without it too.
    pub fn set_segment_secret(&mut self, secret: LogSecret) {
        self.next_segment_secret = Some(secret);
    }

    /// Records `secret` as the secret of the replica's log in segments in a
    /// superblock that a start does not trust: one made again at generation
    /// 0, one no copy of which is whole, or none at all. It is made again at
    /// generation 0 holding the record, naming the store as
    /// [`StoreKind::Segments`], and what else the copy taken held, under the
    /// mark, as an open makes a new one: a start still does not trust it, so
    /// the replica still recovers from its peers, but it opens the log in
    /// segments under `secret`, and every write after it carries the record. What an open refuses is refused as
    /// by an open; a trusted superblock is refused with [`LogError::Io`] of
    /// kind [`io::ErrorKind::AlreadyExists`], and its secret goes in with
    /// [`Superblock::set_segment_secret`] and a write.
    pub fn record_untrusted_segment_secret(
        dir: Arc<dyn Dir>,
        secret: LogSecret,
    ) -> Result<(), LogError> {
        let sb = Superblock::remake(dir.clone())?;
        if sb.trusted() {
            return Err(refused(
                io::ErrorKind::AlreadyExists,
                "the superblock is trusted: a write records its secret".to_string(),
            ));
        }
        if sb.segment_secret() == Some(secret) && sb.store == StoreKind::Segments {
            return Ok(());
        }
        let mut carried = sb.inner.carried.clone();
        encode_segment_secret(secret, &mut carried);
        let bytes = encode(
            0,
            &sb.state,
            StoreKind::Segments,
            &carried,
            &sb.inner.area,
            sb.inner.len,
        );
        drop(sb);
        mark(&*dir).map_err(refuses_empty)?;
        drop(remake_file(&*dir, SUPERBLOCK_NAME, &bytes, true)?);
        remove_if_there(&*dir, SUPERBLOCK_MARK_NAME)?;
        Ok(())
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
    /// none, it writes the area held. Each copy is written whole, with zeros
    /// to the end of its file, the length of a file in the directory. A file
    /// of a copy that is missing, of another length, or `superblock.1` after
    /// an open at generation 0 — and every single-copy commit-only write when
    /// disk space permits — is made anew under another name
    /// (`superblock.new`), written, synced and renamed over its name, and then
    /// the directory is synced; two-copy writes and zero-room writes overwrite
    /// existing unit-sized copy files in place.
    ///
    /// The write makes the mark first, and removes it last, once its last
    /// sync has succeeded; neither change to the directory is synced, and
    /// the two copies of a write of both share one mark. A mark left, by a
    /// failure or by a process that stopped, makes the next open make both
    /// files anew, so that a copy the cache holds and the disk may not is
    /// made durable before it is given out (D516). A mark a crash brings
    /// back costs that open the same.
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
        if self.inner.plan.is_some() {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                "a write of the superblock is already begun".to_string(),
            ));
        }
        check_exposure(state)?;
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
        let fence_in_carried = SuperblockReadOnlyFence::decode_from_carried(&self.inner.carried);
        let need_fence_carried = match fence_in_carried {
            Some(existing) => existing != state.read_only_fence,
            None => state.read_only_fence != SuperblockReadOnlyFence::DEFAULT,
        };
        let next_carried = (self.next_wire_versions.is_some()
            || self.next_segment_secret.is_some()
            || need_fence_carried)
            .then(|| {
                let mut c = self.inner.carried.clone();
                if let Some(wv) = self.next_wire_versions {
                    wv.encode_into_carried(&mut c);
                }
                if let Some(secret) = self.next_segment_secret {
                    encode_segment_secret(secret, &mut c);
                }
                if need_fence_carried {
                    state.read_only_fence.encode_into_carried(&mut c);
                }
                c
            });
        let carried_changed = next_carried
            .as_deref()
            .is_some_and(|c| c != self.inner.carried.as_slice());
        let one = self.both_whole
            && area.is_none()
            && !carried_changed
            && !state.recovering
            && self.next_store == self.store
            && state.relied() == self.state.relied();
        let last = self
            .generation
            .checked_add(if one { 1 } else { 2 })
            .ok_or_else(|| corrupt("the superblock is at its last generation"))?;
        // The two copies of a write of both share one mark.
        let mut steps = VecDeque::from([Step::Mark]);
        let out_of_place_one = one
            && self
                .inner
                .dir
                .free_bytes()
                .is_none_or(|b| b >= self.inner.len as u64);
        for generation in self.generation + 1..=last {
            let bytes = self.copy_of(generation, state, area, next_carried.as_deref());
            if out_of_place_one {
                self.plan_copy_new(&mut steps, generation, bytes);
            } else {
                self.plan_copy(&mut steps, generation, bytes);
            }
        }
        steps.push_back(Step::Unmark);
        self.inner.plan = Some(Plan {
            steps,
            generation: last,
            state: *state,
            store: self.next_store,
            area: area.map(<[u8]>::to_vec),
            carried: next_carried,
        });
        Ok(())
    }

    /// Makes the next call of the write begun: one write, sync, creation,
    /// removal, rename or directory sync. Returns the generation written once the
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
        let Some(step) = self.inner.plan.as_mut().and_then(|p| p.steps.pop_front()) else {
            return Err(refused(
                io::ErrorKind::InvalidInput,
                "no write of the superblock is begun".to_string(),
            ));
        };
        if let Err(e) = self.call(step) {
            self.stopped = true;
            self.inner.plan = None;
            return Err(LogError::Io(e));
        }
        match self.inner.plan.take_if(|p| p.steps.is_empty()) {
            Some(done) => {
                self.generation = done.generation;
                self.state = done.state;
                self.store = done.store;
                if let Some(area) = done.area {
                    self.inner.area = area;
                }
                if let Some(carried) = done.carried {
                    self.inner.carried = carried;
                }
                self.next_wire_versions = None;
                self.next_segment_secret = None;
                self.both_whole = true;
                Ok(Some(done.generation))
            }
            None => Ok(None),
        }
    }

    /// The bytes of the copy of `state` at `generation`, with the store's
    /// byte of the next write, `carried` or the carried area held, and `area`
    /// or the group area held.
    fn copy_of(
        &self,
        generation: u64,
        state: &SuperblockState,
        area: Option<&[u8]>,
        carried: Option<&[u8]>,
    ) -> Vec<u8> {
        encode(
            generation,
            state,
            self.next_store,
            carried.unwrap_or(&self.inner.carried),
            area.unwrap_or(&self.inner.area),
            self.inner.len,
        )
    }

    /// Adds the steps that write `bytes` to a fresh temporary file
    /// (`superblock.new`), sync it, rename it over the copy of `generation`,
    /// and sync the directory, so a lost write combined with a crash tear
    /// never overwrites the sole up-to-date copy in place.
    fn plan_copy_new(&self, steps: &mut VecDeque<Step>, generation: u64, bytes: Vec<u8>) {
        let copy = (generation % 2) as usize;
        steps.push_back(Step::CreateNew(copy));
        steps.push_back(Step::Write(copy, bytes));
        steps.push_back(Step::Sync(copy));
        steps.push_back(Step::Rename(copy));
        steps.push_back(Step::SyncDir);
    }

    /// Adds the steps that write `bytes`, the file of the copy of
    /// `generation`. A file that is missing, not of the directory's length,
    /// or `superblock.1` after an open at generation 0 is made anew via
    /// `superblock.new`, synced, renamed over its name, and the directory
    /// synced. Any other is written in place and synced.
    fn plan_copy(&self, steps: &mut VecDeque<Step>, generation: u64, bytes: Vec<u8>) {
        let copy = (generation % 2) as usize;
        if self.inner.fresh[copy] {
            self.plan_copy_new(steps, generation, bytes);
        } else {
            steps.push_back(Step::Write(copy, bytes));
            steps.push_back(Step::Sync(copy));
        }
    }

    fn call(&mut self, step: Step) -> io::Result<()> {
        match step {
            Step::Mark => mark(&*self.inner.dir),
            Step::Unmark => remove_if_there(&*self.inner.dir, SUPERBLOCK_MARK_NAME),
            Step::CreateNew(copy) => {
                // The file as it was is left until the rename: a write that
                // stops before it never reaches a block of it.
                self.inner.files[copy] = Some(self.inner.dir.create(NEW_NAME)?);
                Ok(())
            }
            Step::Write(copy, bytes) => self.file(copy)?.write_at(0, &bytes),
            Step::Sync(copy) => self.file(copy)?.sync(),
            Step::Rename(copy) => {
                self.inner.dir.rename(NEW_NAME, NAMES[copy])?;
                self.inner.fresh[copy] = false;
                Ok(())
            }
            Step::SyncDir => self.inner.dir.sync(),
        }
    }

    fn file(&mut self, copy: usize) -> io::Result<&mut (dyn File + 'static)> {
        self.inner.files[copy]
            .as_deref_mut()
            .ok_or_else(|| io::Error::other(format!("the file {} is not open", NAMES[copy])))
    }
}

/// Read-only inspection status of one superblock copy file (`superblock` or
/// `superblock.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyStatus {
    /// No file exists for this slot.
    Missing,
    /// A valid format-4 copy understood by this build.
    Whole {
        /// Generation number (even in `superblock`, odd in `superblock.1`).
        generation: u64,
        /// Decoded state.
        state: SuperblockState,
        /// Log store kind recorded in the copy.
        store: StoreKind,
        /// Group area length in bytes.
        area_len: usize,
        /// Total file size in bytes.
        file_len: u64,
    },
    /// Present file that fails length, magic, parity, or CRC checks.
    Damaged {
        /// File length in bytes.
        len: u64,
        /// Reason the copy failed validation.
        detail: String,
    },
    /// File written in legacy format 1, 2, or 3.
    OldFormat(u8),
    /// Intact copy written by a newer format version.
    LaterVersion(u8),
    /// Intact format-4 copy containing a field or byte not understood by this build.
    Unsupported(String),
}

/// Summary produced by [`verify_superblock`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SuperblockReport {
    /// Status of `[superblock, superblock.1]`.
    pub copies: [CopyStatus; 2],
    /// Selected active whole copy (highest generation), if at least one is whole:
    /// `(slot_index, generation, state, store)`.
    pub active: Option<(usize, u64, SuperblockState, StoreKind)>,
    /// Whether `superblock.unsynced` is present.
    pub mark_present: bool,
    /// Whether `superblock.new` is present.
    pub temp_present: bool,
    /// Findings detected; empty means both superblock copies are intact and consistent.
    pub findings: Vec<crate::verify::WalFinding>,
}

impl SuperblockReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Diagnoses why a present file yielded [`Found::NoCopy`] without modifying it.
fn describe_damage(dir: &dyn Dir, copy: usize, len: u64) -> io::Result<String> {
    if !LENGTHS.contains(&len) {
        return Ok(format!(
            "unexpected length {len} bytes (expected one of {LENGTHS:?})"
        ));
    }
    let file = dir.open(NAMES[copy])?;
    let mut b = vec![0u8; len as usize];
    read_exact(&*file, 0, &mut b)?;
    if b[..7] != PREFIX || b[7] != VERSION {
        return Ok("invalid superblock magic or version".to_string());
    }
    let stored = u32_at(&b, CRC_AT);
    let found = checksum(&b);
    if stored != found {
        return Ok(format!(
            "superblock checksum mismatch (expected {stored:08x}, found {found:08x})"
        ));
    }
    let generation = u64_at(&b, 8);
    if generation % 2 != copy as u64 {
        return Ok(format!(
            "generation {generation} has wrong parity for {}",
            NAMES[copy]
        ));
    }
    Ok("damaged superblock copy".to_string())
}

/// Verifies the two-file format-4 superblock in `dir` strictly read-only.
///
/// Distinguishes single-copy damage (where the surviving copy is still named)
/// from both-copy damage, checks legacy/future versions and unsupported bytes,
/// checks relied-on field agreement across copies, and flags leftover
/// `superblock.unsynced` or `superblock.new` files.
pub fn verify_superblock(dir: &dyn Dir) -> io::Result<SuperblockReport> {
    use crate::verify::WalFinding;

    let (_, f0) = read(dir, 0)?;
    let (_, f1) = read(dir, 1)?;
    let found = [f0, f1];
    let mark_present = dir.exists(SUPERBLOCK_MARK_NAME)?;
    let temp_present = dir.exists(NEW_NAME)?;
    let mut findings = Vec::new();
    let mut decoded: [Option<Taken>; 2] = [None, None];
    let mut statuses = Vec::with_capacity(2);

    for (copy, f) in found.iter().enumerate() {
        let name = NAMES[copy];
        let status = match f {
            Found::Missing => CopyStatus::Missing,
            Found::Old(v) => {
                let msg = refusal(f, copy, true)
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| format!("superblock is of unsupported format {v}"));
                findings.push(WalFinding::new(name, 0, msg));
                CopyStatus::OldFormat(*v)
            }
            Found::Later(v) => {
                let msg = refusal(f, copy, true)
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| format!("superblock copy is of newer version {v}"));
                findings.push(WalFinding::new(name, 0, msg));
                CopyStatus::LaterVersion(*v)
            }
            Found::NoCopy { len } => {
                let detail = describe_damage(dir, copy, *len)?;
                CopyStatus::Damaged { len: *len, detail }
            }
            Found::Whole(b) => {
                if let Some(why) = not_understood(b, true) {
                    findings.push(WalFinding::new(
                        name,
                        0,
                        format!(
                            "copy at generation {} holds fields not understood: {why}",
                            u64_at(b, 8)
                        ),
                    ));
                    CopyStatus::Unsupported(why)
                } else {
                    let t = decode(b);
                    let status = CopyStatus::Whole {
                        generation: t.generation,
                        state: t.state,
                        store: t.store,
                        area_len: t.area.len(),
                        file_len: b.len() as u64,
                    };
                    decoded[copy] = Some(t);
                    status
                }
            }
        };
        statuses.push(status);
    }
    let copies: [CopyStatus; 2] = statuses
        .try_into()
        .expect("exactly two superblock copies are inspected");

    if mark_present {
        findings.push(WalFinding::new(
            SUPERBLOCK_MARK_NAME,
            0,
            "unsynced superblock write mark is present",
        ));
    }
    if temp_present {
        findings.push(WalFinding::new(
            NEW_NAME,
            0,
            "leftover temporary superblock file is present",
        ));
    }

    let active = match (&decoded[0], &decoded[1]) {
        (Some(a), Some(b)) => {
            let (slot, chosen, other) = if b.generation > a.generation {
                (1, b, a)
            } else {
                (0, a, b)
            };
            if other.state.relied() != chosen.state.relied()
                || other.store != chosen.store
                || other.area != chosen.area
                || other.carried != chosen.carried
            {
                findings.push(WalFinding::new(
                    NAMES[1 - slot],
                    0,
                    format!(
                        "superblock copies disagree on relied-on fields ({} at generation {}, {} at generation {})",
                        NAMES[slot], chosen.generation, NAMES[1 - slot], other.generation
                    ),
                ));
            }
            Some((slot, chosen.generation, chosen.state, chosen.store))
        }
        (Some(a), None) => {
            if let CopyStatus::Damaged { detail, .. } = &copies[1] {
                findings.push(WalFinding::new(
                    SUPERBLOCK_TWIN_NAME,
                    0,
                    format!(
                        "single superblock copy damaged ({SUPERBLOCK_TWIN_NAME}: {detail}); \
                         {SUPERBLOCK_NAME} is intact at generation {}",
                        a.generation
                    ),
                ));
            } else if a.generation > 0 && matches!(copies[1], CopyStatus::Missing) {
                findings.push(WalFinding::new(
                    SUPERBLOCK_TWIN_NAME,
                    0,
                    format!(
                        "single superblock copy missing ({SUPERBLOCK_TWIN_NAME}); \
                         {SUPERBLOCK_NAME} is intact at generation {}",
                        a.generation
                    ),
                ));
            }
            Some((0, a.generation, a.state, a.store))
        }
        (None, Some(b)) => {
            if let CopyStatus::Damaged { detail, .. } = &copies[0] {
                findings.push(WalFinding::new(
                    SUPERBLOCK_NAME,
                    0,
                    format!(
                        "single superblock copy damaged ({SUPERBLOCK_NAME}: {detail}); \
                         {SUPERBLOCK_TWIN_NAME} is intact at generation {}",
                        b.generation
                    ),
                ));
            } else if matches!(copies[0], CopyStatus::Missing) {
                findings.push(WalFinding::new(
                    SUPERBLOCK_NAME,
                    0,
                    format!(
                        "single superblock copy missing ({SUPERBLOCK_NAME}); \
                         {SUPERBLOCK_TWIN_NAME} is intact at generation {}",
                        b.generation
                    ),
                ));
            }
            Some((1, b.generation, b.state, b.store))
        }
        (None, None) => {
            match (&copies[0], &copies[1]) {
                (CopyStatus::Missing, CopyStatus::Missing) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_NAME,
                        0,
                        "both copies of the superblock (superblock and superblock.1) are missing",
                    ));
                }
                (
                    CopyStatus::Damaged { detail: d0, .. },
                    CopyStatus::Damaged { detail: d1, .. },
                ) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_NAME,
                        0,
                        format!(
                            "both copies of the superblock (superblock and superblock.1) are \
                             damaged (superblock: {d0}; superblock.1: {d1})"
                        ),
                    ));
                }
                (CopyStatus::Damaged { detail, .. }, CopyStatus::Missing) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_NAME,
                        0,
                        format!(
                            "no intact superblock copy: superblock is damaged ({detail}) and \
                             superblock.1 is missing"
                        ),
                    ));
                }
                (CopyStatus::Missing, CopyStatus::Damaged { detail, .. }) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_TWIN_NAME,
                        0,
                        format!(
                            "no intact superblock copy: superblock is missing and \
                             superblock.1 is damaged ({detail})"
                        ),
                    ));
                }
                (CopyStatus::Damaged { detail, .. }, _) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_NAME,
                        0,
                        format!("superblock is damaged ({detail})"),
                    ));
                }
                (_, CopyStatus::Damaged { detail, .. }) => {
                    findings.push(WalFinding::new(
                        SUPERBLOCK_TWIN_NAME,
                        0,
                        format!("superblock.1 is damaged ({detail})"),
                    ));
                }
                _ => {}
            }
            None
        }
    };

    if let Some((slot, 0, _, _)) = active {
        findings.push(WalFinding::new(
            NAMES[slot],
            0,
            "superblock is at generation 0 (untrusted)",
        ));
    }

    Ok(SuperblockReport {
        copies,
        active,
        mark_present,
        temp_present,
        findings,
    })
}

/// Rewrites and reseals both files of a restored replica's format-4 superblock
/// with `recovering = true`.
///
/// Keeps `cluster_id`, `partition`, store kind, carried bytes, and group area,
/// clears `view` and `voted_view` to `0`, sets `base` and `commit_lsn` to
/// `base_override` (or the existing `base` and `base_chain_hash`), writes both
/// `superblock` and `superblock.1` durably in turn, and syncs `dir`.
///
/// A restored group replica therefore starts in recovery mode and cannot vote
/// with a log older than what it previously acknowledged.
pub fn mark_superblock_recovering(
    dir: Arc<dyn Dir>,
    base_override: Option<(Lsn, u64)>,
) -> Result<SuperblockState, LogError> {
    if !Superblock::formatted(&*dir)? {
        return Err(corrupt("cannot mark unformatted superblock as recovering"));
    }
    let mut sb = Superblock::open_with_area(Arc::clone(&dir))?;
    let prev = *sb.state();
    let (base, base_chain_hash) = base_override.unwrap_or((prev.base, prev.base_chain_hash));
    let next = SuperblockState {
        cluster_id: prev.cluster_id,
        partition: prev.partition,
        view: 0,
        voted_view: 0,
        commit_lsn: base,
        commit_chain_hash: base_chain_hash,
        base,
        base_chain_hash,
        recovering: true,
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: prev.read_only_fence,
    };
    sb.write(&next)?;
    dir.sync()?;
    Ok(next)
}

/// Reads the persisted [`SuperblockWireVersions`] from the highest-generation
/// intact superblock copy in `dir` without modifying any files.
///
/// Returns `Ok(None)` when no intact copy is present, and
/// `Ok(Some(SuperblockWireVersions::DEFAULT))` when an intact copy predates
/// wire-version metadata.
pub fn read_superblock_wire_versions(dir: &dyn Dir) -> io::Result<Option<SuperblockWireVersions>> {
    let (_, f0) = read(dir, 0)?;
    let (_, f1) = read(dir, 1)?;
    let chosen = match (f0, f1) {
        (Found::Whole(a), Found::Whole(b)) if u64_at(&b, 8) > u64_at(&a, 8) => Some(b),
        (Found::Whole(a), _) => Some(a),
        (_, Found::Whole(b)) => Some(b),
        _ => None,
    };
    Ok(chosen.map(|b| {
        SuperblockWireVersions::decode_from_carried(&b[CARRIED_AT..CRC_AT]).unwrap_or_default()
    }))
}

/// Reads the secret of the replica's log in segments from the
/// highest-generation whole copy of the superblock in `dir`, without
/// changing any file. `Ok(None)` when no copy is whole or the copy taken
/// records no secret (D602).
pub fn read_superblock_segment_secret(dir: &dyn Dir) -> io::Result<Option<LogSecret>> {
    let (_, f0) = read(dir, 0)?;
    let (_, f1) = read(dir, 1)?;
    let chosen = match (f0, f1) {
        (Found::Whole(a), Found::Whole(b)) if u64_at(&b, 8) > u64_at(&a, 8) => Some(b),
        (Found::Whole(a), _) => Some(a),
        (_, Found::Whole(b)) => Some(b),
        _ => None,
    };
    Ok(chosen.and_then(|b| decode_segment_secret(&b[CARRIED_AT..CRC_AT])))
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
            exposed: true,
            q_rec: 3,
            incarnation: 5,
            incarnation_at: 1_700_000_123_456,
            read_only_fence: SuperblockReadOnlyFence::DEFAULT,
        };
        // The carried area set, and a group area of the greatest length.
        let carried: Vec<u8> = (0..CARRIED_LEN).map(|i| i as u8 ^ 0x5a).collect();
        let area: Vec<u8> = (0..GROUP_AREA_MAX).map(|i| (i * 7) as u8).collect();
        let mut b = encode(5, &state, StoreKind::Segments, &carried, &area, COPY);
        assert_eq!(checksum(&b), u32_at(&b, CRC_AT));
        for bit in 0..COPY * 8 {
            b[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(checksum(&b), u32_at(&b, CRC_AT), "bit {bit}");
            b[bit / 8] ^= 1 << (bit % 8);
        }
    }

    #[test]
    fn exposed_and_q_rec_round_trip_and_reject_mismatches() {
        let carried = vec![0u8; CARRIED_LEN];
        for (exposed, q_rec) in [(false, 0), (true, 2), (true, 3), (true, 15)] {
            let state = SuperblockState {
                cluster_id: 42,
                partition: 1,
                view: 3,
                voted_view: 4,
                commit_lsn: Lsn(10),
                commit_chain_hash: 0x1234,
                base: Lsn(0),
                base_chain_hash: 0,
                recovering: false,
                exposed,
                q_rec,
                incarnation: 0,
                incarnation_at: 0,
                read_only_fence: SuperblockReadOnlyFence::DEFAULT,
            };
            assert!(check_exposure(&state).is_ok());
            let b = encode(2, &state, StoreKind::BatchFiles, &carried, &[], COPY);
            assert_eq!(b[29], u8::from(exposed) << 1);
            assert_eq!(b[30], q_rec);
            assert_eq!(b[31], 0);
            assert_eq!(not_understood(&b, false), None);
            let decoded = decode(&b);
            assert_eq!(decoded.state, state);
        }

        for bad in [
            SuperblockState {
                exposed: true,
                q_rec: 0,
                ..SuperblockState::default()
            },
            SuperblockState {
                exposed: false,
                q_rec: 2,
                ..SuperblockState::default()
            },
        ] {
            assert!(check_exposure(&bad).is_err());
            let b = encode(2, &bad, StoreKind::BatchFiles, &carried, &[], COPY);
            assert!(not_understood(&b, false).is_some());
        }

        // Valid (incarnation, incarnation_at) pairs round-trip; incarnation == 0
        // with non-zero incarnation_at is rejected on both read and write.
        for (incarnation, incarnation_at) in [(0, 0), (1, 0), (1, 1_700_000_000_000), (u32::MAX, 9)]
        {
            let state = SuperblockState {
                cluster_id: 42,
                partition: 1,
                view: 3,
                voted_view: 4,
                commit_lsn: Lsn(10),
                commit_chain_hash: 0x1234,
                base: Lsn(0),
                base_chain_hash: 0,
                recovering: false,
                exposed: false,
                q_rec: 0,
                incarnation,
                incarnation_at,
                read_only_fence: SuperblockReadOnlyFence::DEFAULT,
            };
            assert!(check_exposure(&state).is_ok());
            let b = encode(2, &state, StoreKind::BatchFiles, &carried, &[], COPY);
            assert_eq!(u32_at(&b, INCARNATION_AT), incarnation);
            assert_eq!(u64_at(&b, INCARNATION_TIME_AT), incarnation_at);
            assert_eq!(not_understood(&b, false), None);
            assert_eq!(decode(&b).state, state);
        }
        let bad_inc = SuperblockState {
            incarnation: 0,
            incarnation_at: 1,
            ..SuperblockState::default()
        };
        assert!(check_exposure(&bad_inc).is_err());
        let with_time = encode(2, &bad_inc, StoreKind::BatchFiles, &carried, &[], COPY);
        assert!(not_understood(&with_time, false).is_some());
        let mut with_understood = encode(
            2,
            &SuperblockState::default(),
            StoreKind::BatchFiles,
            &carried,
            &[],
            COPY,
        );
        with_understood[UNDERSTOOD_AT] = 1;
        assert!(not_understood(&with_understood, false).is_some());
    }

    #[test]
    fn wire_versions_default_and_persist_atomically_across_reopen() {
        let disk = zr_io::SimDisk::new(7, zr_io::SimClock::new(0));
        let mut sb = Superblock::format(
            disk.dir("sb"),
            &SuperblockState {
                cluster_id: 11,
                partition: 0,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            },
            StoreKind::BatchFiles,
        )
        .unwrap();
        assert_eq!(sb.wire_versions(), SuperblockWireVersions::DEFAULT);
        assert_eq!(
            read_superblock_wire_versions(&*disk.dir("sb")).unwrap(),
            Some(SuperblockWireVersions::DEFAULT)
        );
        // Invalid bounds are rejected before touching disk.
        assert!(
            sb.set_wire_versions(SuperblockWireVersions {
                min_supported_ver: 0,
                active_wire_ver: 1,
            })
            .is_err()
        );
        assert!(
            sb.set_wire_versions(SuperblockWireVersions {
                min_supported_ver: 3,
                active_wire_ver: 2,
            })
            .is_err()
        );

        let v2 = SuperblockWireVersions::new(1, 2).unwrap();
        let gen_after = sb.write_wire_versions(v2).unwrap();
        assert_eq!(gen_after, 4);
        assert_eq!(sb.wire_versions(), v2);
        drop(sb);

        let mut reopened = Superblock::open(disk.dir("sb")).unwrap();
        assert_eq!(reopened.wire_versions(), v2);
        // Ordinary state write keeps wire versions intact.
        reopened
            .write(&SuperblockState {
                cluster_id: 11,
                partition: 0,
                view: 2,
                voted_view: 2,
                ..SuperblockState::default()
            })
            .unwrap();
        assert_eq!(reopened.wire_versions(), v2);
        assert_eq!(
            read_superblock_wire_versions(&*disk.dir("sb")).unwrap(),
            Some(v2)
        );

        // Downgrading either bound relative to persisted or staged versions is refused.
        let v_min2_act3 = SuperblockWireVersions::new(2, 3).unwrap();
        reopened.set_wire_versions(v_min2_act3).unwrap();
        assert!(
            reopened
                .set_wire_versions(SuperblockWireVersions::new(1, 3).unwrap())
                .is_err()
        );
        assert!(
            reopened
                .set_wire_versions(SuperblockWireVersions::new(2, 2).unwrap())
                .is_err()
        );
        assert_eq!(reopened.write_wire_versions(v_min2_act3).unwrap(), 8);
        assert!(
            reopened
                .write_wire_versions(SuperblockWireVersions::new(1, 3).unwrap())
                .is_err()
        );
        assert!(
            reopened
                .write_wire_versions(SuperblockWireVersions::new(2, 2).unwrap())
                .is_err()
        );
        assert_eq!(reopened.wire_versions(), v_min2_act3);
    }

    #[test]
    fn a_secret_recorded_in_a_superblock_made_again_leaves_it_untrusted_and_is_carried_on() {
        let disk = zr_io::SimDisk::new(9, zr_io::SimClock::new(0));
        let secret = LogSecret::new(0x0dd5_ec2e_7000_0001);
        // None at all, and one no copy of which is whole.
        let state = SuperblockState {
            cluster_id: 11,
            partition: 3,
            view: 1,
            voted_view: 1,
            ..SuperblockState::default()
        };
        Superblock::format(disk.dir("damaged"), &state, StoreKind::Segments).unwrap();
        for name in NAMES {
            let mut file = disk.dir("damaged").open(name).unwrap();
            file.write_at(100, &[0xff; 8]).unwrap();
            file.sync().unwrap();
        }
        for dir in ["none", "damaged"] {
            Superblock::record_untrusted_segment_secret(disk.dir(dir), secret).unwrap();
            assert!(!disk.dir(dir).exists(SUPERBLOCK_MARK_NAME).unwrap());
            let mut sb = Superblock::open(disk.dir(dir)).unwrap();
            assert!(!sb.trusted(), "{dir}");
            assert_eq!(sb.generation(), 0, "{dir}");
            assert_eq!(*sb.state(), SuperblockState::default(), "{dir}");
            assert_eq!(sb.store(), StoreKind::Segments, "{dir}");
            assert!(sb.segment_secret() == Some(secret), "{dir}");
            // Recording it again changes nothing; the next write carries it.
            Superblock::record_untrusted_segment_secret(disk.dir(dir), secret).unwrap();
            sb.write(&state).unwrap();
            drop(sb);
            let sb = Superblock::open(disk.dir(dir)).unwrap();
            assert!(sb.trusted());
            assert!(sb.segment_secret() == Some(secret), "{dir}");
            drop(sb);
            // A superblock a start trusts is refused.
            assert!(matches!(
                Superblock::record_untrusted_segment_secret(disk.dir(dir), secret),
                Err(LogError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
            ));
        }
    }

    #[test]
    fn the_carried_records_lie_where_the_format_says_and_do_not_overlap() {
        let disk = zr_io::SimDisk::new(10, zr_io::SimClock::new(0));
        let state = SuperblockState {
            cluster_id: 11,
            partition: 3,
            view: 1,
            voted_view: 1,
            ..SuperblockState::default()
        };
        Superblock::format(disk.dir("sb"), &state, StoreKind::Segments).unwrap();
        // Every record the code writes, and a group area, the longest.
        let mut sb = Superblock::open_with_area(disk.dir("sb")).unwrap();
        let secret = LogSecret::new(0x1234_5678_9abc_def0);
        sb.set_segment_secret(secret);
        let versions = SuperblockWireVersions::new(1, 2).unwrap();
        sb.write_wire_versions(versions).unwrap();
        let fence = SuperblockReadOnlyFence::new(5, true);
        let fenced_state = SuperblockState {
            read_only_fence: fence,
            ..state
        };
        let area = vec![0x5a; GROUP_AREA_MAX];
        sb.begin_write(&fenced_state, Some(&area)).unwrap();
        while sb.write_step().unwrap().is_none() {}
        drop(sb);
        for name in NAMES {
            let b = disk.read_file("sb", name).unwrap();
            // The fixed fields end at 96; zero to the carried area.
            assert!(b[96..2048].iter().all(|&x| x == 0), "{name}: 96..2048");
            assert_eq!(
                SuperblockWireVersions::decode_from_carried(&b[2048..2060]),
                Some(versions),
                "{name}"
            );
            assert!(b[2060..2192].iter().all(|&x| x == 0), "{name}: 2060..2192");
            assert!(
                decode_segment_secret(&b[CARRIED_AT..CRC_AT]) == Some(secret),
                "{name}"
            );
            assert_eq!(&b[2192..2196], b"ZRSS", "{name}");
            // The place of the give-up record (2208..2352) holds zeros.
            assert!(b[2208..2352].iter().all(|&x| x == 0), "{name}: 2208..2352");
            assert_eq!(&b[2352..2356], b"ZRRF", "{name}");
            assert_eq!(
                SuperblockReadOnlyFence::decode_from_carried(&b[CARRIED_AT..CRC_AT]),
                Some(fence),
                "{name}"
            );
            assert!(
                b[2376..CRC_AT].iter().all(|&x| x == 0),
                "{name}: 2376..4092"
            );
            assert!(
                b[AREA_AT..AREA_AT + area.len()] == area[..],
                "{name}: the area"
            );
        }
    }

    #[test]
    fn the_carried_records_and_the_give_up_record_survive_together_in_one_copy() {
        let disk = zr_io::SimDisk::new(10, zr_io::SimClock::new(0));
        let state = SuperblockState {
            cluster_id: 19,
            partition: 2,
            view: 3,
            voted_view: 3,
            ..SuperblockState::default()
        };
        Superblock::format(disk.dir("sb"), &state, StoreKind::Segments).unwrap();
        let mut sb = Superblock::open_with_area(disk.dir("sb")).unwrap();
        let secret = LogSecret::new(0x0123_4567_89ab_cdef);
        sb.set_segment_secret(secret);
        let versions = SuperblockWireVersions::new(1, 2).unwrap();
        sb.write_wire_versions(versions).unwrap();
        let fence = SuperblockReadOnlyFence::new(7, true);
        let fenced_state = SuperblockState {
            read_only_fence: fence,
            ..state
        };
        let area = vec![0xa5; 512];
        sb.begin_write(&fenced_state, Some(&area)).unwrap();
        while sb.write_step().unwrap().is_none() {}
        drop(sb);

        // Build a synthetic give-up record at 2208..2352 (144 bytes) per FORMATS.md:
        // behind-view (u64), damage-view (u64), count=15 (u8), flags=1 (u8), 6 zero bytes,
        // and fifteen non-zero damaged file ids (15 * u64 = 120 bytes).
        let mut give_up = [0u8; 144];
        give_up[0..8].copy_from_slice(&11u64.to_le_bytes());
        give_up[8..16].copy_from_slice(&13u64.to_le_bytes());
        give_up[16] = 15;
        give_up[17] = 1;
        for i in 0..15usize {
            let file_id = 0x9000_0000_0000_0001u64 + i as u64;
            give_up[24 + i * 8..24 + (i + 1) * 8].copy_from_slice(&file_id.to_le_bytes());
        }

        // Write the give-up record into both copies alongside ZRWV (2048..2060),
        // ZRSS (2192..2208), and ZRRF (2352..2376), recomputing each copy's CRC-32C.
        for name in NAMES {
            let mut b = disk.read_file("sb", name).unwrap();
            b[2208..2352].copy_from_slice(&give_up);
            let crc = checksum(&b);
            b[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
            let mut file = disk.dir("sb").open(name).unwrap();
            file.write_at(0, &b).unwrap();
            file.sync().unwrap();
        }

        // Reopen, verify every carried record reads back intact, advance the
        // superblock pair with another write, and confirm all four non-overlapping
        // carried records survive unchanged in both copies.
        let mut reopened = Superblock::open_with_area(disk.dir("sb")).unwrap();
        assert_eq!(reopened.wire_versions(), versions);
        assert_eq!(reopened.segment_secret(), Some(secret));
        assert_eq!(reopened.state().read_only_fence, fence);
        assert_eq!(reopened.area(), &area[..]);

        let next_state = SuperblockState {
            view: 4,
            voted_view: 4,
            commit_lsn: Lsn(9),
            commit_chain_hash: 42,
            ..fenced_state
        };
        reopened.begin_write(&next_state, Some(&area)).unwrap();
        while reopened.write_step().unwrap().is_none() {}
        drop(reopened);

        for name in NAMES {
            let b = disk.read_file("sb", name).unwrap();
            assert_eq!(
                SuperblockWireVersions::decode_from_carried(&b[2048..2060]),
                Some(versions),
                "{name}: ZRWV at 2048..2060"
            );
            assert!(b[2060..2192].iter().all(|&x| x == 0), "{name}: 2060..2192");
            assert_eq!(
                decode_segment_secret(&b[CARRIED_AT..CRC_AT]),
                Some(secret),
                "{name}: ZRSS at 2192..2208"
            );
            assert_eq!(
                &b[2208..2352],
                &give_up[..],
                "{name}: give-up at 2208..2352"
            );
            assert_eq!(
                SuperblockReadOnlyFence::decode_from_carried(&b[CARRIED_AT..CRC_AT]),
                Some(fence),
                "{name}: ZRRF at 2352..2376"
            );
            assert!(
                b[2376..CRC_AT].iter().all(|&x| x == 0),
                "{name}: 2376..4092"
            );
        }
    }

    #[test]
    fn the_secret_of_a_log_in_segments_is_recorded_once_and_carried_by_every_write_after() {
        let disk = zr_io::SimDisk::new(8, zr_io::SimClock::new(0));
        let state = SuperblockState {
            cluster_id: 11,
            partition: 3,
            view: 1,
            voted_view: 1,
            ..SuperblockState::default()
        };
        let mut sb = Superblock::format(disk.dir("sb"), &state, StoreKind::Segments).unwrap();
        // A superblock formatted as before records none.
        assert!(sb.segment_secret().is_none());
        assert!(
            read_superblock_segment_secret(&*disk.dir("sb"))
                .unwrap()
                .is_none()
        );

        let secret = LogSecret::new(0x5ec2_e7a1_1d0f_9b43);
        sb.set_segment_secret(secret);
        // Staged, not yet written.
        assert!(sb.segment_secret().is_none());
        assert_eq!(sb.write(&state).unwrap(), 4);
        assert!(sb.segment_secret() == Some(secret));
        // With wire versions written after it, and a write of the commit
        // point alone, the record stays.
        let v2 = SuperblockWireVersions::new(1, 2).unwrap();
        sb.write_wire_versions(v2).unwrap();
        let committed = SuperblockState {
            commit_lsn: Lsn(7),
            commit_chain_hash: 9,
            ..state
        };
        sb.write(&committed).unwrap();
        drop(sb);

        let reopened = Superblock::open(disk.dir("sb")).unwrap();
        assert!(reopened.segment_secret() == Some(secret));
        assert_eq!(reopened.wire_versions(), v2);
        assert!(read_superblock_segment_secret(&*disk.dir("sb")).unwrap() == Some(secret));
        // Neither copy whole: nothing is read.
        drop(reopened);
        for name in NAMES {
            let mut file = disk.dir("sb").open(name).unwrap();
            file.write_at(100, &[0xff; 8]).unwrap();
            file.sync().unwrap();
        }
        assert!(
            read_superblock_segment_secret(&*disk.dir("sb"))
                .unwrap()
                .is_none()
        );
    }
}
