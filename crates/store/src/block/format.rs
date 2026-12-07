//! On-disk layout for the block-addressed batch store: dual-copy superblock at
//! block 0, dual-copy segment table, and geometry mapping segment slots onto
//! contiguous block-aligned extents holding `zr_wal::segments` format-4 bytes.
//!
//! All integers are little-endian. Any unknown format version, non-zero flags
//! or reserved byte, invalid CRC-32C, mismatched generation trailer, or
//! inconsistent geometry fails closed.

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_wal::segments::{Layout, MAX_UNIT, MIN_SEGMENT_UNITS, MIN_UNIT, Mark};

use crate::util::{le_u32, le_u64, zeroed};

/// Magic prefix of every block-store superblock copy (`"ZRBLK\0\0\0"`).
pub const SUPERBLOCK_MAGIC: [u8; 8] = *b"ZRBLK\0\0\0";

/// Current on-disk superblock format version.
pub const SUPERBLOCK_VERSION: u32 = 1;

/// Length of the fixed superblock header at the start of a superblock unit.
pub const SUPERBLOCK_HEADER_BYTES: usize = 160;

/// Length of the superblock trailer (`trailer_generation: u64` + `unit_crc: u32`).
pub const SUPERBLOCK_TRAILER_BYTES: usize = 12;

/// Logical block address of superblock copy A (block 0).
pub const SUPERBLOCK_A_LBA: u64 = 0;

/// Logical block address of superblock copy B (block 1).
pub const SUPERBLOCK_B_LBA: u64 = 1;

/// Logical block address of segment table copy A (immediately after copy B).
pub const TABLE_A_LBA: u64 = 2;

/// Magic prefix of every segment table copy (`"ZRSTAB\0\0"`).
pub const TABLE_MAGIC: [u8; 8] = *b"ZRSTAB\0\0";

/// Current on-disk segment table format version.
pub const TABLE_VERSION: u32 = 1;

/// Length of the fixed segment table header in bytes.
pub const TABLE_HEADER_BYTES: usize = 64;

/// Length of one serialized [`SegmentSlot`] entry in bytes.
pub const SLOT_ENTRY_BYTES: usize = 80;

/// Length of the segment table trailer (`trailer_generation: u64` + `reserved: u32` + `crc32c: u32`).
pub const TABLE_TRAILER_BYTES: usize = 16;

/// Minimum number of segment slots in a formatted block store.
pub const MIN_SEGMENT_SLOTS: u32 = 1;

/// Maximum number of segment slots in a formatted block store.
///
/// Caps segment-table reads and allocations from untrusted devices at roughly
/// 5 MiB while addressing up to 65,536 segments.
pub const MAX_SEGMENT_SLOTS: u32 = 65_536;

/// Maximum number of units in a single segment, matching
/// [`crate::segments::MAX_SEGMENT_UNITS`].
pub const MAX_SEGMENT_UNITS: u32 = u16::MAX as u32;

/// Upper bound on segment size in bytes enforced by `zr_wal::segments` (1 TiB).
const MAX_WAL_SEGMENT_BYTES: u64 = 1 << 40;

/// Fixed byte offset of the header CRC-32C inside a superblock unit.
const SB_HEADER_CRC_AT: usize = 156;

/// Replica-level consensus metadata persisted inside the dual-copy superblock.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterMeta {
    /// Current consensus view.
    pub view: u64,
    /// Highest view voted in.
    pub voted_view: u64,
    /// Highest committed record position, or `Lsn(0)` when none.
    pub commit_lsn: Lsn,
    /// Chain hash at `commit_lsn`, or `0` when `commit_lsn` is `Lsn(0)`.
    pub commit_chain_hash: u64,
}

impl ClusterMeta {
    /// Checks that field invariants hold before writing or accepting from disk.
    pub fn validate(&self) -> Result<(), String> {
        if self.commit_lsn.0 == u64::MAX {
            return Err("commit_lsn cannot equal u64::MAX".into());
        }
        if self.commit_lsn.0 == 0 && self.commit_chain_hash != 0 {
            return Err("non-zero commit_chain_hash with zero commit_lsn".into());
        }
        Ok(())
    }
}

/// Parameters supplied when formatting a fresh [`BlockStore`](super::BlockStore).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockConfig {
    /// Logical write unit size in bytes (power of two in `4096..=65536`).
    pub unit_bytes: u32,
    /// Number of units per segment slot (`6..=65535`).
    pub segment_units: u32,
    /// Number of fixed-size segment slots in the data area (`1..=65536`).
    pub segment_count: u32,
    /// Cluster identifier stamped into the superblock and every segment header.
    pub cluster_id: u64,
    /// Partition identifier recorded in the superblock.
    pub partition: u32,
    /// Format identifier binding superblock copies and segment table copies
    /// from the same format operation.
    ///
    /// When reformatting a previously used device or namespace, callers must
    /// supply a fresh, non-repeating `format_id` (or wipe the prior superblock
    /// copies at LBAs 0 and 1 first) so stale metadata from an earlier format
    /// cannot pass validation under the new store.
    pub format_id: u64,
    /// Last released position before the log begins (`Lsn(0)` for a new log
    /// whose first batch starts at `Lsn(1)`).
    pub base_lsn: Lsn,
    /// Chain hash at `base_lsn` (`0` when `base_lsn == Lsn(0)`).
    pub base_chain_hash: u64,
}

impl BlockConfig {
    /// Creates a configuration for a brand-new log starting at `Lsn(1)`.
    pub const fn new(
        unit_bytes: u32,
        segment_units: u32,
        segment_count: u32,
        cluster_id: u64,
        partition: u32,
        format_id: u64,
    ) -> Self {
        Self {
            unit_bytes,
            segment_units,
            segment_count,
            cluster_id,
            partition,
            format_id,
            base_lsn: Lsn(0),
            base_chain_hash: 0,
        }
    }

    /// Computes the minimum device capacity in units required for this layout.
    pub fn required_units(&self) -> Result<u64, StoreError> {
        let geom = compute_geometry(self.unit_bytes, self.segment_units, self.segment_count)?;
        Ok(geom.total_units)
    }

    /// Validates this configuration against a device's reported geometry and
    /// returns the resolved [`BlockGeometry`].
    pub fn validate(
        &self,
        device_unit_bytes: u32,
        device_total_units: u64,
    ) -> Result<BlockGeometry, StoreError> {
        if self.unit_bytes != device_unit_bytes {
            return Err(StoreError::Invalid(format!(
                "config unit_bytes ({}) does not match device unit_bytes ({device_unit_bytes})",
                self.unit_bytes
            )));
        }
        if self.base_lsn.0 == u64::MAX {
            return Err(StoreError::Invalid("base_lsn cannot equal u64::MAX".into()));
        }
        if self.base_lsn.0 == 0 && self.base_chain_hash != 0 {
            return Err(StoreError::Invalid(
                "non-zero base_chain_hash requires non-zero base_lsn".into(),
            ));
        }
        let geom = compute_geometry(self.unit_bytes, self.segment_units, self.segment_count)?;
        if device_total_units < geom.total_units {
            return Err(StoreError::Invalid(format!(
                "device has {device_total_units} units, fewer than required {} units",
                geom.total_units
            )));
        }
        Ok(geom)
    }
}

/// Verified block address layout shared by the superblock, segment tables, and
/// data area.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockGeometry {
    /// Logical write unit size in bytes.
    pub unit_bytes: u32,
    /// Number of units in each segment slot.
    pub segment_units: u32,
    /// Number of segment slots in the data area.
    pub segment_count: u32,
    /// Number of units occupied by each segment table copy.
    pub table_units: u32,
    /// Total formatted units (`data_lba + segment_count * segment_units`).
    pub total_units: u64,
    /// Starting LBA of segment table copy A (`2`).
    pub table_a_lba: u64,
    /// Starting LBA of segment table copy B (`2 + table_units`).
    pub table_b_lba: u64,
    /// Starting LBA of the data area (`2 + 2 * table_units`).
    pub data_lba: u64,
}

impl BlockGeometry {
    /// Returns the starting LBA of `slot_index`, or `None` if out of bounds or
    /// if arithmetic overflows.
    pub fn slot_start_lba(&self, slot_index: u32) -> Option<u64> {
        if slot_index >= self.segment_count {
            return None;
        }
        let offset = u64::from(slot_index).checked_mul(u64::from(self.segment_units))?;
        self.data_lba.checked_add(offset)
    }

    /// Size of one segment in bytes, or `None` on overflow.
    pub fn segment_bytes(&self) -> Option<u64> {
        u64::from(self.segment_units).checked_mul(u64::from(self.unit_bytes))
    }

    /// Size of one segment table copy in bytes, or `None` on overflow.
    pub fn table_bytes(&self) -> Option<usize> {
        let bytes = u64::from(self.table_units).checked_mul(u64::from(self.unit_bytes))?;
        usize::try_from(bytes).ok()
    }
}

/// Computes the exact number of logical units required to store one segment
/// table copy for `segment_count` slots.
pub fn table_units_for(unit_bytes: u32, segment_count: u32) -> Result<u32, StoreError> {
    if !unit_bytes.is_power_of_two() || !(MIN_UNIT..=MAX_UNIT).contains(&unit_bytes) {
        return Err(StoreError::Invalid(format!(
            "unit_bytes ({unit_bytes}) must be a power of two in {MIN_UNIT}..={MAX_UNIT}"
        )));
    }
    if !(MIN_SEGMENT_SLOTS..=MAX_SEGMENT_SLOTS).contains(&segment_count) {
        return Err(StoreError::Invalid(format!(
            "segment_count ({segment_count}) must be in {MIN_SEGMENT_SLOTS}..={MAX_SEGMENT_SLOTS}"
        )));
    }
    let entries = u64::from(segment_count)
        .checked_mul(SLOT_ENTRY_BYTES as u64)
        .ok_or_else(|| StoreError::Invalid("segment table entry size overflow".into()))?;
    let total = (TABLE_HEADER_BYTES as u64)
        .checked_add(entries)
        .and_then(|n| n.checked_add(TABLE_TRAILER_BYTES as u64))
        .ok_or_else(|| StoreError::Invalid("segment table total size overflow".into()))?;
    let units = total.div_ceil(u64::from(unit_bytes));
    u32::try_from(units)
        .map_err(|_| StoreError::Invalid("segment table unit count overflow".into()))
}

/// Computes and validates the complete [`BlockGeometry`] using checked math.
pub fn compute_geometry(
    unit_bytes: u32,
    segment_units: u32,
    segment_count: u32,
) -> Result<BlockGeometry, StoreError> {
    let table_units = table_units_for(unit_bytes, segment_count)?;
    if !(MIN_SEGMENT_UNITS..=MAX_SEGMENT_UNITS).contains(&segment_units) {
        return Err(StoreError::Invalid(format!(
            "segment_units ({segment_units}) must be in {MIN_SEGMENT_UNITS}..={MAX_SEGMENT_UNITS}"
        )));
    }
    let seg_bytes = u64::from(segment_units)
        .checked_mul(u64::from(unit_bytes))
        .ok_or_else(|| StoreError::Invalid("segment byte length overflow".into()))?;
    if seg_bytes > MAX_WAL_SEGMENT_BYTES {
        return Err(StoreError::Invalid(format!(
            "segment byte length ({seg_bytes}) exceeds limit ({MAX_WAL_SEGMENT_BYTES})"
        )));
    }
    let table_a_lba = TABLE_A_LBA;
    let table_b_lba = table_a_lba
        .checked_add(u64::from(table_units))
        .ok_or_else(|| StoreError::Invalid("table_b_lba overflow".into()))?;
    let data_lba = table_b_lba
        .checked_add(u64::from(table_units))
        .ok_or_else(|| StoreError::Invalid("data_lba overflow".into()))?;
    let data_units = u64::from(segment_count)
        .checked_mul(u64::from(segment_units))
        .ok_or_else(|| StoreError::Invalid("data area unit count overflow".into()))?;
    let total_units = data_lba
        .checked_add(data_units)
        .ok_or_else(|| StoreError::Invalid("total formatted unit count overflow".into()))?;
    total_units
        .checked_mul(u64::from(unit_bytes))
        .ok_or_else(|| StoreError::Invalid("total formatted byte size overflow".into()))?;
    Ok(BlockGeometry {
        unit_bytes,
        segment_units,
        segment_count,
        table_units,
        total_units,
        table_a_lba,
        table_b_lba,
        data_lba,
    })
}

/// Computes a one-way 64-bit keyed tag committing `layout`'s secret to
/// `(format_id, cluster_id)` without exposing the raw secret bits.
///
/// Reuses `zr_wal::segments::Mark`'s SipHash-2-4 seal over a fixed sentinel
/// unit keyed by the log secret.
pub fn compute_secret_tag(layout: Layout, format_id: u64, cluster_id: u64) -> u64 {
    let sentinel = Mark {
        through: format_id,
        hash: cluster_id,
        open: false,
        seq: 0,
        at: 0,
        end: layout.unit() as u64,
        copies: Vec::new(),
    };
    let mut unit = Vec::with_capacity(layout.unit());
    sentinel.encode(layout, &mut unit);
    le_u64(&unit, unit.len() - 8)
}

/// Decoded contents of one block-store superblock copy (LBA 0 or LBA 1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Strictly positive monotonic generation counter (`>= 1`).
    pub generation: u64,
    /// Verified on-disk block layout.
    pub geometry: BlockGeometry,
    /// Cluster identifier matching every segment header.
    pub cluster_id: u64,
    /// Partition identifier.
    pub partition: u32,
    /// Copy slot (`0` for copy A at LBA 0, `1` for copy B at LBA 1).
    pub copy_index: u32,
    /// Format identifier binding superblock and segment table copies.
    pub format_id: u64,
    /// Keyed SipHash-2-4 commitment to the log secret.
    pub secret_tag: u64,
    /// Replica-level consensus metadata.
    pub meta: ClusterMeta,
}

impl Superblock {
    /// Returns whether `self` and `other` have identical immutable geometry and
    /// identity fields (everything except `generation`, `copy_index`, and `meta`).
    pub fn same_geometry(&self, other: &Self) -> bool {
        self.geometry == other.geometry
            && self.cluster_id == other.cluster_id
            && self.partition == other.partition
            && self.format_id == other.format_id
            && self.secret_tag == other.secret_tag
    }

    /// Returns whether `self` and `other` agree on every logical field
    /// (everything except `copy_index`).
    pub fn same_payload(&self, other: &Self) -> bool {
        self.generation == other.generation && self.same_geometry(other) && self.meta == other.meta
    }

    /// Checks a 160-byte superblock header prefix and returns its `unit_bytes`
    /// when magic, version, flags, `copy_index`, and header CRC-32C are valid.
    pub fn probe_header_unit_bytes(
        head: &[u8; SUPERBLOCK_HEADER_BYTES],
        expected_copy_index: u32,
    ) -> Option<u32> {
        if head[0..8] != SUPERBLOCK_MAGIC {
            return None;
        }
        if le_u32(head, 8) != SUPERBLOCK_VERSION || le_u32(head, 12) != 0 {
            return None;
        }
        if le_u32(head, 84) != expected_copy_index {
            return None;
        }
        if crc32c(&head[..SB_HEADER_CRC_AT]) != le_u32(head, SB_HEADER_CRC_AT) {
            return None;
        }
        let unit = le_u32(head, 24);
        let valid = unit.is_power_of_two() && (MIN_UNIT..=MAX_UNIT).contains(&unit);
        valid.then_some(unit)
    }

    /// Serializes `self` into a newly allocated single-unit buffer tagged with
    /// `copy_index` (`0` for copy A, `1` for copy B).
    pub fn encode(&self, copy_index: u32) -> Result<Vec<u8>, StoreError> {
        if copy_index > 1 {
            return Err(StoreError::Invalid(format!(
                "superblock copy_index {copy_index} must be 0 or 1"
            )));
        }
        if self.generation == 0 {
            return Err(StoreError::Invalid(
                "superblock generation must be at least 1".into(),
            ));
        }
        self.meta.validate().map_err(StoreError::Invalid)?;
        let unit = usize::try_from(self.geometry.unit_bytes)
            .map_err(|_| StoreError::Invalid("unit_bytes exceeds usize".into()))?;
        if unit < SUPERBLOCK_HEADER_BYTES + SUPERBLOCK_TRAILER_BYTES {
            return Err(StoreError::Invalid(
                "unit_bytes too small for superblock".into(),
            ));
        }
        let mut buf = zeroed(unit)?;
        buf[0..8].copy_from_slice(&SUPERBLOCK_MAGIC);
        buf[8..12].copy_from_slice(&SUPERBLOCK_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        buf[16..24].copy_from_slice(&self.generation.to_le_bytes());
        buf[24..28].copy_from_slice(&self.geometry.unit_bytes.to_le_bytes());
        buf[28..32].copy_from_slice(&self.geometry.segment_units.to_le_bytes());
        buf[32..36].copy_from_slice(&self.geometry.segment_count.to_le_bytes());
        buf[36..40].copy_from_slice(&self.geometry.table_units.to_le_bytes());
        buf[40..48].copy_from_slice(&self.geometry.total_units.to_le_bytes());
        buf[48..56].copy_from_slice(&self.geometry.table_a_lba.to_le_bytes());
        buf[56..64].copy_from_slice(&self.geometry.table_b_lba.to_le_bytes());
        buf[64..72].copy_from_slice(&self.geometry.data_lba.to_le_bytes());
        buf[72..80].copy_from_slice(&self.cluster_id.to_le_bytes());
        buf[80..84].copy_from_slice(&self.partition.to_le_bytes());
        buf[84..88].copy_from_slice(&copy_index.to_le_bytes());
        buf[88..96].copy_from_slice(&self.format_id.to_le_bytes());
        buf[96..104].copy_from_slice(&self.secret_tag.to_le_bytes());
        buf[104..112].copy_from_slice(&self.meta.view.to_le_bytes());
        buf[112..120].copy_from_slice(&self.meta.voted_view.to_le_bytes());
        buf[120..128].copy_from_slice(&self.meta.commit_lsn.0.to_le_bytes());
        buf[128..136].copy_from_slice(&self.meta.commit_chain_hash.to_le_bytes());
        // Bytes 136..156 stay zero (reserved).
        let hdr_crc = crc32c(&buf[..SB_HEADER_CRC_AT]);
        buf[SB_HEADER_CRC_AT..SUPERBLOCK_HEADER_BYTES].copy_from_slice(&hdr_crc.to_le_bytes());
        // Bytes 160..unit - 12 stay zero (padding).
        let trailer_gen_at = unit - SUPERBLOCK_TRAILER_BYTES;
        let unit_crc_at = unit - 4;
        buf[trailer_gen_at..unit_crc_at].copy_from_slice(&self.generation.to_le_bytes());
        let unit_crc = crc32c(&buf[..unit_crc_at]);
        buf[unit_crc_at..unit].copy_from_slice(&unit_crc.to_le_bytes());
        Ok(buf)
    }

    /// Decodes and strictly validates a single-unit superblock copy.
    ///
    /// Returns a human-readable diagnostic on any magic, version, flags,
    /// checksum, trailer, padding, or geometry violation.
    pub fn decode(unit_buf: &[u8], expected_copy_index: u32) -> Result<Self, String> {
        let len = unit_buf.len();
        if len < SUPERBLOCK_HEADER_BYTES + SUPERBLOCK_TRAILER_BYTES {
            return Err(format!("superblock buffer too short ({len} bytes)"));
        }
        if unit_buf[0..8] != SUPERBLOCK_MAGIC {
            return Err("superblock magic mismatch".into());
        }
        let version = le_u32(unit_buf, 8);
        if version != SUPERBLOCK_VERSION {
            return Err(format!("unsupported superblock version {version}"));
        }
        let flags = le_u32(unit_buf, 12);
        if flags != 0 {
            return Err(format!("unknown superblock flags {flags:#x}"));
        }
        let stored_hdr_crc = le_u32(unit_buf, SB_HEADER_CRC_AT);
        let actual_hdr_crc = crc32c(&unit_buf[..SB_HEADER_CRC_AT]);
        if stored_hdr_crc != actual_hdr_crc {
            return Err(format!(
                "superblock header CRC mismatch (stored {stored_hdr_crc:#010x}, computed {actual_hdr_crc:#010x})"
            ));
        }
        let trailer_gen_at = len - SUPERBLOCK_TRAILER_BYTES;
        let unit_crc_at = len - 4;
        let stored_unit_crc = le_u32(unit_buf, unit_crc_at);
        let actual_unit_crc = crc32c(&unit_buf[..unit_crc_at]);
        if stored_unit_crc != actual_unit_crc {
            return Err(format!(
                "superblock unit CRC mismatch (stored {stored_unit_crc:#010x}, computed {actual_unit_crc:#010x})"
            ));
        }
        if unit_buf[136..SB_HEADER_CRC_AT].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in superblock header".into());
        }
        if unit_buf[SUPERBLOCK_HEADER_BYTES..trailer_gen_at]
            .iter()
            .any(|&b| b != 0)
        {
            return Err("non-zero padding bytes in superblock unit".into());
        }
        let generation = le_u64(unit_buf, 16);
        if generation == 0 {
            return Err("superblock generation is zero".into());
        }
        let trailer_gen = le_u64(unit_buf, trailer_gen_at);
        if trailer_gen != generation {
            return Err(format!(
                "superblock trailer generation {trailer_gen} differs from header {generation}"
            ));
        }
        let unit_bytes = le_u32(unit_buf, 24);
        if unit_bytes as usize != len {
            return Err(format!(
                "superblock unit_bytes ({unit_bytes}) does not match buffer length ({len})"
            ));
        }
        let segment_units = le_u32(unit_buf, 28);
        let segment_count = le_u32(unit_buf, 32);
        let expected_geom = compute_geometry(unit_bytes, segment_units, segment_count)
            .map_err(|e| e.to_string())?;
        let table_units = le_u32(unit_buf, 36);
        let total_units = le_u64(unit_buf, 40);
        let table_a_lba = le_u64(unit_buf, 48);
        let table_b_lba = le_u64(unit_buf, 56);
        let data_lba = le_u64(unit_buf, 64);
        if table_units != expected_geom.table_units
            || table_a_lba != expected_geom.table_a_lba
            || table_b_lba != expected_geom.table_b_lba
            || data_lba != expected_geom.data_lba
            || total_units != expected_geom.total_units
        {
            return Err("superblock layout addresses disagree with computed geometry".into());
        }
        let copy_index = le_u32(unit_buf, 84);
        if copy_index != expected_copy_index {
            return Err(format!(
                "superblock copy_index {copy_index} does not match expected {expected_copy_index}"
            ));
        }
        let meta = ClusterMeta {
            view: le_u64(unit_buf, 104),
            voted_view: le_u64(unit_buf, 112),
            commit_lsn: Lsn(le_u64(unit_buf, 120)),
            commit_chain_hash: le_u64(unit_buf, 128),
        };
        meta.validate()?;
        Ok(Self {
            generation,
            geometry: expected_geom,
            cluster_id: le_u64(unit_buf, 72),
            partition: le_u32(unit_buf, 80),
            copy_index,
            format_id: le_u64(unit_buf, 88),
            secret_tag: le_u64(unit_buf, 96),
            meta,
        })
    }
}

/// Lifecycle state of one segment slot in the [`SegmentTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    /// Slot holds no live segment; ignored during recovery and zeroed before
    /// reuse.
    Free = 0,
    /// Slot is the single current append target (or the tail segment undergoing
    /// truncation/clearing).
    Active = 1,
    /// Slot holds a closed, read-only segment.
    Sealed = 2,
}

impl SlotState {
    /// Decodes a raw on-disk discriminant byte, rejecting any unknown state.
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Free),
            1 => Some(Self::Active),
            2 => Some(Self::Sealed),
            _ => None,
        }
    }

    /// Returns a lowercase label used in text and JSON device dumps.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Active => "active",
            Self::Sealed => "sealed",
        }
    }
}

/// On-disk metadata for one fixed-size segment slot in the data area.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SegmentSlot {
    /// Zero-based index of this slot in the segment table.
    pub slot_index: u32,
    /// Current lifecycle state (`Free`, `Active`, or `Sealed`).
    pub state: SlotState,
    /// Monotonic incarnation counter incremented on every activation and release.
    pub write_generation: u64,
    /// Segment sequence number (`0` when `Free`, `>= 1` when live).
    pub seq: u64,
    /// First record LSN of the segment (`0` when `Free` or pre-allocated empty).
    pub base_lsn: u64,
    /// Parent chain hash before `base_lsn` (`0` when `Free` or `base_lsn <= 1`).
    pub base_chain_hash: u64,
    /// First logical unit address of this slot in the data area.
    pub start_lba: u64,
    /// Total logical units allocated to this slot (`== segment_units`).
    pub unit_count: u32,
    /// Number of leading units considered live by recovery (`0` when `Free`,
    /// `< unit_count` only during an in-progress truncation/tail clear,
    /// `unit_count` otherwise).
    pub valid_units: u32,
    /// Highest committed record LSN recorded in the table for this slot (`0`
    /// when `Free` or before the table catches up with steady-state appends).
    pub last_lsn: u64,
    /// Chain hash at `last_lsn` (`0` when `last_lsn == 0`).
    pub last_chain_hash: u64,
}

impl SegmentSlot {
    /// Constructs a fresh `Free` slot at `slot_index` with `write_generation == 0`.
    pub const fn free(slot_index: u32, start_lba: u64, unit_count: u32) -> Self {
        Self {
            slot_index,
            state: SlotState::Free,
            write_generation: 0,
            seq: 0,
            base_lsn: 0,
            base_chain_hash: 0,
            start_lba,
            unit_count,
            valid_units: 0,
            last_lsn: 0,
            last_chain_hash: 0,
        }
    }

    /// Transitions this slot to `Free` and bumps `write_generation` with checked
    /// arithmetic.
    pub fn mark_free(&mut self) -> Result<(), StoreError> {
        let next_gen = self
            .write_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("slot write_generation overflow".into()))?;
        self.state = SlotState::Free;
        self.write_generation = next_gen;
        self.seq = 0;
        self.base_lsn = 0;
        self.base_chain_hash = 0;
        self.valid_units = 0;
        self.last_lsn = 0;
        self.last_chain_hash = 0;
        Ok(())
    }

    /// Transitions a `Free` slot to `Active` for segment `seq`, bumping
    /// `write_generation` with checked arithmetic.
    pub fn mark_active(
        &mut self,
        seq: u64,
        base_lsn: u64,
        base_chain_hash: u64,
    ) -> Result<(), StoreError> {
        let next_gen = self
            .write_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("slot write_generation overflow".into()))?;
        self.state = SlotState::Active;
        self.write_generation = next_gen;
        self.seq = seq;
        self.base_lsn = base_lsn;
        self.base_chain_hash = base_chain_hash;
        self.valid_units = self.unit_count;
        self.last_lsn = 0;
        self.last_chain_hash = 0;
        Ok(())
    }
}

/// Decoded contents of one segment table copy (table copy A or copy B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentTable {
    /// Strictly positive monotonic generation counter (`>= 1`).
    pub generation: u64,
    /// Format identifier matching the owning [`Superblock`].
    pub format_id: u64,
    /// Copy slot (`0` for copy A, `1` for copy B).
    pub copy_index: u32,
    /// Next segment sequence number to assign (`>= 1`).
    pub next_seq: u64,
    /// Highest released LSN (`0` when nothing has been released).
    pub base_lsn: u64,
    /// Chain hash at `base_lsn` (`0` when `base_lsn == 0`).
    pub base_chain_hash: u64,
    /// Per-slot entries in ascending `slot_index` order (`0..segment_count`).
    pub slots: Vec<SegmentSlot>,
}

impl SegmentTable {
    /// Builds the initial generation-1 empty table for a newly formatted store.
    pub fn empty(sb: &Superblock, base_lsn: Lsn, base_chain_hash: u64) -> Result<Self, StoreError> {
        let count = usize::try_from(sb.geometry.segment_count)
            .map_err(|_| StoreError::Invalid("segment_count exceeds usize".into()))?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(count).map_err(|_| {
            crate::util::out_of_memory(count.saturating_mul(std::mem::size_of::<SegmentSlot>()))
        })?;
        for i in 0..sb.geometry.segment_count {
            let start_lba = sb
                .geometry
                .slot_start_lba(i)
                .ok_or_else(|| StoreError::Invalid("slot start_lba overflow".into()))?;
            slots.push(SegmentSlot::free(i, start_lba, sb.geometry.segment_units));
        }
        Ok(Self {
            generation: 1,
            format_id: sb.format_id,
            copy_index: 0,
            next_seq: 1,
            base_lsn: base_lsn.0,
            base_chain_hash,
            slots,
        })
    }

    /// Returns whether `self` and `other` agree on every field except `copy_index`.
    pub fn same_payload(&self, other: &Self) -> bool {
        self.generation == other.generation
            && self.format_id == other.format_id
            && self.next_seq == other.next_seq
            && self.base_lsn == other.base_lsn
            && self.base_chain_hash == other.base_chain_hash
            && self.slots == other.slots
    }

    /// Returns the indices of all non-free slots sorted by ascending `seq`.
    pub fn live_slot_indices(&self) -> Vec<usize> {
        let mut live: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, s)| (s.state != SlotState::Free).then_some(idx))
            .collect();
        live.sort_unstable_by_key(|&idx| self.slots[idx].seq);
        live
    }

    /// Picks the `Free` slot with the lowest `write_generation` (tie-breaking on
    /// lowest `slot_index`) to spread recycling evenly across the namespace.
    pub fn select_free_slot(&self) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state == SlotState::Free)
            .min_by_key(|(idx, s)| (s.write_generation, *idx))
            .map(|(idx, _)| idx)
    }

    /// Returns the number of slots currently in [`SlotState::Free`].
    pub fn free_count(&self) -> u32 {
        self.slots
            .iter()
            .filter(|s| s.state == SlotState::Free)
            .count() as u32
    }

    /// Serializes `self` into a newly allocated buffer of `geom.table_units`
    /// units tagged with `copy_index` (`0` for copy A, `1` for copy B).
    pub fn encode(&self, geom: &BlockGeometry, copy_index: u32) -> Result<Vec<u8>, StoreError> {
        if copy_index > 1 {
            return Err(StoreError::Invalid(format!(
                "table copy_index {copy_index} must be 0 or 1"
            )));
        }
        if self.generation == 0 {
            return Err(StoreError::Invalid(
                "segment table generation must be at least 1".into(),
            ));
        }
        if self.slots.len() != geom.segment_count as usize {
            return Err(StoreError::Invalid(format!(
                "segment table has {} slots, expected {}",
                self.slots.len(),
                geom.segment_count
            )));
        }
        let total = geom
            .table_bytes()
            .ok_or_else(|| StoreError::Invalid("segment table byte length overflow".into()))?;
        let mut buf = zeroed(total)?;
        buf[0..8].copy_from_slice(&TABLE_MAGIC);
        buf[8..12].copy_from_slice(&TABLE_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        buf[16..24].copy_from_slice(&self.generation.to_le_bytes());
        buf[24..32].copy_from_slice(&self.format_id.to_le_bytes());
        buf[32..36].copy_from_slice(&geom.segment_count.to_le_bytes());
        buf[36..40].copy_from_slice(&copy_index.to_le_bytes());
        buf[40..48].copy_from_slice(&self.next_seq.to_le_bytes());
        buf[48..56].copy_from_slice(&self.base_lsn.to_le_bytes());
        buf[56..64].copy_from_slice(&self.base_chain_hash.to_le_bytes());
        for (i, slot) in self.slots.iter().enumerate() {
            let off = TABLE_HEADER_BYTES + i * SLOT_ENTRY_BYTES;
            let e = &mut buf[off..off + SLOT_ENTRY_BYTES];
            e[0..4].copy_from_slice(&slot.slot_index.to_le_bytes());
            e[4] = slot.state as u8;
            // Bytes 5..8 stay zero (reserved_flags).
            e[8..16].copy_from_slice(&slot.write_generation.to_le_bytes());
            e[16..24].copy_from_slice(&slot.seq.to_le_bytes());
            e[24..32].copy_from_slice(&slot.base_lsn.to_le_bytes());
            e[32..40].copy_from_slice(&slot.base_chain_hash.to_le_bytes());
            e[40..48].copy_from_slice(&slot.start_lba.to_le_bytes());
            e[48..52].copy_from_slice(&slot.unit_count.to_le_bytes());
            e[52..56].copy_from_slice(&slot.valid_units.to_le_bytes());
            e[56..64].copy_from_slice(&slot.last_lsn.to_le_bytes());
            e[64..72].copy_from_slice(&slot.last_chain_hash.to_le_bytes());
            // Bytes 72..80 stay zero (reserved_tail).
        }
        let trailer_at = total - TABLE_TRAILER_BYTES;
        buf[trailer_at..trailer_at + 8].copy_from_slice(&self.generation.to_le_bytes());
        // Bytes trailer_at + 8 .. trailer_at + 12 stay zero (reserved_tail).
        let crc_at = total - 4;
        let crc = crc32c(&buf[..crc_at]);
        buf[crc_at..total].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    /// Decodes and strictly validates a segment table copy against `sb`.
    pub fn decode(bytes: &[u8], sb: &Superblock, expected_copy_index: u32) -> Result<Self, String> {
        let Some(expected_len) = sb.geometry.table_bytes() else {
            return Err("segment table byte length overflow".into());
        };
        if bytes.len() != expected_len {
            return Err(format!(
                "segment table length {} does not match expected {expected_len}",
                bytes.len()
            ));
        }
        if bytes[0..8] != TABLE_MAGIC {
            return Err("segment table magic mismatch".into());
        }
        let version = le_u32(bytes, 8);
        if version != TABLE_VERSION {
            return Err(format!("unsupported segment table version {version}"));
        }
        let flags = le_u32(bytes, 12);
        if flags != 0 {
            return Err(format!("unknown segment table flags {flags:#x}"));
        }
        let crc_at = bytes.len() - 4;
        let stored_crc = le_u32(bytes, crc_at);
        let actual_crc = crc32c(&bytes[..crc_at]);
        if stored_crc != actual_crc {
            return Err(format!(
                "segment table CRC mismatch (stored {stored_crc:#010x}, computed {actual_crc:#010x})"
            ));
        }
        let generation = le_u64(bytes, 16);
        if generation == 0 {
            return Err("segment table generation is zero".into());
        }
        let trailer_at = bytes.len() - TABLE_TRAILER_BYTES;
        let trailer_gen = le_u64(bytes, trailer_at);
        if trailer_gen != generation {
            return Err(format!(
                "segment table trailer generation {trailer_gen} differs from header {generation}"
            ));
        }
        if le_u32(bytes, trailer_at + 8) != 0 {
            return Err("non-zero reserved bytes in segment table trailer".into());
        }
        let format_id = le_u64(bytes, 24);
        if format_id != sb.format_id {
            return Err(format!(
                "segment table format_id ({format_id:#018x}) differs from superblock ({:#018x})",
                sb.format_id
            ));
        }
        let slot_count = le_u32(bytes, 32);
        if slot_count != sb.geometry.segment_count {
            return Err(format!(
                "segment table slot_count ({slot_count}) differs from superblock ({})",
                sb.geometry.segment_count
            ));
        }
        let copy_index = le_u32(bytes, 36);
        if copy_index != expected_copy_index {
            return Err(format!(
                "segment table copy_index {copy_index} does not match expected {expected_copy_index}"
            ));
        }
        let next_seq = le_u64(bytes, 40);
        if next_seq == 0 {
            return Err("segment table next_seq is zero".into());
        }
        let base_lsn = le_u64(bytes, 48);
        let base_chain_hash = le_u64(bytes, 56);
        if base_lsn == u64::MAX {
            return Err("segment table base_lsn cannot equal u64::MAX".into());
        }
        if base_lsn == 0 && base_chain_hash != 0 {
            return Err("segment table has non-zero base_chain_hash with zero base_lsn".into());
        }
        let entries_end = TABLE_HEADER_BYTES
            .checked_add((slot_count as usize).saturating_mul(SLOT_ENTRY_BYTES))
            .ok_or_else(|| "segment table entry range overflow".to_string())?;
        if entries_end > trailer_at {
            return Err("segment table entries extend into trailer".into());
        }
        if bytes[entries_end..trailer_at].iter().any(|&b| b != 0) {
            return Err("non-zero padding bytes in segment table".into());
        }
        let count_usize = slot_count as usize;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(count_usize)
            .map_err(|_| format!("cannot allocate {count_usize} segment table slot entries"))?;
        for i in 0..slot_count {
            let off = TABLE_HEADER_BYTES + (i as usize) * SLOT_ENTRY_BYTES;
            let e = &bytes[off..off + SLOT_ENTRY_BYTES];
            let slot_index = le_u32(e, 0);
            if slot_index != i {
                return Err(format!(
                    "segment slot {i} carries mismatched slot_index {slot_index}"
                ));
            }
            let Some(state) = SlotState::from_u8(e[4]) else {
                return Err(format!("segment slot {i} has unknown state byte {}", e[4]));
            };
            if e[5..8] != [0, 0, 0] || e[72..80] != [0; 8] {
                return Err(format!("segment slot {i} has non-zero reserved bytes"));
            }
            let write_generation = le_u64(e, 8);
            let seq = le_u64(e, 16);
            let slot_base_lsn = le_u64(e, 24);
            let slot_base_hash = le_u64(e, 32);
            let start_lba = le_u64(e, 40);
            let unit_count = le_u32(e, 48);
            let valid_units = le_u32(e, 52);
            let last_lsn = le_u64(e, 56);
            let last_chain_hash = le_u64(e, 64);
            let expected_lba = sb
                .geometry
                .slot_start_lba(i)
                .ok_or_else(|| format!("segment slot {i} start_lba overflow"))?;
            if start_lba != expected_lba || unit_count != sb.geometry.segment_units {
                return Err(format!(
                    "segment slot {i} extent ({start_lba}, {unit_count}) does not match expected ({expected_lba}, {})",
                    sb.geometry.segment_units
                ));
            }
            match state {
                SlotState::Free => {
                    if seq != 0
                        || slot_base_lsn != 0
                        || slot_base_hash != 0
                        || valid_units != 0
                        || last_lsn != 0
                        || last_chain_hash != 0
                    {
                        return Err(format!(
                            "free segment slot {i} carries non-zero live fields"
                        ));
                    }
                }
                SlotState::Active => {
                    if write_generation == 0 {
                        return Err(format!("active segment slot {i} has zero write_generation"));
                    }
                    if seq == 0 || seq >= next_seq {
                        return Err(format!(
                            "active segment slot {i} seq {seq} out of range 1..{next_seq}"
                        ));
                    }
                    if valid_units == 0 || valid_units > unit_count {
                        return Err(format!(
                            "active segment slot {i} valid_units {valid_units} out of range 1..={unit_count}"
                        ));
                    }
                    if slot_base_lsn == u64::MAX || last_lsn == u64::MAX {
                        return Err(format!("active segment slot {i} LSN equals u64::MAX"));
                    }
                    if slot_base_lsn == 0
                        && (slot_base_hash != 0 || last_lsn != 0 || last_chain_hash != 0)
                    {
                        return Err(format!(
                            "active segment slot {i} has non-zero hash or last_lsn with zero base_lsn"
                        ));
                    }
                    if last_lsn == 0 && last_chain_hash != 0 {
                        return Err(format!(
                            "active segment slot {i} has non-zero last_chain_hash with zero last_lsn"
                        ));
                    }
                    if last_lsn > 0 && (last_lsn < slot_base_lsn || last_lsn <= base_lsn) {
                        return Err(format!(
                            "active segment slot {i} last_lsn {last_lsn} inconsistent with base ({slot_base_lsn}, floor {base_lsn})"
                        ));
                    }
                }
                SlotState::Sealed => {
                    if write_generation == 0 {
                        return Err(format!("sealed segment slot {i} has zero write_generation"));
                    }
                    if seq == 0 || seq >= next_seq {
                        return Err(format!(
                            "sealed segment slot {i} seq {seq} out of range 1..{next_seq}"
                        ));
                    }
                    if valid_units != unit_count {
                        return Err(format!(
                            "sealed segment slot {i} valid_units {valid_units} differs from unit_count {unit_count}"
                        ));
                    }
                    if slot_base_lsn == 0
                        || slot_base_lsn == u64::MAX
                        || last_lsn == u64::MAX
                        || last_lsn < slot_base_lsn
                        || last_lsn <= base_lsn
                    {
                        return Err(format!(
                            "sealed segment slot {i} range {slot_base_lsn}..={last_lsn} invalid for floor {base_lsn}"
                        ));
                    }
                }
            }
            slots.push(SegmentSlot {
                slot_index,
                state,
                write_generation,
                seq,
                base_lsn: slot_base_lsn,
                base_chain_hash: slot_base_hash,
                start_lba,
                unit_count,
                valid_units,
                last_lsn,
                last_chain_hash,
            });
        }
        let table = Self {
            generation,
            format_id,
            copy_index,
            next_seq,
            base_lsn,
            base_chain_hash,
            slots,
        };
        table.validate_live_order()?;
        Ok(table)
    }

    /// Validates global ordering invariants across all non-free slots.
    pub(crate) fn validate_live_order(&self) -> Result<(), String> {
        let live = self.live_slot_indices();
        let mut active_count = 0usize;
        for (pos, &idx) in live.iter().enumerate() {
            let slot = &self.slots[idx];
            if slot.state == SlotState::Active {
                active_count += 1;
                if active_count > 1 {
                    return Err("segment table contains more than one active slot".into());
                }
                if pos + 1 != live.len() {
                    return Err(format!(
                        "active segment slot {} (seq {}) precedes a higher live segment",
                        slot.slot_index, slot.seq
                    ));
                }
            }
            if pos > 0 {
                let prev = &self.slots[live[pos - 1]];
                if prev.seq.checked_add(1) != Some(slot.seq) {
                    return Err(format!(
                        "segment sequence gap or duplicate between seq {} and seq {}",
                        prev.seq, slot.seq
                    ));
                }
                if prev.last_lsn > 0 && slot.base_lsn > 0 {
                    if prev.last_lsn.checked_add(1) != Some(slot.base_lsn) {
                        return Err(format!(
                            "segment seq {} base_lsn {} does not follow seq {} last_lsn {}",
                            slot.seq, slot.base_lsn, prev.seq, prev.last_lsn
                        ));
                    }
                    if prev.last_chain_hash != slot.base_chain_hash {
                        return Err(format!(
                            "segment seq {} base_chain_hash disagrees with seq {} last_chain_hash",
                            slot.seq, prev.seq
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
