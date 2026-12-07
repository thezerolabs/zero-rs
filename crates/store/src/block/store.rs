//! Block-addressed batch store over [`BlockDevice`], storing exact
//! `zr_wal::segments` format-4 segment headers, sealed frames, and completion
//! marks at block-aligned addresses.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;

use zr_core::{Lsn, StoreError};
use zr_wal::LogSecret;
use zr_wal::batch::{BatchHeader, BatchMark, batch_header_hash_for, check_replica_batch_mark};
use zr_wal::segments::{
    Anchor, HeaderCopy, ItemKind, Layout, Mark, ReplicaSegment, Scanned, Step, class_log_with,
    encode_replica_frame_with_mark, frame_fits, replica_frame_batch, scan_segment,
};

use crate::block::device::{BlockDevice, check_unit_size};
use crate::block::format::{
    BlockConfig, BlockGeometry, ClusterMeta, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA, SegmentSlot,
    SegmentTable, SlotState, Superblock, compute_secret_tag,
};
use crate::util::{stopped, zeroed};

/// Maximum bytes written in one zero-fill chunk (256 KiB), matching
/// `crates/store/src/segments.rs`.
const ZERO_CHUNK_BYTES: usize = 1 << 18;

/// Location and header of one durable batch stored inside a [`BlockStore`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockBatchInfo {
    /// Segment sequence number holding the batch.
    pub seq: u64,
    /// Slot index in the segment table holding `seq`.
    pub slot_index: u32,
    /// Starting unit index of the frame within its segment (`>= 2`).
    pub unit_offset: u32,
    /// Number of units occupied by the padded frame (`>= 1`).
    pub units: u32,
    /// Absolute logical block address of the frame's first unit on the device.
    pub lba: u64,
    /// Decoded format-2 batch header.
    pub header: BatchHeader,
    /// Control mark carried by the batch (`Plain`, `Group`, or `Incarnation`).
    pub mark: BatchMark,
}

impl BlockBatchInfo {
    /// Chain hash of this batch, incorporating its [`BatchMark`].
    pub fn chain_hash(&self) -> u64 {
        batch_header_hash_for(&self.header, self.mark)
    }
}

/// Summary returned by [`BlockStore::release`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReleaseReport {
    /// Number of previously visible batches now hidden at or below `base_lsn`.
    pub batches_hidden: u64,
    /// Number of whole segment slots transitioned to [`SlotState::Free`] and
    /// zeroed for recycling.
    pub slots_freed: u32,
}

/// Diagnostics recorded when [`BlockStore::open`] recovers a device.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryReport {
    /// Superblock copy selected (`0` for copy A, `1` for copy B).
    pub superblock_source: u32,
    /// `true` if the sibling superblock copy was damaged or stale and repaired.
    pub superblock_repaired: bool,
    /// Segment table copy selected (`0` for copy A, `1` for copy B).
    pub table_source: u32,
    /// `true` if the sibling segment table copy was damaged or stale and repaired.
    pub table_repaired: bool,
    /// Number of segment-level recovery steps executed (`Marks`, `Shorten`,
    /// `Fill`, `Header`, or closing mark write).
    pub steps_executed: u64,
    /// Number of empty trailing `Active` slots reclaimed back to `Free`.
    pub empty_slots_reclaimed: u32,
    /// Number of table slots reconciled against recovered data-area frames or marks.
    pub reconciled_slots: u32,
    /// Number of visible live batches recovered (above `base_lsn`).
    pub batches_recovered: u64,
}

/// Cumulative operation counters maintained by a live [`BlockStore`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockStoreStats {
    /// Total batches durably appended since `format` or `open`.
    pub appends: u64,
    /// Total automatic segment rotations performed during `append`.
    pub rotations: u64,
    /// Total segments explicitly sealed via [`BlockStore::seal_active`].
    pub seals: u64,
    /// Total non-empty [`BlockStore::release`] calls completed.
    pub releases: u64,
    /// Total segment slots transitioned to `Free` (via release or truncation).
    pub slots_recycled: u64,
    /// Total non-empty [`BlockStore::truncate_after`] calls completed.
    pub truncations: u64,
    /// Total batches removed by [`BlockStore::truncate_after`].
    pub batches_truncated: u64,
    /// Total successful [`BlockDevice::write_units_fua`] calls.
    pub fua_writes: u64,
    /// Total successful [`BlockDevice::flush`] calls.
    pub flushes: u64,
    /// Total data-area units zero-filled via FUA writes.
    pub zeroed_units: u64,
    /// Recovery details captured when this store was opened.
    pub recovery: RecoveryReport,
}

/// Health of one copy of the dual-copy superblock or segment table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyStatus {
    /// Copy passed magic, version, flags, checksum, trailer, and invariant checks.
    Valid {
        /// Generation number encoded in the copy.
        generation: u64,
    },
    /// Copy could not be decoded or failed validation.
    Invalid {
        /// Human-readable reason for rejection.
        reason: String,
    },
}

/// Summary of one sealed batch frame found in a segment slot during inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameSummary {
    /// Starting unit index within the segment.
    pub unit_offset: u32,
    /// Length of the padded frame in units.
    pub units: u32,
    /// First record position in the batch.
    pub first: Lsn,
    /// Last record position in the batch.
    pub last: Lsn,
    /// Number of records in the batch.
    pub count: u32,
    /// Consensus view in which the batch was written.
    pub view: u64,
    /// Chain hash of the batch.
    pub hash: u64,
    /// Whether the body CRC-32C, record framing, and zero padding all passed.
    pub intact: bool,
}

/// Options controlling read-only inspection via [`dump_device_summary_with`]
/// and [`BlockStore::inspect_with`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectOptions {
    /// When `true`, scans every unit of every [`SlotState::Free`] slot to
    /// report whether it is zero-filled and checks unit 0 for residual segment
    /// headers. Defaults to `false` so empty or sparse multi-terabyte
    /// namespaces inspect in `O(slots)` metadata reads.
    pub check_free_slots: bool,
}

/// Read-only inspection snapshot of one segment slot in the data area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotInspection {
    /// On-disk slot entry from the selected segment table.
    pub slot: SegmentSlot,
    /// Decoded format-4 segment header at unit 0, if present.
    pub header: Option<ReplicaSegment>,
    /// `true` if unit 0 holds a valid format-4 header for a different secret or unit size.
    pub header_foreign: bool,
    /// `true` if unit 0's header agrees with `slot.seq`, `cluster_id`, `size`, and `base_lsn`.
    pub header_matches_slot: bool,
    /// Whether every scanned unit of the slot is zero, or `None` when a
    /// [`SlotState::Free`] slot was skipped because
    /// [`InspectOptions::check_free_slots`] was `false`.
    pub all_zero: Option<bool>,
    /// Number of valid `ZRM4` completion marks scanned.
    pub marks: u32,
    /// `true` if a valid mark closes the segment (`mark.end >= segment_bytes`).
    pub closed_by_mark: bool,
    /// Number of non-zero units that decoded as neither a mark nor a valid frame.
    pub other_units: u32,
    /// Batch frames found in ascending unit order.
    pub frames: Vec<FrameSummary>,
}

/// Structured read-only dump produced by [`BlockStore::inspect`] and
/// [`dump_device_summary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInspection {
    /// Logical unit size reported by the backing device.
    pub device_unit_bytes: u32,
    /// Total capacity reported by the backing device in units.
    pub device_total_units: u64,
    /// Status of superblock copy A (LBA 0).
    pub superblock_a: CopyStatus,
    /// Status of superblock copy B (LBA 1).
    pub superblock_b: CopyStatus,
    /// Active `(copy_index, Superblock)` selected for inspection, if any.
    pub selected_superblock: Option<(u32, Superblock)>,
    /// Status of segment table copy A.
    pub table_a: CopyStatus,
    /// Status of segment table copy B.
    pub table_b: CopyStatus,
    /// Active `(copy_index, SegmentTable)` selected for inspection, if any.
    pub selected_table: Option<(u32, SegmentTable)>,
    /// `true` when the log secret was discovered from an on-disk segment header.
    pub secret_discovered: bool,
    /// Whether the active secret matched `superblock.secret_tag`, if a secret was known.
    pub secret_tag_matches: Option<bool>,
    /// Per-slot data-area summaries in `slot_index` order.
    pub slots: Vec<SlotInspection>,
    /// Total frames encountered across live slots.
    pub total_frames: u64,
    /// Total records summed across intact and damaged frames in live slots.
    pub total_records: u64,
    /// Count of frames whose body checksum, record framing, and padding passed.
    pub intact_frames: u64,
    /// Count of frames whose body checksum, record framing, or padding failed.
    pub damaged_frames: u64,
    /// Non-empty when damage, torn copies, or table-versus-data discrepancies exist.
    pub findings: Vec<String>,
}

impl DeviceInspection {
    /// Returns `true` when both superblock copies, both table copies, and all
    /// live segments are clean and consistent.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Formats a human-readable multi-line report suitable for offline tools.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "device: unit_bytes={} total_units={} clean={}",
            self.device_unit_bytes,
            self.device_total_units,
            self.is_clean()
        );
        let _ = writeln!(
            out,
            "superblock_a: {}",
            format_copy_status(&self.superblock_a)
        );
        let _ = writeln!(
            out,
            "superblock_b: {}",
            format_copy_status(&self.superblock_b)
        );
        if let Some((src, sb)) = &self.selected_superblock {
            let _ = writeln!(
                out,
                "superblock_selected: copy={} gen={} cluster_id={} partition={} format_id={:#018x} segment_units={} segment_count={} table_units={} table_a_lba={} table_b_lba={} data_lba={} formatted_units={} view={} voted_view={} commit_lsn={}",
                copy_label(*src),
                sb.generation,
                sb.cluster_id,
                sb.partition,
                sb.format_id,
                sb.geometry.segment_units,
                sb.geometry.segment_count,
                sb.geometry.table_units,
                sb.geometry.table_a_lba,
                sb.geometry.table_b_lba,
                sb.geometry.data_lba,
                sb.geometry.total_units,
                sb.meta.view,
                sb.meta.voted_view,
                sb.meta.commit_lsn.0,
            );
        }
        let _ = writeln!(out, "table_a: {}", format_copy_status(&self.table_a));
        let _ = writeln!(out, "table_b: {}", format_copy_status(&self.table_b));
        if let Some((src, tb)) = &self.selected_table {
            let _ = writeln!(
                out,
                "table_selected: copy={} gen={} next_seq={} base_lsn={} base_chain_hash={:#018x} free_slots={}",
                copy_label(*src),
                tb.generation,
                tb.next_seq,
                tb.base_lsn,
                tb.base_chain_hash,
                tb.free_count(),
            );
        }
        let _ = writeln!(
            out,
            "frames: total={} intact={} damaged={} records={} secret_discovered={}",
            self.total_frames,
            self.intact_frames,
            self.damaged_frames,
            self.total_records,
            self.secret_discovered,
        );
        for si in &self.slots {
            let s = &si.slot;
            let _ = writeln!(
                out,
                "slot[{}]: state={} wgen={} seq={} lba={}..{} valid_units={} base_lsn={} last_lsn={} marks={} frames={} other_units={} closed={} all_zero={}",
                s.slot_index,
                s.state.as_str(),
                s.write_generation,
                s.seq,
                s.start_lba,
                s.start_lba.saturating_add(u64::from(s.unit_count)),
                s.valid_units,
                s.base_lsn,
                s.last_lsn,
                si.marks,
                si.frames.len(),
                si.other_units,
                si.closed_by_mark,
                match si.all_zero {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "unchecked",
                },
            );
            for f in &si.frames {
                let _ = writeln!(
                    out,
                    "  frame: unit={} units={} lsn={}..={} count={} view={} hash={:#018x} intact={}",
                    f.unit_offset, f.units, f.first.0, f.last.0, f.count, f.view, f.hash, f.intact,
                );
            }
        }
        if !self.findings.is_empty() {
            let _ = writeln!(out, "findings ({}):", self.findings.len());
            for finding in &self.findings {
                let _ = writeln!(out, "  - {finding}");
            }
        }
        out
    }

    /// Formats a compact JSON document without requiring external serialization
    /// crates.
    pub fn format_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        let _ = write!(
            out,
            "\"device_unit_bytes\":{},\"device_total_units\":{},\"clean\":{},",
            self.device_unit_bytes,
            self.device_total_units,
            self.is_clean(),
        );
        out.push_str("\"superblock_a\":");
        push_copy_status_json(&mut out, &self.superblock_a);
        out.push_str(",\"superblock_b\":");
        push_copy_status_json(&mut out, &self.superblock_b);
        out.push_str(",\"selected_superblock\":");
        match &self.selected_superblock {
            Some((src, sb)) => {
                let _ = write!(
                    out,
                    "{{\"copy\":\"{}\",\"generation\":{},\"cluster_id\":{},\"partition\":{},\"format_id\":{},\"unit_bytes\":{},\"segment_units\":{},\"segment_count\":{},\"table_units\":{},\"table_a_lba\":{},\"table_b_lba\":{},\"data_lba\":{},\"total_units\":{},\"view\":{},\"voted_view\":{},\"commit_lsn\":{},\"commit_chain_hash\":{}}}",
                    copy_label(*src),
                    sb.generation,
                    sb.cluster_id,
                    sb.partition,
                    sb.format_id,
                    sb.geometry.unit_bytes,
                    sb.geometry.segment_units,
                    sb.geometry.segment_count,
                    sb.geometry.table_units,
                    sb.geometry.table_a_lba,
                    sb.geometry.table_b_lba,
                    sb.geometry.data_lba,
                    sb.geometry.total_units,
                    sb.meta.view,
                    sb.meta.voted_view,
                    sb.meta.commit_lsn.0,
                    sb.meta.commit_chain_hash,
                );
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"table_a\":");
        push_copy_status_json(&mut out, &self.table_a);
        out.push_str(",\"table_b\":");
        push_copy_status_json(&mut out, &self.table_b);
        out.push_str(",\"selected_table\":");
        match &self.selected_table {
            Some((src, tb)) => {
                let _ = write!(
                    out,
                    "{{\"copy\":\"{}\",\"generation\":{},\"next_seq\":{},\"base_lsn\":{},\"base_chain_hash\":{},\"free_slots\":{}}}",
                    copy_label(*src),
                    tb.generation,
                    tb.next_seq,
                    tb.base_lsn,
                    tb.base_chain_hash,
                    tb.free_count(),
                );
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"secret_discovered\":{},\"secret_tag_matches\":{},\"total_frames\":{},\"intact_frames\":{},\"damaged_frames\":{},\"total_records\":{},\"slots\":[",
            self.secret_discovered,
            match self.secret_tag_matches {
                Some(true) => "true",
                Some(false) => "false",
                None => "null",
            },
            self.total_frames,
            self.intact_frames,
            self.damaged_frames,
            self.total_records,
        );
        for (idx, si) in self.slots.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let s = &si.slot;
            let _ = write!(
                out,
                "{{\"slot_index\":{},\"state\":\"{}\",\"write_generation\":{},\"seq\":{},\"start_lba\":{},\"unit_count\":{},\"valid_units\":{},\"base_lsn\":{},\"last_lsn\":{},\"marks\":{},\"other_units\":{},\"closed_by_mark\":{},\"all_zero\":{},\"header_foreign\":{},\"header_matches_slot\":{},\"frames\":[",
                s.slot_index,
                s.state.as_str(),
                s.write_generation,
                s.seq,
                s.start_lba,
                s.unit_count,
                s.valid_units,
                s.base_lsn,
                s.last_lsn,
                si.marks,
                si.other_units,
                si.closed_by_mark,
                match si.all_zero {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "null",
                },
                si.header_foreign,
                si.header_matches_slot,
            );
            for (fi, f) in si.frames.iter().enumerate() {
                if fi > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"unit_offset\":{},\"units\":{},\"first\":{},\"last\":{},\"count\":{},\"view\":{},\"hash\":{},\"intact\":{}}}",
                    f.unit_offset, f.units, f.first.0, f.last.0, f.count, f.view, f.hash, f.intact,
                );
            }
            out.push_str("]}");
        }
        out.push_str("],\"findings\":[");
        for (idx, finding) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_string(&mut out, finding);
        }
        out.push_str("]}");
        out
    }
}

/// In-memory summary of one live (non-free) segment slot.
#[derive(Clone, Debug)]
struct LiveSegment {
    slot_index: usize,
    seq: u64,
    start_lba: u64,
    first_lsn: u64,
    /// Every physical batch present in the segment, in ascending LSN order
    /// (including prefix batches hidden at or below `table.base_lsn`).
    batches: Vec<BlockBatchInfo>,
}

/// Block-addressed replica batch store placing `zr_wal::segments` format-4
/// segments directly at logical block addresses on a [`BlockDevice`].
///
/// # Durability and failure policy
///
/// * Both the superblock (LBAs 0 and 1) and the segment table (two contiguous
///   extents immediately following LBA 1) are kept in mirrored dual copies with
///   monotonic generation counters, header/trailer generation parity, and
///   CRC-32C checksums.
/// * Every batch append writes `[header?] + head_mark + frame` in one FUA write
///   and the covering completion mark in a second FUA write, matching
///   [`SegmentStore`](crate::segments::SegmentStore).
/// * Steady-state appends within an active segment do not rewrite the segment
///   table; recovery reconciles trailing data-area frames and marks on reopen.
/// * Released and truncated slots advance their per-slot `write_generation` in
///   the segment table before zeroing, and every `Free` slot is durably zeroed
///   before becoming `Active`, preventing stale frames from resurfacing.
/// * Any failed `write_units_fua` or `flush` permanently latches
///   [`BlockStore::stopped`] with zero retries; the caller must reopen the
///   device to recover the durable state.
pub struct BlockStore<D: BlockDevice> {
    device: D,
    layout: Layout,
    superblock: Superblock,
    table: SegmentTable,
    segments: Vec<LiveSegment>,
    /// Index of visible batches (`header.last().0 > table.base_lsn`) keyed by `first.0`.
    index: BTreeMap<u64, BlockBatchInfo>,
    /// Next writable unit offset inside the last (`Active`) segment, or `None`
    /// when empty or when the last segment is `Sealed`.
    tail: Option<u32>,
    /// Last physical batch end `(lsn, chain_hash)` if any segment is live.
    last: Option<(u64, u64)>,
    stats: BlockStoreStats,
    stopped: bool,
}

impl<D: BlockDevice> BlockStore<D> {
    /// Formats `device` with a fresh dual-copy superblock and empty dual-copy
    /// segment table, returning an open store ready for appends.
    ///
    /// Writes table copy A, table copy B, superblock copy A, and superblock
    /// copy B in that order with FUA semantics so that once either superblock
    /// copy becomes valid on a fresh device, both table copies are already
    /// durable.
    ///
    /// Formatting is destructive and is not atomic with respect to an earlier
    /// store on the same device. When reformatting a previously used device or
    /// namespace, callers must pass a fresh, non-repeating
    /// [`BlockConfig::format_id`] (or zero the prior superblock copies at LBAs
    /// `0` and `1` first) so stale metadata from the earlier format cannot
    /// match the new store.
    pub fn format(
        mut device: D,
        config: BlockConfig,
        secret: LogSecret,
    ) -> Result<Self, StoreError> {
        let geom = config.validate(device.unit_bytes(), device.total_units())?;
        let layout = Layout::new(geom.unit_bytes, secret).ok_or_else(|| {
            StoreError::Invalid(format!("unsupported unit size {}", geom.unit_bytes))
        })?;
        let secret_tag = compute_secret_tag(layout, config.format_id, config.cluster_id);
        let superblock = Superblock {
            generation: 1,
            geometry: geom,
            cluster_id: config.cluster_id,
            partition: config.partition,
            copy_index: 0,
            format_id: config.format_id,
            secret_tag,
            meta: ClusterMeta::default(),
        };
        let table = SegmentTable::empty(&superblock, config.base_lsn, config.base_chain_hash)?;
        let tb_a = table.encode(&geom, 0)?;
        let tb_b = table.encode(&geom, 1)?;
        let sb_a = superblock.encode(0)?;
        let sb_b = superblock.encode(1)?;

        device.write_units_fua(geom.table_a_lba, &tb_a)?;
        device.write_units_fua(geom.table_b_lba, &tb_b)?;
        device.write_units_fua(SUPERBLOCK_A_LBA, &sb_a)?;
        device.write_units_fua(SUPERBLOCK_B_LBA, &sb_b)?;

        let stats = BlockStoreStats {
            fua_writes: 4,
            ..BlockStoreStats::default()
        };
        Ok(Self {
            device,
            layout,
            superblock,
            table,
            segments: Vec::new(),
            index: BTreeMap::new(),
            tail: None,
            last: None,
            stats,
            stopped: false,
        })
    }

    /// Opens and recovers an existing block store, repairing a single damaged
    /// or stale superblock or segment-table copy, executing any tail-recovery
    /// steps required by `zr_wal::segments::class_log_with`, and reconciling
    /// the segment table with the data area.
    ///
    /// Fails closed with [`StoreError::Corrupt`] when both copies of the
    /// superblock or table are invalid, copies disagree at the same generation,
    /// `secret` does not match the superblock tag, any committed frame is
    /// missing or damaged, or a segment header conflicts with its table slot.
    pub fn open(mut device: D, secret: LogSecret) -> Result<Self, StoreError> {
        let unit_bytes = device.unit_bytes();
        let total_units = device.total_units();
        let unit_usize =
            check_unit_size(unit_bytes).map_err(|e| StoreError::Invalid(e.to_string()))?;
        if total_units < 2 {
            return Err(StoreError::Corrupt(format!(
                "device has only {total_units} unit(s); need at least 2 for dual superblock"
            )));
        }

        // 1. Read and validate both superblock copies.
        let mut sb_buf_a = zeroed(unit_usize)?;
        let mut sb_buf_b = zeroed(unit_usize)?;
        device.read_units(SUPERBLOCK_A_LBA, &mut sb_buf_a)?;
        device.read_units(SUPERBLOCK_B_LBA, &mut sb_buf_b)?;
        let sb_a = Superblock::decode(&sb_buf_a, 0);
        let sb_b = Superblock::decode(&sb_buf_b, 1);
        let (sb_source, sb, sb_needs_repair) = select_superblock(sb_a, sb_b)?;

        if sb.geometry.unit_bytes != unit_bytes {
            return Err(StoreError::Corrupt(format!(
                "superblock unit_bytes ({}) disagrees with device ({unit_bytes})",
                sb.geometry.unit_bytes
            )));
        }
        if sb.geometry.total_units > total_units {
            return Err(StoreError::Corrupt(format!(
                "device shrank to {total_units} units, below formatted {} units",
                sb.geometry.total_units
            )));
        }
        let layout = Layout::new(unit_bytes, secret)
            .ok_or_else(|| StoreError::Invalid(format!("unsupported unit size {unit_bytes}")))?;
        let expected_tag = compute_secret_tag(layout, sb.format_id, sb.cluster_id);
        if sb.secret_tag != expected_tag {
            return Err(StoreError::Corrupt(
                "supplied log secret does not match superblock secret tag".into(),
            ));
        }

        // 2. Read and validate both segment table copies.
        let geom = sb.geometry;
        let table_bytes = geom
            .table_bytes()
            .ok_or_else(|| StoreError::Corrupt("segment table byte length overflow".into()))?;
        let mut tb_buf_a = zeroed(table_bytes)?;
        let mut tb_buf_b = zeroed(table_bytes)?;
        device.read_units(geom.table_a_lba, &mut tb_buf_a)?;
        device.read_units(geom.table_b_lba, &mut tb_buf_b)?;
        let tb_a = SegmentTable::decode(&tb_buf_a, &sb, 0);
        let tb_b = SegmentTable::decode(&tb_buf_b, &sb, 1);
        let (tb_source, mut table, tb_needs_repair) = select_table(tb_a, tb_b)?;

        // 3. Scan every non-free segment slot strictly read-only before issuing any writes.
        let seg_bytes = geom
            .segment_bytes()
            .ok_or_else(|| StoreError::Corrupt("segment byte length overflow".into()))?;
        let live_indices = table.live_slot_indices();
        let mut scans = Vec::with_capacity(live_indices.len());
        let mut head_unit = zeroed(unit_usize)?;
        for &slot_idx in &live_indices {
            let slot = table.slots[slot_idx];
            device.read_units(slot.start_lba, &mut head_unit)?;
            if ReplicaSegment::foreign(&head_unit, layout) {
                return Err(StoreError::Corrupt(format!(
                    "slot {} holds a foreign segment header",
                    slot.slot_index
                )));
            }
            if let Some(hdr) = ReplicaSegment::decode(&head_unit, layout) {
                validate_header_against_slot(&hdr, &slot, sb.cluster_id, seg_bytes)?;
            }
            let scan_len = u64::from(slot.valid_units)
                .checked_mul(u64::from(unit_bytes))
                .ok_or_else(|| StoreError::Corrupt("segment scan length overflow".into()))?;
            let scanned = scan_slot(&device, layout, geom.segment_units, &slot, scan_len)?;
            scans.push(scanned);
        }

        // 4. Classify the scanned segments with `zr_wal::segments::class_log_with`
        //    and cross-check every slot against its recovered batches.
        let (steps, per_seg, classed_tail) = if scans.is_empty() {
            (Vec::new(), Vec::new(), None)
        } else {
            let anchor = Anchor {
                base: table.base_lsn,
                base_hash: Some(table.base_chain_hash),
                commit: None,
            };
            let classed = class_log_with(layout, geom.segment_units, &scans, &anchor)
                .map_err(|u| StoreError::Corrupt(u.to_string()))?;
            if classed.open || !classed.shown || !classed.beyond.is_empty() {
                return Err(StoreError::Corrupt(
                    "replica log has an unclosed, stray, or damaged tail".into(),
                ));
            }
            let per_seg = validate_recovered_batches(&classed.batches, &live_indices, &table)?;
            (classed.steps, per_seg, classed.tail)
        };

        let last_non_empty = per_seg.iter().rposition(|batches| !batches.is_empty());

        // 5. All validation succeeded. Perform crash-safe repairs: first mirror
        //    any single damaged/stale copy at its CURRENT generation before
        //    advancing generation counters.
        let mut recovery = RecoveryReport {
            superblock_source: sb_source,
            superblock_repaired: sb_needs_repair,
            table_source: tb_source,
            table_repaired: tb_needs_repair,
            ..RecoveryReport::default()
        };
        let mut fua_writes = 0u64;
        let mut zeroed_units = 0u64;

        if sb_needs_repair {
            let sibling = 1 - sb_source;
            let lba = if sibling == 0 {
                SUPERBLOCK_A_LBA
            } else {
                SUPERBLOCK_B_LBA
            };
            let encoded = sb.encode(sibling)?;
            device.write_units_fua(lba, &encoded)?;
            fua_writes = fua_writes.saturating_add(1);
        }

        if tb_needs_repair {
            let sibling = 1 - tb_source;
            let lba = if sibling == 0 {
                geom.table_a_lba
            } else {
                geom.table_b_lba
            };
            let encoded = table.encode(&geom, sibling)?;
            device.write_units_fua(lba, &encoded)?;
            fua_writes = fua_writes.saturating_add(1);
        }

        // 6. Reclaim empty trailing Active slots (e.g. crash right after slot
        //    activation or torn first batch write).
        let kept_len = last_non_empty.map_or(0, |last| last + 1);
        if kept_len < live_indices.len() {
            let mut next_table = table.clone();
            let mut to_zero = Vec::new();
            for seg_pos in (kept_len..live_indices.len()).rev() {
                let slot_idx = live_indices[seg_pos];
                let slot = &mut next_table.slots[slot_idx];
                let start_lba = slot.start_lba;
                slot.mark_free()?;
                if !scans[seg_pos].is_zero() {
                    to_zero.push(start_lba);
                }
                recovery.empty_slots_reclaimed = recovery.empty_slots_reclaimed.saturating_add(1);
                recovery.reconciled_slots = recovery.reconciled_slots.saturating_add(1);
            }
            if let Some(last) = last_non_empty {
                let last_seq = next_table.slots[live_indices[last]].seq;
                next_table.next_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Corrupt("next_seq overflow".into()))?;
            }
            commit_table_raw(&mut device, &geom, &mut table, next_table, &mut fua_writes)?;
            for start_lba in to_zero {
                zero_units_raw(
                    &mut device,
                    unit_bytes,
                    start_lba,
                    geom.segment_units,
                    &mut fua_writes,
                    &mut zeroed_units,
                )?;
            }
        }

        // 7. Execute tail-recovery steps for kept segments (`0..kept_len`).
        let mut last_seg_mark_end: Option<u32> = None;
        for step in steps {
            match step {
                Step::Remove { seg } => {
                    if seg < kept_len {
                        return Err(StoreError::Corrupt(format!(
                            "recovery requested removal of non-empty segment index {seg}"
                        )));
                    }
                }
                Step::Shorten { seg, units } => {
                    if seg >= kept_len {
                        continue;
                    }
                    let slot_idx = live_indices[seg];
                    let seg_batches = &per_seg[seg];
                    let (Some(first_b), Some(last_b)) = (seg_batches.first(), seg_batches.last())
                    else {
                        return Err(StoreError::Corrupt(
                            "shorten target segment unexpectedly empty".into(),
                        ));
                    };
                    let mut next_table = table.clone();
                    let slot = &mut next_table.slots[slot_idx];
                    slot.state = SlotState::Active;
                    slot.valid_units = units;
                    slot.base_lsn = first_b.header.first.0;
                    slot.base_chain_hash = first_b.header.parent;
                    slot.last_lsn = last_b.header.last().0;
                    slot.last_chain_hash = last_b.chain_hash();
                    commit_table_raw(&mut device, &geom, &mut table, next_table, &mut fua_writes)?;
                    recovery.steps_executed = recovery.steps_executed.saturating_add(1);
                }
                Step::Marks { seg, at, marks } => {
                    if seg >= kept_len || marks.is_empty() {
                        continue;
                    }
                    let slot_idx = live_indices[seg];
                    let start_lba = table.slots[slot_idx].start_lba;
                    let write_lba = start_lba
                        .checked_add(u64::from(at))
                        .ok_or_else(|| StoreError::Corrupt("mark write LBA overflow".into()))?;
                    let mark_count = u32::try_from(marks.len())
                        .map_err(|_| StoreError::Corrupt("mark count overflow".into()))?;
                    let end = at
                        .checked_add(mark_count)
                        .ok_or_else(|| StoreError::Corrupt("mark end unit overflow".into()))?;
                    if end > geom.segment_units {
                        return Err(StoreError::Corrupt(
                            "recovery marks exceed segment unit capacity".into(),
                        ));
                    }
                    let byte_len = marks
                        .len()
                        .checked_mul(unit_usize)
                        .ok_or_else(|| StoreError::Corrupt("mark buffer size overflow".into()))?;
                    let mut buf = Vec::new();
                    buf.try_reserve_exact(byte_len)
                        .map_err(|_| crate::util::out_of_memory(byte_len))?;
                    for m in &marks {
                        m.encode(layout, &mut buf);
                    }
                    device.write_units_fua(write_lba, &buf)?;
                    fua_writes = fua_writes.saturating_add(1);
                    recovery.steps_executed = recovery.steps_executed.saturating_add(1);
                    if Some(seg) == last_non_empty {
                        last_seg_mark_end = Some(end);
                    }
                }
                Step::Fill { seg, from } => {
                    if seg >= kept_len {
                        continue;
                    }
                    let slot_idx = live_indices[seg];
                    let start_lba = table.slots[slot_idx].start_lba;
                    let count = geom.segment_units.saturating_sub(from);
                    if count > 0 {
                        let fill_lba = start_lba
                            .checked_add(u64::from(from))
                            .ok_or_else(|| StoreError::Corrupt("fill write LBA overflow".into()))?;
                        zero_units_raw(
                            &mut device,
                            unit_bytes,
                            fill_lba,
                            count,
                            &mut fua_writes,
                            &mut zeroed_units,
                        )?;
                    }
                    if table.slots[slot_idx].valid_units != geom.segment_units {
                        let mut next_table = table.clone();
                        next_table.slots[slot_idx].valid_units = geom.segment_units;
                        commit_table_raw(
                            &mut device,
                            &geom,
                            &mut table,
                            next_table,
                            &mut fua_writes,
                        )?;
                    }
                    recovery.steps_executed = recovery.steps_executed.saturating_add(1);
                }
                Step::Header {
                    seg,
                    first,
                    prev_chain_hash,
                } => {
                    if seg >= kept_len {
                        continue;
                    }
                    let slot_idx = live_indices[seg];
                    let slot = table.slots[slot_idx];
                    let hdr = ReplicaSegment {
                        seq: slot.seq,
                        first: Lsn(first),
                        size: seg_bytes,
                        cluster_id: sb.cluster_id,
                        prev_chain_hash,
                    };
                    let mut buf = Vec::new();
                    buf.try_reserve_exact(unit_usize)
                        .map_err(|_| crate::util::out_of_memory(unit_usize))?;
                    hdr.encode(layout, &mut buf);
                    device.write_units_fua(slot.start_lba, &buf)?;
                    fua_writes = fua_writes.saturating_add(1);
                    recovery.steps_executed = recovery.steps_executed.saturating_add(1);
                }
            }
        }

        // 8. Reconcile final tail position, missing closing mark on a Sealed
        //    last slot, and stale slot metadata in the segment table.
        let tail = if let Some(last_seg) = last_non_empty {
            let slot_idx = live_indices[last_seg];
            let slot = table.slots[slot_idx];
            let candidate_tail = if kept_len == live_indices.len() {
                classed_tail.and_then(|(s, u)| (s == last_seg).then_some(u))
            } else if has_closing_mark(&scans[last_seg], seg_bytes) {
                None
            } else if let Some(u) = classed_tail.and_then(|(s, u)| (s == last_seg).then_some(u)) {
                Some(u)
            } else {
                let sealed_end = last_sealed_end(&scans[last_seg]);
                let end = last_seg_mark_end.map_or(sealed_end, |m| m.max(sealed_end));
                (end < geom.segment_units).then_some(end)
            };
            if slot.state == SlotState::Sealed {
                if let Some(at) = candidate_tail
                    && let Some(last_b) = per_seg[last_seg].last()
                {
                    let closing = make_mark(
                        unit_bytes,
                        slot.seq,
                        at,
                        geom.segment_units,
                        last_b.header.last().0,
                        last_b.chain_hash(),
                        Vec::new(),
                    )?;
                    let mut buf = Vec::new();
                    buf.try_reserve_exact(unit_usize)
                        .map_err(|_| crate::util::out_of_memory(unit_usize))?;
                    closing.encode(layout, &mut buf);
                    let write_lba = slot
                        .start_lba
                        .checked_add(u64::from(at))
                        .ok_or_else(|| StoreError::Corrupt("closing mark LBA overflow".into()))?;
                    device.write_units_fua(write_lba, &buf)?;
                    fua_writes = fua_writes.saturating_add(1);
                    recovery.steps_executed = recovery.steps_executed.saturating_add(1);
                    recovery.reconciled_slots = recovery.reconciled_slots.saturating_add(1);
                }
                None
            } else {
                candidate_tail
            }
        } else {
            None
        };

        if let Some(last_seg) = last_non_empty {
            let mut next_table = table.clone();
            let mut dirty = false;
            for seg_pos in 0..=last_seg {
                let slot_idx = live_indices[seg_pos];
                let seg_batches = &per_seg[seg_pos];
                let (Some(first_b), Some(last_b)) = (seg_batches.first(), seg_batches.last())
                else {
                    return Err(StoreError::Corrupt(
                        "kept segment unexpectedly empty".into(),
                    ));
                };
                let expected_state = if seg_pos < last_seg || tail.is_none() {
                    SlotState::Sealed
                } else {
                    SlotState::Active
                };
                let slot = &mut next_table.slots[slot_idx];
                let expected_base = first_b.header.first.0;
                let expected_base_hash = first_b.header.parent;
                let expected_last = last_b.header.last().0;
                let expected_last_hash = last_b.chain_hash();
                if slot.state != expected_state
                    || slot.valid_units != geom.segment_units
                    || slot.base_lsn != expected_base
                    || slot.base_chain_hash != expected_base_hash
                    || slot.last_lsn != expected_last
                    || slot.last_chain_hash != expected_last_hash
                {
                    slot.state = expected_state;
                    slot.valid_units = geom.segment_units;
                    slot.base_lsn = expected_base;
                    slot.base_chain_hash = expected_base_hash;
                    slot.last_lsn = expected_last;
                    slot.last_chain_hash = expected_last_hash;
                    recovery.reconciled_slots = recovery.reconciled_slots.saturating_add(1);
                    dirty = true;
                }
            }
            let expected_next_seq = next_table.slots[live_indices[last_seg]]
                .seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Corrupt("next_seq overflow".into()))?;
            if next_table.next_seq != expected_next_seq {
                next_table.next_seq = expected_next_seq;
                dirty = true;
            }
            if dirty {
                commit_table_raw(&mut device, &geom, &mut table, next_table, &mut fua_writes)?;
            }
        }

        // 9. Build in-memory segment list and visible LSN index.
        let mut segments = Vec::with_capacity(kept_len);
        let mut index = BTreeMap::new();
        let mut last = None;
        for (seg_pos, seg_batches) in per_seg.into_iter().take(kept_len).enumerate() {
            let slot_idx = live_indices[seg_pos];
            let slot = table.slots[slot_idx];
            let first_lsn = seg_batches
                .first()
                .map_or(slot.base_lsn, |b| b.header.first.0);
            for b in &seg_batches {
                last = Some((b.header.last().0, b.chain_hash()));
                if b.header.last().0 > table.base_lsn {
                    index.insert(b.header.first.0, *b);
                }
            }
            segments.push(LiveSegment {
                slot_index: slot_idx,
                seq: slot.seq,
                start_lba: slot.start_lba,
                first_lsn,
                batches: seg_batches,
            });
        }
        recovery.batches_recovered = index.len() as u64;

        let stats = BlockStoreStats {
            fua_writes,
            zeroed_units,
            recovery,
            ..BlockStoreStats::default()
        };
        Ok(Self {
            device,
            layout,
            superblock: sb,
            table,
            segments,
            index,
            tail,
            last,
            stats,
            stopped: false,
        })
    }

    /// Runs a strictly read-only inspection of `device` with default options
    /// (skipping full `Free`-slot zero scans), delegating to
    /// [`dump_device_summary`].
    pub fn inspect(device: &D, secret: Option<LogSecret>) -> Result<DeviceInspection, StoreError> {
        dump_device_summary(device, secret)
    }

    /// Runs a strictly read-only inspection of `device` using explicit
    /// [`InspectOptions`], delegating to [`dump_device_summary_with`].
    pub fn inspect_with(
        device: &D,
        secret: Option<LogSecret>,
        options: InspectOptions,
    ) -> Result<DeviceInspection, StoreError> {
        dump_device_summary_with(device, secret, options)
    }

    /// Appends one standalone format-2 batch (as encoded by
    /// [`zr_wal::encode_batch`]) durably using aligned FUA writes.
    ///
    /// Automatically seals the active segment and rotates into a freshly zeroed
    /// `Free` slot when the batch does not fit the remaining units. If rotation
    /// is needed and no `Free` slot exists, returns [`StoreError::Full`]
    /// without mutating the device or stopping the store.
    pub fn append(&mut self, batch: &[u8]) -> Result<BlockBatchInfo, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        let (header, mark) =
            check_replica_batch_mark(batch).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let batch_hash = batch_header_hash_for(&header, mark);
        let geom = self.superblock.geometry;
        let units = self.layout.frame_units(batch.len());
        if units == 0 || !frame_fits(1, units, geom.segment_units) {
            return Err(StoreError::Invalid(format!(
                "batch of {} bytes ({units} units) does not fit in segment of {} units",
                batch.len(),
                geom.segment_units
            )));
        }

        // Verify strict LSN and chain-hash continuity before touching disk.
        let (expected_first, expected_parent) = match self.last {
            Some((last_lsn, last_hash)) => {
                let next = last_lsn
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Invalid("LSN space exhausted".into()))?;
                (next, last_hash)
            }
            None if self.table.base_lsn > 0 => {
                let next = self
                    .table
                    .base_lsn
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Invalid("LSN space exhausted".into()))?;
                (next, self.table.base_chain_hash)
            }
            None => (1, 0),
        };
        if header.first.0 != expected_first {
            return Err(StoreError::Invalid(format!(
                "batch starts at LSN {}, expected {expected_first}",
                header.first.0
            )));
        }
        if header.parent != expected_parent {
            return Err(StoreError::Invalid(format!(
                "batch parent hash {:#018x} does not match expected {expected_parent:#018x}",
                header.parent
            )));
        }
        let prev_lsn = expected_first - 1;

        // Decide whether we stay in the current Active segment or rotate.
        let stay_at = match (self.segments.last(), self.tail) {
            (Some(seg), Some(at)) => {
                let far = header.first.0.saturating_sub(seg.first_lsn) > u64::from(u32::MAX);
                (!far && frame_fits(at, units, geom.segment_units)).then_some(at)
            }
            _ => None,
        };

        let unit_usize = self.layout.unit();
        let seg_bytes = geom
            .segment_bytes()
            .ok_or_else(|| StoreError::Invalid("segment byte length overflow".into()))?;

        // Phase 1: validate every arithmetic check and pre-allocate/encode
        // every write buffer BEFORE issuing any device write. Any failure here
        // leaves the device untouched and the store running.
        struct PreparedRotation {
            closing: Option<(u64, Vec<u8>)>,
            new_start_lba: u64,
            zeros: Vec<u8>,
            chunk_units: usize,
            next_table: SegmentTable,
            tb_a: Vec<u8>,
            tb_b: Vec<u8>,
            rotated: bool,
        }

        let (fresh, slot_index, seq, start_lba, mark_at, rotation) = if let Some(at) = stay_at {
            let Some(seg) = self.segments.last() else {
                return Err(StoreError::Invalid("missing active segment".into()));
            };
            (false, seg.slot_index, seg.seq, seg.start_lba, at, None)
        } else {
            let Some(free_idx) = self.table.select_free_slot() else {
                return Err(StoreError::Full("no free segment slots available".into()));
            };
            let new_seq = self.table.next_seq;
            let next_seq_after = new_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Invalid("segment sequence space exhausted".into()))?;
            let next_table_gen =
                self.table.generation.checked_add(1).ok_or_else(|| {
                    StoreError::Invalid("segment table generation overflow".into())
                })?;

            let mut closing: Option<(u64, Vec<u8>)> = None;
            let mut sealing_active: Option<(usize, u64, u64)> = None;
            if let (Some(prev_seg), Some(close_at)) = (self.segments.last(), self.tail)
                && let Some(prev_last_b) = prev_seg.batches.last()
            {
                let close_mark = make_mark(
                    geom.unit_bytes,
                    prev_seg.seq,
                    close_at,
                    geom.segment_units,
                    prev_last_b.header.last().0,
                    prev_last_b.chain_hash(),
                    Vec::new(),
                )?;
                let close_lba = prev_seg
                    .start_lba
                    .checked_add(u64::from(close_at))
                    .ok_or_else(|| StoreError::Invalid("closing mark LBA overflow".into()))?;
                let mut cbuf = Vec::new();
                cbuf.try_reserve_exact(unit_usize)
                    .map_err(|_| crate::util::out_of_memory(unit_usize))?;
                close_mark.encode(self.layout, &mut cbuf);
                closing = Some((close_lba, cbuf));
                sealing_active = Some((
                    prev_seg.slot_index,
                    prev_last_b.header.last().0,
                    prev_last_b.chain_hash(),
                ));
            }

            let new_start_lba = self.table.slots[free_idx].start_lba;
            new_start_lba
                .checked_add(u64::from(geom.segment_units))
                .ok_or_else(|| StoreError::Invalid("zero-fill LBA overflow".into()))?;
            let max_chunk_units = (ZERO_CHUNK_BYTES / unit_usize).max(1);
            let chunk_units = max_chunk_units.min(geom.segment_units as usize);
            let zero_bytes = chunk_units
                .checked_mul(unit_usize)
                .ok_or_else(|| StoreError::Invalid("zero chunk byte length overflow".into()))?;
            let zeros = zeroed(zero_bytes)?;

            let mut next_table = self.table.clone();
            if let Some((prev_slot_idx, prev_end, prev_hash)) = sealing_active {
                let prev_slot = &mut next_table.slots[prev_slot_idx];
                prev_slot.state = SlotState::Sealed;
                prev_slot.valid_units = geom.segment_units;
                prev_slot.last_lsn = prev_end;
                prev_slot.last_chain_hash = prev_hash;
            }
            next_table.slots[free_idx].mark_active(new_seq, header.first.0, header.parent)?;
            next_table.next_seq = next_seq_after;
            next_table.generation = next_table_gen;
            next_table.copy_index = 0;
            let tb_a = next_table.encode(&geom, 0)?;
            let tb_b = next_table.encode(&geom, 1)?;

            (
                true,
                free_idx,
                new_seq,
                new_start_lba,
                1u32,
                Some(PreparedRotation {
                    closing,
                    new_start_lba,
                    zeros,
                    chunk_units,
                    next_table,
                    tb_a,
                    tb_b,
                    rotated: sealing_active.is_some(),
                }),
            )
        };

        // Pre-compute and encode Write 1 ([header?] + head mark + sealed frame)
        // and Write 2 (covering mark) before issuing any device write.
        let frame_at = mark_at
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("frame unit offset overflow".into()))?;
        let cover_at = frame_at
            .checked_add(units)
            .ok_or_else(|| StoreError::Invalid("covering mark unit offset overflow".into()))?;
        let next_tail = cover_at
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("tail unit offset overflow".into()))?;
        if next_tail > geom.segment_units {
            return Err(StoreError::Invalid(
                "append exceeds segment unit capacity".into(),
            ));
        }
        let w1_rel = if fresh { 0u32 } else { mark_at };
        let w1_lba = start_lba
            .checked_add(u64::from(w1_rel))
            .ok_or_else(|| StoreError::Invalid("frame write LBA overflow".into()))?;
        let w2_lba = start_lba
            .checked_add(u64::from(cover_at))
            .ok_or_else(|| StoreError::Invalid("covering mark write LBA overflow".into()))?;
        let frame_lba = start_lba
            .checked_add(u64::from(frame_at))
            .ok_or_else(|| StoreError::Invalid("frame LBA overflow".into()))?;

        let write1_units = (units as usize)
            .checked_add(if fresh { 2 } else { 1 })
            .ok_or_else(|| StoreError::Invalid("append unit count overflow".into()))?;
        let write1_bytes = write1_units
            .checked_mul(unit_usize)
            .ok_or_else(|| StoreError::Invalid("append byte count overflow".into()))?;
        let mut w1 = Vec::new();
        w1.try_reserve_exact(write1_bytes)
            .map_err(|_| crate::util::out_of_memory(write1_bytes))?;
        if fresh {
            ReplicaSegment {
                seq,
                first: header.first,
                size: seg_bytes,
                cluster_id: self.superblock.cluster_id,
                prev_chain_hash: header.parent,
            }
            .encode(self.layout, &mut w1);
        }
        let head_mark = make_mark(
            geom.unit_bytes,
            seq,
            mark_at,
            cover_at,
            prev_lsn,
            header.parent,
            Vec::new(),
        )?;
        head_mark.encode(self.layout, &mut w1);
        encode_replica_frame_with_mark(&mut w1, self.layout, batch)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;

        let cover_mark = make_mark(
            geom.unit_bytes,
            seq,
            cover_at,
            next_tail,
            header.last().0,
            batch_hash,
            vec![HeaderCopy {
                unit: frame_at,
                header,
                mark,
            }],
        )?;
        let mut w2 = Vec::new();
        w2.try_reserve_exact(unit_usize)
            .map_err(|_| crate::util::out_of_memory(unit_usize))?;
        cover_mark.encode(self.layout, &mut w2);

        // Phase 2: execute pre-encoded FUA writes only; every failure latches
        // `self.stopped = true` inside `write_fua` with zero retries.
        let mut rotated = false;
        if let Some(rot) = rotation {
            if let Some((close_lba, cbuf)) = rot.closing {
                self.write_fua(close_lba, &cbuf)?;
            }
            let mut done = 0u32;
            while done < geom.segment_units {
                let take = ((geom.segment_units - done) as usize).min(rot.chunk_units);
                let lba = rot.new_start_lba + u64::from(done);
                self.write_fua(lba, &rot.zeros[..take * unit_usize])?;
                self.stats.zeroed_units = self.stats.zeroed_units.saturating_add(take as u64);
                done += take as u32;
            }
            self.write_fua(geom.table_a_lba, &rot.tb_a)?;
            self.write_fua(geom.table_b_lba, &rot.tb_b)?;
            self.table = rot.next_table;
            rotated = rot.rotated;
        }

        self.write_fua(w1_lba, &w1)?;
        self.write_fua(w2_lba, &w2)?;

        let info = BlockBatchInfo {
            seq,
            slot_index: slot_index as u32,
            unit_offset: frame_at,
            units,
            lba: frame_lba,
            header,
            mark,
        };
        if fresh {
            self.segments.push(LiveSegment {
                slot_index,
                seq,
                start_lba,
                first_lsn: header.first.0,
                batches: vec![info],
            });
            if rotated {
                self.stats.rotations = self.stats.rotations.saturating_add(1);
            }
        } else if let Some(seg) = self.segments.last_mut() {
            seg.batches.push(info);
        }
        self.index.insert(header.first.0, info);
        self.tail = (next_tail < geom.segment_units).then_some(next_tail);
        self.last = Some((header.last().0, batch_hash));
        self.stats.appends = self.stats.appends.saturating_add(1);
        Ok(info)
    }

    /// Reads and verifies the standalone format-2 batch containing record `lsn`.
    ///
    /// Returns [`StoreError::NotFound`] if `lsn` has been released or was never
    /// written, and [`StoreError::Corrupt`] if on-disk checksums, padding, or
    /// header fields fail validation.
    pub fn read_batch(&self, lsn: Lsn) -> Result<Vec<u8>, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        if lsn.0 == 0 || lsn.0 <= self.table.base_lsn {
            return Err(StoreError::NotFound);
        }
        let Some((_, info)) = self.index.range(..=lsn.0).next_back() else {
            return Err(StoreError::NotFound);
        };
        if lsn.0 > info.header.last().0 {
            return Err(StoreError::NotFound);
        }
        self.read_frame_checked(info)
    }

    /// Reads and verifies every visible batch (with `last > base_lsn`) stored
    /// in live segment `seq`, in ascending LSN order.
    pub fn read_segment_batches(
        &self,
        seq: u64,
    ) -> Result<Vec<(BlockBatchInfo, Vec<u8>)>, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        let Some(seg) = self.segments.iter().find(|s| s.seq == seq) else {
            return Err(StoreError::NotFound);
        };
        let mut out = Vec::new();
        for info in &seg.batches {
            if info.header.last().0 > self.table.base_lsn {
                let bytes = self.read_frame_checked(info)?;
                out.push((*info, bytes));
            }
        }
        Ok(out)
    }

    /// Reads the raw `segment_units * unit_bytes` format-4 segment image for
    /// live segment `seq` directly from the data area.
    pub fn read_segment_raw(&self, seq: u64) -> Result<Vec<u8>, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        let Some(seg) = self.segments.iter().find(|s| s.seq == seq) else {
            return Err(StoreError::NotFound);
        };
        let seg_bytes = self
            .superblock
            .geometry
            .segment_bytes()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| StoreError::Invalid("segment byte length overflows usize".into()))?;
        let mut buf = zeroed(seg_bytes)?;
        self.device.read_units(seg.start_lba, &mut buf)?;
        Ok(buf)
    }

    /// Explicitly seals the currently `Active` segment by writing its closing
    /// completion mark and transitioning its table slot to [`SlotState::Sealed`].
    ///
    /// Returns `Ok(Some(seq))` when a segment was sealed, or `Ok(None)` if the
    /// store is empty or its newest segment is already sealed.
    pub fn seal_active(&mut self) -> Result<Option<u64>, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        let Some(last_seg) = self.segments.last() else {
            return Ok(None);
        };
        let slot_idx = last_seg.slot_index;
        let seq = last_seg.seq;
        let start_lba = last_seg.start_lba;
        if self.table.slots[slot_idx].state == SlotState::Sealed {
            return Ok(None);
        }
        let Some(last_b) = last_seg.batches.last().copied() else {
            return Ok(None);
        };
        let geom = self.superblock.geometry;
        if let Some(close_at) = self.tail {
            let closing = make_mark(
                geom.unit_bytes,
                seq,
                close_at,
                geom.segment_units,
                last_b.header.last().0,
                last_b.chain_hash(),
                Vec::new(),
            )?;
            let mut buf = Vec::new();
            buf.try_reserve_exact(self.layout.unit())
                .map_err(|_| crate::util::out_of_memory(self.layout.unit()))?;
            closing.encode(self.layout, &mut buf);
            let close_lba = start_lba
                .checked_add(u64::from(close_at))
                .ok_or_else(|| StoreError::Invalid("closing mark LBA overflow".into()))?;
            self.write_fua(close_lba, &buf)?;
        }
        let mut next_table = self.table.clone();
        let slot = &mut next_table.slots[slot_idx];
        slot.state = SlotState::Sealed;
        slot.valid_units = geom.segment_units;
        slot.last_lsn = last_b.header.last().0;
        slot.last_chain_hash = last_b.chain_hash();
        self.commit_table(next_table)?;
        self.tail = None;
        self.stats.seals = self.stats.seals.saturating_add(1);
        Ok(Some(seq))
    }

    /// Releases all batches at or before `upto`, advancing the durable floor
    /// (`base_lsn`, `base_chain_hash`) and recycling every whole segment whose
    /// batches are all `<= upto`.
    ///
    /// Released slots bump their `write_generation` in the segment table first
    /// and are then durably zeroed so stale frames cannot resurrect on crash.
    pub fn release(&mut self, upto: Lsn) -> Result<ReleaseReport, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        if upto.0 <= self.table.base_lsn {
            return Ok(ReleaseReport::default());
        }
        let Some((last_lsn, _)) = self.last else {
            return Err(StoreError::Invalid(format!(
                "cannot release up to {upto} on an empty store"
            )));
        };
        if upto.0 > last_lsn {
            return Err(StoreError::Invalid(format!(
                "cannot release up to {upto} past last LSN {last_lsn}"
            )));
        }
        let Some((_, target)) = self.index.range(..=upto.0).next_back() else {
            return Err(StoreError::Invalid(format!(
                "release position {upto} not found in live index"
            )));
        };
        if target.header.last() != upto {
            return Err(StoreError::Invalid(format!(
                "release position {upto} splits batch {}..={}",
                target.header.first.0,
                target.header.last().0
            )));
        }
        let new_base_hash = target.chain_hash();
        let drop_segs = self
            .segments
            .iter()
            .take_while(|seg| {
                seg.batches
                    .last()
                    .is_some_and(|b| b.header.last().0 <= upto.0)
            })
            .count();

        let mut next_table = self.table.clone();
        next_table.base_lsn = upto.0;
        next_table.base_chain_hash = new_base_hash;
        let mut to_zero = Vec::with_capacity(drop_segs);
        for seg in &self.segments[..drop_segs] {
            next_table.slots[seg.slot_index].mark_free()?;
            to_zero.push(seg.start_lba);
        }
        // Keep surviving Active segment's table last_lsn consistent (> base_lsn).
        if let Some(last_seg) = self.segments.get(drop_segs..).and_then(|s| s.last())
            && let Some(last_b) = last_seg.batches.last()
        {
            let slot = &mut next_table.slots[last_seg.slot_index];
            if slot.last_lsn < last_b.header.last().0 {
                slot.last_lsn = last_b.header.last().0;
                slot.last_chain_hash = last_b.chain_hash();
            }
        }
        self.commit_table(next_table)?;

        let seg_units = self.superblock.geometry.segment_units;
        for start_lba in to_zero {
            self.zero_units(start_lba, seg_units)?;
        }

        let before = self.index.len();
        self.index.retain(|_, info| info.header.last().0 > upto.0);
        let batches_hidden = (before - self.index.len()) as u64;
        self.segments.drain(..drop_segs);
        if self.segments.is_empty() {
            self.tail = None;
            self.last = None;
        }
        let slots_freed = drop_segs as u32;
        self.stats.releases = self.stats.releases.saturating_add(1);
        self.stats.slots_recycled = self
            .stats
            .slots_recycled
            .saturating_add(u64::from(slots_freed));
        Ok(ReleaseReport {
            batches_hidden,
            slots_freed,
        })
    }

    /// Durably truncates the tail of the log so no batch after `after` remains.
    ///
    /// Returns the number of batches removed. Calling with `after` at or above
    /// the current last LSN is a no-op returning `Ok(0)`. Fails with
    /// [`StoreError::Invalid`] if `after < base_lsn` or if `after` falls inside
    /// a multi-record batch.
    pub fn truncate_after(&mut self, after: Lsn) -> Result<u64, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        if after.0 < self.table.base_lsn {
            return Err(StoreError::Invalid(format!(
                "cannot truncate to {after} below released base LSN {}",
                self.table.base_lsn
            )));
        }
        let Some((last_lsn, _)) = self.last else {
            return Ok(0);
        };
        if after.0 >= last_lsn {
            return Ok(0);
        }

        let geom = self.superblock.geometry;
        // Truncate the entire visible log back to `base_lsn`.
        if after.0 == self.table.base_lsn {
            let mut next_table = self.table.clone();
            let mut to_zero = Vec::with_capacity(self.segments.len());
            for seg in self.segments.iter().rev() {
                next_table.slots[seg.slot_index].mark_free()?;
                to_zero.push(seg.start_lba);
            }
            self.commit_table(next_table)?;
            for start_lba in to_zero {
                self.zero_units(start_lba, geom.segment_units)?;
            }
            let removed = self.index.len() as u64;
            let freed = self.segments.len() as u64;
            self.segments.clear();
            self.index.clear();
            self.tail = None;
            self.last = None;
            self.stats.truncations = self.stats.truncations.saturating_add(1);
            self.stats.batches_truncated = self.stats.batches_truncated.saturating_add(removed);
            self.stats.slots_recycled = self.stats.slots_recycled.saturating_add(freed);
            return Ok(removed);
        }

        // Locate the exact segment and batch whose `last() == after`.
        let mut found: Option<(usize, usize)> = None;
        for (si, seg) in self.segments.iter().enumerate() {
            for (bi, info) in seg.batches.iter().enumerate() {
                if (info.header.first.0..=info.header.last().0).contains(&after.0) {
                    if after.0 != info.header.last().0 {
                        return Err(StoreError::Invalid(format!(
                            "truncate position {after} splits batch {}..={}",
                            info.header.first.0,
                            info.header.last().0
                        )));
                    }
                    found = Some((si, bi));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((si, bi)) = found else {
            return Err(StoreError::Invalid(format!(
                "truncate position {after} does not match any batch boundary"
            )));
        };

        let kept_info = self.segments[si].batches[bi];
        let kept_last = kept_info.header.last().0;
        let kept_hash = kept_info.chain_hash();
        let keep_segs = si + 1;
        let drop_trailing: Vec<(usize, u64)> = self.segments[keep_segs..]
            .iter()
            .rev()
            .map(|s| (s.slot_index, s.start_lba))
            .collect();
        let cut_mid_seg = bi + 1 < self.segments[si].batches.len();

        let target_slot_idx = self.segments[si].slot_index;
        let target_seq = self.segments[si].seq;
        let target_start_lba = self.segments[si].start_lba;
        let next_seq_after = target_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("next_seq overflow".into()))?;

        let new_tail = if !cut_mid_seg {
            // Cut lands exactly at the end of segment `si`: drop trailing segments only.
            let mut next_table = self.table.clone();
            for &(slot_idx, _) in &drop_trailing {
                next_table.slots[slot_idx].mark_free()?;
            }
            next_table.next_seq = next_seq_after;
            self.commit_table(next_table)?;
            for &(_, start_lba) in &drop_trailing {
                self.zero_units(start_lba, geom.segment_units)?;
            }
            // Segment `si` was followed by trailing segments, so it is already Sealed.
            if self.table.slots[target_slot_idx].state == SlotState::Sealed {
                None
            } else {
                self.tail
            }
        } else {
            // Cut lands strictly inside segment `si`: shorten via `valid_units`,
            // write two end marks, zero the remainder (and any trailing slots),
            // then restore `valid_units = segment_units`.
            let cut_at = self.segments[si].batches[bi + 1].unit_offset;
            let mark_count = geom.segment_units.saturating_sub(cut_at).min(2);
            let fill_from = cut_at
                .checked_add(mark_count)
                .ok_or_else(|| StoreError::Invalid("truncate mark end overflow".into()))?;
            let mut marks_buf = Vec::new();
            let mark_bytes = (mark_count as usize)
                .checked_mul(self.layout.unit())
                .ok_or_else(|| StoreError::Invalid("truncate mark buffer overflow".into()))?;
            marks_buf
                .try_reserve_exact(mark_bytes)
                .map_err(|_| crate::util::out_of_memory(mark_bytes))?;
            for pos in cut_at..fill_from {
                let m = make_mark(
                    geom.unit_bytes,
                    target_seq,
                    pos,
                    pos + 1,
                    kept_last,
                    kept_hash,
                    Vec::new(),
                )?;
                m.encode(self.layout, &mut marks_buf);
            }

            let mut shorten_table = self.table.clone();
            for &(slot_idx, _) in &drop_trailing {
                shorten_table.slots[slot_idx].mark_free()?;
            }
            let slot = &mut shorten_table.slots[target_slot_idx];
            slot.state = SlotState::Active;
            slot.valid_units = cut_at;
            slot.last_lsn = kept_last;
            slot.last_chain_hash = kept_hash;
            shorten_table.next_seq = next_seq_after;
            self.commit_table(shorten_table)?;

            if !marks_buf.is_empty() {
                let mark_lba = target_start_lba
                    .checked_add(u64::from(cut_at))
                    .ok_or_else(|| StoreError::Invalid("truncate mark LBA overflow".into()))?;
                self.write_fua(mark_lba, &marks_buf)?;
            }
            let zero_len = geom.segment_units.saturating_sub(fill_from);
            if zero_len > 0 {
                let zero_lba = target_start_lba
                    .checked_add(u64::from(fill_from))
                    .ok_or_else(|| StoreError::Invalid("truncate zero LBA overflow".into()))?;
                self.zero_units(zero_lba, zero_len)?;
            }
            for &(_, start_lba) in &drop_trailing {
                self.zero_units(start_lba, geom.segment_units)?;
            }

            let mut restore_table = self.table.clone();
            let restored = &mut restore_table.slots[target_slot_idx];
            restored.valid_units = geom.segment_units;
            if fill_from >= geom.segment_units {
                restored.state = SlotState::Sealed;
            }
            self.commit_table(restore_table)?;

            (fill_from < geom.segment_units).then_some(fill_from)
        };

        let before = self.index.len();
        self.index.retain(|_, info| info.header.last().0 <= after.0);
        let removed = (before - self.index.len()) as u64;
        self.segments.truncate(keep_segs);
        self.segments[si].batches.truncate(bi + 1);
        self.tail = new_tail;
        self.last = Some((kept_last, kept_hash));
        self.stats.truncations = self.stats.truncations.saturating_add(1);
        self.stats.batches_truncated = self.stats.batches_truncated.saturating_add(removed);
        self.stats.slots_recycled = self
            .stats
            .slots_recycled
            .saturating_add(drop_trailing.len() as u64);
        Ok(removed)
    }

    /// Updates the replica consensus metadata in both superblock copies,
    /// bumping the superblock generation by 1 and returning the new generation.
    ///
    /// Writes copy A (FUA) first and copy B (FUA) second while copy B remains
    /// intact at the prior generation during copy A's write.
    pub fn update_cluster_meta(&mut self, meta: ClusterMeta) -> Result<u64, StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        meta.validate().map_err(StoreError::Invalid)?;
        let next_gen = self
            .superblock
            .generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("superblock generation overflow".into()))?;
        let mut next = self.superblock;
        next.generation = next_gen;
        next.meta = meta;
        let buf_a = next.encode(0)?;
        let buf_b = next.encode(1)?;
        self.write_fua(SUPERBLOCK_A_LBA, &buf_a)?;
        self.write_fua(SUPERBLOCK_B_LBA, &buf_b)?;
        next.copy_index = 0;
        self.superblock = next;
        Ok(next_gen)
    }

    /// Issues an explicit device flush barrier. On failure, permanently latches
    /// [`BlockStore::stopped`] without retrying.
    pub fn flush(&mut self) -> Result<(), StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        match self.device.flush() {
            Ok(()) => {
                self.stats.flushes = self.stats.flushes.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.stopped = true;
                Err(StoreError::Io(e))
            }
        }
    }

    /// Returns `true` if a prior write or flush failed and the store now
    /// refuses all further operations until reopened.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Returns the active [`Superblock`].
    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    /// Returns the verified [`BlockGeometry`].
    pub fn geometry(&self) -> BlockGeometry {
        self.superblock.geometry
    }

    /// Returns the last committed [`SegmentTable`].
    pub fn table(&self) -> &SegmentTable {
        &self.table
    }

    /// Returns cumulative operation counters.
    pub fn stats(&self) -> &BlockStoreStats {
        &self.stats
    }

    /// Returns the recovery report captured when this store was opened.
    pub fn recovery(&self) -> &RecoveryReport {
        &self.stats.recovery
    }

    /// Returns the highest released position (`Lsn(0)` when nothing was released).
    pub fn base_lsn(&self) -> Lsn {
        Lsn(self.table.base_lsn)
    }

    /// Returns the chain hash at [`BlockStore::base_lsn`].
    pub fn base_chain_hash(&self) -> u64 {
        self.table.base_chain_hash
    }

    /// Returns the first visible record position, if any batch is live.
    pub fn first_lsn(&self) -> Option<Lsn> {
        self.index.keys().next().copied().map(Lsn)
    }

    /// Returns the last visible record position, if any batch is live.
    pub fn last_lsn(&self) -> Option<Lsn> {
        self.index.values().next_back().map(|b| b.header.last())
    }

    /// Returns the chain hash of the last batch, or `base_chain_hash()` when empty.
    pub fn last_chain_hash(&self) -> u64 {
        self.last
            .map_or(self.table.base_chain_hash, |(_, hash)| hash)
    }

    /// Returns the sequence number of the current `Active` segment, if any.
    pub fn active_seq(&self) -> Option<u64> {
        self.tail.and_then(|_| self.segments.last().map(|s| s.seq))
    }

    /// Returns live segment sequence numbers in ascending order.
    pub fn live_segment_seqs(&self) -> Vec<u64> {
        self.segments.iter().map(|s| s.seq).collect()
    }

    /// Returns the number of currently `Free` segment slots.
    pub fn free_slot_count(&self) -> u32 {
        self.table.free_count()
    }

    /// Returns the number of visible live batches (above `base_lsn`).
    pub fn batch_count(&self) -> usize {
        self.index.len()
    }

    /// Returns metadata for all visible live batches in ascending LSN order.
    pub fn batch_infos(&self) -> Vec<BlockBatchInfo> {
        self.index.values().copied().collect()
    }

    /// Borrows the underlying block device.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Consumes the store and returns the underlying block device.
    pub fn into_device(self) -> D {
        self.device
    }

    fn read_frame_checked(&self, info: &BlockBatchInfo) -> Result<Vec<u8>, StoreError> {
        let byte_len = (info.units as usize)
            .checked_mul(self.layout.unit())
            .ok_or_else(|| StoreError::Corrupt("frame byte length overflow".into()))?;
        let mut raw = zeroed(byte_len)?;
        self.device.read_units(info.lba, &mut raw)?;
        let Some(batch) = replica_frame_batch(&raw, self.layout) else {
            return Err(StoreError::Corrupt(format!(
                "batch at LSN {} (LBA {}) failed frame integrity check",
                info.header.first.0, info.lba
            )));
        };
        let (decoded, decoded_mark) = check_replica_batch_mark(&batch)
            .map_err(|e| StoreError::Corrupt(format!("decoded batch invalid: {e}")))?;
        if decoded != info.header || decoded_mark != info.mark {
            return Err(StoreError::Corrupt(format!(
                "batch header at LBA {} disagrees with store index",
                info.lba
            )));
        }
        Ok(batch)
    }

    fn write_fua(&mut self, lba: u64, data: &[u8]) -> Result<(), StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        match self.device.write_units_fua(lba, data) {
            Ok(()) => {
                self.stats.fua_writes = self.stats.fua_writes.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.stopped = true;
                Err(StoreError::Io(e))
            }
        }
    }

    fn zero_units(&mut self, start_lba: u64, unit_count: u32) -> Result<(), StoreError> {
        if unit_count == 0 {
            return Ok(());
        }
        if self.stopped {
            return Err(stopped("block"));
        }
        let res = zero_units_raw(
            &mut self.device,
            self.superblock.geometry.unit_bytes,
            start_lba,
            unit_count,
            &mut self.stats.fua_writes,
            &mut self.stats.zeroed_units,
        );
        if res.is_err() {
            self.stopped = true;
        }
        res
    }

    fn commit_table(&mut self, next: SegmentTable) -> Result<(), StoreError> {
        if self.stopped {
            return Err(stopped("block"));
        }
        let geom = self.superblock.geometry;
        let res = commit_table_raw(
            &mut self.device,
            &geom,
            &mut self.table,
            next,
            &mut self.stats.fua_writes,
        );
        if res.is_err() {
            self.stopped = true;
        }
        res
    }
}

/// Inspects a block-store device strictly read-only with default options
/// ([`InspectOptions::default`], skipping full `Free`-slot data reads),
/// reporting both superblock copies, both segment table copies, every slot's
/// state and frames, and any integrity or consistency findings matching
/// [`BlockStore::open`].
///
/// When `secret` is `None`, attempts to discover the log secret from a live
/// format-4 segment header whose keyed tag matches `superblock.secret_tag` (or
/// [`LogSecret::PUBLIC`] if its keyed tag matches).
pub fn dump_device_summary<D: BlockDevice + ?Sized>(
    device: &D,
    secret: Option<LogSecret>,
) -> Result<DeviceInspection, StoreError> {
    dump_device_summary_with(device, secret, InspectOptions::default())
}

/// Inspects a block-store device strictly read-only using explicit
/// [`InspectOptions`].
pub fn dump_device_summary_with<D: BlockDevice + ?Sized>(
    device: &D,
    secret: Option<LogSecret>,
    options: InspectOptions,
) -> Result<DeviceInspection, StoreError> {
    let unit_bytes = device.unit_bytes();
    let total_units = device.total_units();
    let unit_usize = check_unit_size(unit_bytes).map_err(|e| StoreError::Invalid(e.to_string()))?;

    let mut findings = Vec::new();
    let sb_a_res = if total_units >= 1 {
        let mut buf = zeroed(unit_usize)?;
        device.read_units(SUPERBLOCK_A_LBA, &mut buf)?;
        Superblock::decode(&buf, 0)
    } else {
        Err("device has zero units".into())
    };
    let sb_b_res = if total_units >= 2 {
        let mut buf = zeroed(unit_usize)?;
        device.read_units(SUPERBLOCK_B_LBA, &mut buf)?;
        Superblock::decode(&buf, 1)
    } else {
        Err("device has fewer than 2 units".into())
    };

    let superblock_a = result_to_status(&sb_a_res, |s| s.generation);
    let superblock_b = result_to_status(&sb_b_res, |s| s.generation);

    let selected_superblock = match (&sb_a_res, &sb_b_res) {
        (Ok(a), Ok(b)) => {
            if a.generation == b.generation {
                if !a.same_payload(b) {
                    findings.push(format!(
                        "superblock copies A and B disagree at generation {}",
                        a.generation
                    ));
                    None
                } else {
                    Some((0, *a))
                }
            } else {
                if !a.same_geometry(b) {
                    findings.push(
                        "superblock copies A and B disagree on geometry across generations".into(),
                    );
                } else {
                    findings.push(format!(
                        "superblock generation mismatch: copy A gen {}, copy B gen {}",
                        a.generation, b.generation
                    ));
                }
                if a.generation > b.generation {
                    Some((0, *a))
                } else {
                    Some((1, *b))
                }
            }
        }
        (Ok(a), Err(eb)) => {
            findings.push(format!("superblock copy B invalid: {eb}"));
            Some((0, *a))
        }
        (Err(ea), Ok(b)) => {
            findings.push(format!("superblock copy A invalid: {ea}"));
            Some((1, *b))
        }
        (Err(ea), Err(eb)) => {
            findings.push(format!("superblock copy A invalid: {ea}"));
            findings.push(format!("superblock copy B invalid: {eb}"));
            None
        }
    };

    let Some((_, sb)) = selected_superblock else {
        return Ok(DeviceInspection {
            device_unit_bytes: unit_bytes,
            device_total_units: total_units,
            superblock_a,
            superblock_b,
            selected_superblock: None,
            table_a: CopyStatus::Invalid {
                reason: "skipped: no valid superblock".into(),
            },
            table_b: CopyStatus::Invalid {
                reason: "skipped: no valid superblock".into(),
            },
            selected_table: None,
            secret_discovered: false,
            secret_tag_matches: None,
            slots: Vec::new(),
            total_frames: 0,
            total_records: 0,
            intact_frames: 0,
            damaged_frames: 0,
            findings,
        });
    };

    let geom = sb.geometry;
    if geom.total_units > total_units {
        findings.push(format!(
            "device has {total_units} units, fewer than formatted {} units",
            geom.total_units
        ));
        return Ok(DeviceInspection {
            device_unit_bytes: unit_bytes,
            device_total_units: total_units,
            superblock_a,
            superblock_b,
            selected_superblock,
            table_a: CopyStatus::Invalid {
                reason: "skipped: device truncated below formatted size".into(),
            },
            table_b: CopyStatus::Invalid {
                reason: "skipped: device truncated below formatted size".into(),
            },
            selected_table: None,
            secret_discovered: false,
            secret_tag_matches: None,
            slots: Vec::new(),
            total_frames: 0,
            total_records: 0,
            intact_frames: 0,
            damaged_frames: 0,
            findings,
        });
    }

    let table_bytes = geom
        .table_bytes()
        .ok_or_else(|| StoreError::Corrupt("segment table byte length overflow".into()))?;
    let mut tbuf_a = zeroed(table_bytes)?;
    let mut tbuf_b = zeroed(table_bytes)?;
    device.read_units(geom.table_a_lba, &mut tbuf_a)?;
    device.read_units(geom.table_b_lba, &mut tbuf_b)?;
    let tb_a_res = SegmentTable::decode(&tbuf_a, &sb, 0);
    let tb_b_res = SegmentTable::decode(&tbuf_b, &sb, 1);
    let table_a = result_to_status(&tb_a_res, |t| t.generation);
    let table_b = result_to_status(&tb_b_res, |t| t.generation);

    let selected_table = match (&tb_a_res, &tb_b_res) {
        (Ok(a), Ok(b)) => {
            if a.generation == b.generation {
                if !a.same_payload(b) {
                    findings.push(format!(
                        "segment table copies A and B disagree at generation {}",
                        a.generation
                    ));
                    None
                } else {
                    Some((0, a.clone()))
                }
            } else {
                findings.push(format!(
                    "segment table generation mismatch: copy A gen {}, copy B gen {}",
                    a.generation, b.generation
                ));
                if a.generation > b.generation {
                    Some((0, a.clone()))
                } else {
                    Some((1, b.clone()))
                }
            }
        }
        (Ok(a), Err(eb)) => {
            findings.push(format!("segment table copy B invalid: {eb}"));
            Some((0, a.clone()))
        }
        (Err(ea), Ok(b)) => {
            findings.push(format!("segment table copy A invalid: {ea}"));
            Some((1, b.clone()))
        }
        (Err(ea), Err(eb)) => {
            findings.push(format!("segment table copy A invalid: {ea}"));
            findings.push(format!("segment table copy B invalid: {eb}"));
            None
        }
    };

    let Some((_, ref table)) = selected_table else {
        return Ok(DeviceInspection {
            device_unit_bytes: unit_bytes,
            device_total_units: total_units,
            superblock_a,
            superblock_b,
            selected_superblock,
            table_a,
            table_b,
            selected_table: None,
            secret_discovered: false,
            secret_tag_matches: None,
            slots: Vec::new(),
            total_frames: 0,
            total_records: 0,
            intact_frames: 0,
            damaged_frames: 0,
            findings,
        });
    };

    // Determine layout/secret (explicit, discovered from a live segment header
    // matching `superblock.secret_tag`, or public if its tag matches).
    let live_indices = table.live_slot_indices();
    let mut unit_buf = zeroed(unit_usize)?;
    let mut secret_discovered = false;
    let resolved_layout = if let Some(s) = secret {
        Layout::new(unit_bytes, s)
    } else {
        let mut found = None;
        let mut first_unmatched = None;
        for &slot_idx in &live_indices {
            let slot = table.slots[slot_idx];
            device.read_units(slot.start_lba, &mut unit_buf)?;
            if let Some((_, u, s)) = ReplicaSegment::inspect(&unit_buf)
                && u == unit_bytes
                && let Some(l) = Layout::new(u, s)
            {
                if compute_secret_tag(l, sb.format_id, sb.cluster_id) == sb.secret_tag {
                    secret_discovered = true;
                    found = Some(l);
                    break;
                }
                first_unmatched.get_or_insert(l);
            }
        }
        if found.is_none()
            && let Some(pub_layout) = Layout::new(unit_bytes, LogSecret::PUBLIC)
            && compute_secret_tag(pub_layout, sb.format_id, sb.cluster_id) == sb.secret_tag
        {
            found = Some(pub_layout);
        }
        if found.is_none()
            && let Some(unmatched) = first_unmatched
        {
            secret_discovered = true;
            found = Some(unmatched);
        }
        found
    };

    let secret_tag_matches = resolved_layout.map(|l| {
        let ok = compute_secret_tag(l, sb.format_id, sb.cluster_id) == sb.secret_tag;
        if !ok {
            push_unique_finding(
                &mut findings,
                "log secret does not match superblock secret tag".into(),
            );
        }
        ok
    });

    let seg_bytes = geom
        .segment_bytes()
        .ok_or_else(|| StoreError::Corrupt("segment byte length overflow".into()))?;
    let mut slots = Vec::with_capacity(table.slots.len());
    let mut scanned_by_slot: BTreeMap<usize, Scanned> = BTreeMap::new();
    let mut total_frames = 0u64;
    let mut total_records = 0u64;
    let mut intact_frames = 0u64;
    let mut damaged_frames = 0u64;

    for (slot_idx, slot) in table.slots.iter().enumerate() {
        if slot.state == SlotState::Free {
            let (all_zero, header) = if options.check_free_slots {
                let zero = range_is_zero(device, unit_bytes, slot.start_lba, slot.unit_count)?;
                let hdr = if zero {
                    None
                } else {
                    device.read_units(slot.start_lba, &mut unit_buf)?;
                    ReplicaSegment::inspect(&unit_buf).map(|(h, _, _)| h)
                };
                (Some(zero), hdr)
            } else {
                (None, None)
            };
            slots.push(SlotInspection {
                slot: *slot,
                header,
                header_foreign: false,
                header_matches_slot: header.is_none(),
                all_zero,
                marks: 0,
                closed_by_mark: false,
                other_units: 0,
                frames: Vec::new(),
            });
            continue;
        }

        device.read_units(slot.start_lba, &mut unit_buf)?;
        let Some(layout) = resolved_layout else {
            let all_zero = range_is_zero(device, unit_bytes, slot.start_lba, slot.valid_units)?;
            if slot.last_lsn > 0 || !all_zero {
                push_unique_finding(
                    &mut findings,
                    format!(
                        "slot {} (seq {}) cannot be frame-checked without log secret",
                        slot.slot_index, slot.seq
                    ),
                );
            } else {
                push_unique_finding(
                    &mut findings,
                    format!(
                        "slot {} (seq {}) is an empty live slot awaiting reclamation",
                        slot.slot_index, slot.seq
                    ),
                );
            }
            slots.push(SlotInspection {
                slot: *slot,
                header: None,
                header_foreign: false,
                header_matches_slot: false,
                all_zero: Some(all_zero),
                marks: 0,
                closed_by_mark: false,
                other_units: 0,
                frames: Vec::new(),
            });
            continue;
        };

        let header_foreign = ReplicaSegment::foreign(&unit_buf, layout);
        if header_foreign {
            push_unique_finding(
                &mut findings,
                format!(
                    "slot {} (seq {}) holds a foreign segment header",
                    slot.slot_index, slot.seq
                ),
            );
        }
        let header = ReplicaSegment::decode(&unit_buf, layout);
        let header_matches_slot = match header {
            Some(ref hdr) => {
                match validate_header_against_slot(hdr, slot, sb.cluster_id, seg_bytes) {
                    Ok(()) => true,
                    Err(StoreError::Corrupt(msg)) => {
                        push_unique_finding(&mut findings, msg);
                        false
                    }
                    Err(e) => return Err(e),
                }
            }
            None => {
                if !header_foreign && (slot.state == SlotState::Sealed || slot.last_lsn > 0) {
                    push_unique_finding(
                        &mut findings,
                        format!(
                            "slot {} (seq {}) is missing a valid segment header",
                            slot.slot_index, slot.seq
                        ),
                    );
                }
                false
            }
        };

        let scan_len = u64::from(slot.valid_units)
            .checked_mul(u64::from(unit_bytes))
            .ok_or_else(|| StoreError::Corrupt("segment scan length overflow".into()))?;
        let scanned = scan_slot(device, layout, geom.segment_units, slot, scan_len)?;
        let mut marks = 0u32;
        let mut other_units = 0u32;
        let mut closed_by_mark = false;
        let mut frames = Vec::new();
        for item in &scanned.items {
            match &item.kind {
                ItemKind::Zero => {}
                ItemKind::Mark(m) => {
                    marks = marks.saturating_add(1);
                    if m.end >= seg_bytes {
                        closed_by_mark = true;
                    }
                }
                ItemKind::Frame {
                    header: fh,
                    mark,
                    whole,
                } => {
                    total_frames = total_frames.saturating_add(1);
                    total_records = total_records.saturating_add(u64::from(fh.count));
                    if *whole {
                        intact_frames = intact_frames.saturating_add(1);
                    } else {
                        damaged_frames = damaged_frames.saturating_add(1);
                        push_unique_finding(
                            &mut findings,
                            format!(
                                "slot {} (seq {}) frame at unit {} (LSN {}) failed integrity check",
                                slot.slot_index, slot.seq, item.at, fh.first.0
                            ),
                        );
                    }
                    frames.push(FrameSummary {
                        unit_offset: item.at,
                        units: item.units,
                        first: fh.first,
                        last: fh.last(),
                        count: fh.count,
                        view: fh.view,
                        hash: batch_header_hash_for(fh, *mark),
                        intact: *whole,
                    });
                }
                ItemKind::Other => {
                    other_units = other_units.saturating_add(item.units);
                }
            }
        }
        if other_units > 0 {
            push_unique_finding(
                &mut findings,
                format!(
                    "slot {} (seq {}) contains {other_units} unsealed non-zero unit(s)",
                    slot.slot_index, slot.seq
                ),
            );
        }
        if slot.valid_units < slot.unit_count {
            push_unique_finding(
                &mut findings,
                format!(
                    "slot {} (seq {}) has shortened valid_units {} < {}",
                    slot.slot_index, slot.seq, slot.valid_units, slot.unit_count
                ),
            );
        }
        let max_lsn = frames.last().map_or(0, |f| f.last.0);
        if slot.last_lsn > max_lsn {
            push_unique_finding(
                &mut findings,
                format!(
                    "slot {} (seq {}) table last_lsn {} exceeds data last_lsn {max_lsn}",
                    slot.slot_index, slot.seq, slot.last_lsn
                ),
            );
        } else if slot.state == SlotState::Sealed && slot.last_lsn != max_lsn {
            push_unique_finding(
                &mut findings,
                format!(
                    "sealed slot {} (seq {}) table last_lsn {} disagrees with data last_lsn {max_lsn}",
                    slot.slot_index, slot.seq, slot.last_lsn
                ),
            );
        }
        if slot.last_lsn > 0 && slot.last_lsn <= max_lsn {
            let hash_ok = frames
                .iter()
                .find(|f| f.last.0 == slot.last_lsn)
                .is_some_and(|f| f.hash == slot.last_chain_hash);
            if !hash_ok {
                push_unique_finding(
                    &mut findings,
                    format!(
                        "slot {} (seq {}) table last_chain_hash disagrees with frame at LSN {}",
                        slot.slot_index, slot.seq, slot.last_lsn
                    ),
                );
            }
        }
        if slot.state == SlotState::Sealed && !closed_by_mark {
            push_unique_finding(
                &mut findings,
                format!(
                    "sealed slot {} (seq {}) lacks a closing completion mark",
                    slot.slot_index, slot.seq
                ),
            );
        }
        let is_zero = scanned.is_zero();
        scanned_by_slot.insert(slot_idx, scanned);
        slots.push(SlotInspection {
            slot: *slot,
            header,
            header_foreign,
            header_matches_slot,
            all_zero: Some(is_zero),
            marks,
            closed_by_mark,
            other_units,
            frames,
        });
    }

    // Run full log classification, LSN/parent-hash continuity, slot base/last
    // anchor, and floor-hash verification so `is_clean() == true` matches
    // `BlockStore::open`.
    if let Some(layout) = resolved_layout
        && !live_indices.is_empty()
    {
        let mut ordered_scans = Vec::with_capacity(live_indices.len());
        for &slot_idx in &live_indices {
            if let Some(sc) = scanned_by_slot.remove(&slot_idx) {
                ordered_scans.push(sc);
            }
        }
        if ordered_scans.len() == live_indices.len() {
            let anchor = Anchor {
                base: table.base_lsn,
                base_hash: Some(table.base_chain_hash),
                commit: None,
            };
            match class_log_with(layout, geom.segment_units, &ordered_scans, &anchor) {
                Err(unsound) => push_unique_finding(&mut findings, unsound.to_string()),
                Ok(classed) => {
                    if classed.open || !classed.shown || !classed.beyond.is_empty() {
                        push_unique_finding(
                            &mut findings,
                            "replica log has an unclosed, stray, or damaged tail".into(),
                        );
                    }
                    if !classed.steps.is_empty() {
                        push_unique_finding(
                            &mut findings,
                            format!(
                                "replica log tail requires {} recovery step(s)",
                                classed.steps.len()
                            ),
                        );
                    }
                    match validate_recovered_batches(&classed.batches, &live_indices, table) {
                        Ok(per_seg) => {
                            for (seg_pos, seg_batches) in per_seg.iter().enumerate() {
                                if seg_batches.is_empty() {
                                    let s = &table.slots[live_indices[seg_pos]];
                                    push_unique_finding(
                                        &mut findings,
                                        format!(
                                            "slot {} (seq {}) is an empty live slot awaiting reclamation",
                                            s.slot_index, s.seq
                                        ),
                                    );
                                }
                            }
                        }
                        Err(StoreError::Corrupt(msg)) => push_unique_finding(&mut findings, msg),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    Ok(DeviceInspection {
        device_unit_bytes: unit_bytes,
        device_total_units: total_units,
        superblock_a,
        superblock_b,
        selected_superblock,
        table_a,
        table_b,
        selected_table,
        secret_discovered,
        secret_tag_matches,
        slots,
        total_frames,
        total_records,
        intact_frames,
        damaged_frames,
        findings,
    })
}

fn select_superblock(
    sb_a: Result<Superblock, String>,
    sb_b: Result<Superblock, String>,
) -> Result<(u32, Superblock, bool), StoreError> {
    match (sb_a, sb_b) {
        (Ok(a), Ok(b)) => {
            if a.generation == b.generation {
                if !a.same_payload(&b) {
                    return Err(StoreError::Corrupt(format!(
                        "superblock copies A and B disagree at generation {}",
                        a.generation
                    )));
                }
                Ok((0, a, false))
            } else {
                if !a.same_geometry(&b) {
                    return Err(StoreError::Corrupt(
                        "superblock copies disagree on device geometry across generations".into(),
                    ));
                }
                if a.generation > b.generation {
                    Ok((0, a, true))
                } else {
                    Ok((1, b, true))
                }
            }
        }
        (Ok(a), Err(_)) => Ok((0, a, true)),
        (Err(_), Ok(b)) => Ok((1, b, true)),
        (Err(ea), Err(eb)) => Err(StoreError::Corrupt(format!(
            "both superblock copies corrupt: copy A ({ea}); copy B ({eb})"
        ))),
    }
}

fn select_table(
    tb_a: Result<SegmentTable, String>,
    tb_b: Result<SegmentTable, String>,
) -> Result<(u32, SegmentTable, bool), StoreError> {
    match (tb_a, tb_b) {
        (Ok(a), Ok(b)) => {
            if a.generation == b.generation {
                if !a.same_payload(&b) {
                    return Err(StoreError::Corrupt(format!(
                        "segment table copies A and B disagree at generation {}",
                        a.generation
                    )));
                }
                Ok((0, a, false))
            } else if a.generation > b.generation {
                Ok((0, a, true))
            } else {
                Ok((1, b, true))
            }
        }
        (Ok(a), Err(_)) => Ok((0, a, true)),
        (Err(_), Ok(b)) => Ok((1, b, true)),
        (Err(ea), Err(eb)) => Err(StoreError::Corrupt(format!(
            "both segment table copies corrupt: copy A ({ea}); copy B ({eb})"
        ))),
    }
}

fn validate_header_against_slot(
    hdr: &ReplicaSegment,
    slot: &SegmentSlot,
    cluster_id: u64,
    seg_bytes: u64,
) -> Result<(), StoreError> {
    if hdr.seq != slot.seq {
        return Err(StoreError::Corrupt(format!(
            "slot {} header seq {} disagrees with table slot seq {}",
            slot.slot_index, hdr.seq, slot.seq
        )));
    }
    if hdr.cluster_id != cluster_id {
        return Err(StoreError::Corrupt(format!(
            "slot {} header cluster_id {} disagrees with superblock {}",
            slot.slot_index, hdr.cluster_id, cluster_id
        )));
    }
    if hdr.size != seg_bytes {
        return Err(StoreError::Corrupt(format!(
            "slot {} header size {} disagrees with superblock segment size {seg_bytes}",
            slot.slot_index, hdr.size
        )));
    }
    if slot.base_lsn != 0
        && (hdr.first.0 != slot.base_lsn || hdr.prev_chain_hash != slot.base_chain_hash)
    {
        return Err(StoreError::Corrupt(format!(
            "slot {} header anchor ({}, {:#018x}) disagrees with table slot ({}, {:#018x})",
            slot.slot_index, hdr.first.0, hdr.prev_chain_hash, slot.base_lsn, slot.base_chain_hash
        )));
    }
    Ok(())
}

fn scan_slot<D: BlockDevice + ?Sized>(
    device: &D,
    layout: Layout,
    segment_units: u32,
    slot: &SegmentSlot,
    scan_len: u64,
) -> Result<Scanned, StoreError> {
    let unit_u64 = layout.unit() as u64;
    let start_lba = slot.start_lba;
    scan_segment(layout, segment_units, slot.seq, scan_len, 0, |off, dst| {
        if !off.is_multiple_of(unit_u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unaligned scan offset {off}"),
            ));
        }
        let rel = off / unit_u64;
        let lba = start_lba
            .checked_add(rel)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "scan LBA overflow"))?;
        device.read_units(lba, dst)
    })
    .map_err(StoreError::Io)
}

fn validate_recovered_batches(
    kept: &[zr_wal::segments::Kept],
    live_indices: &[usize],
    table: &SegmentTable,
) -> Result<Vec<Vec<BlockBatchInfo>>, StoreError> {
    let mut per_seg: Vec<Vec<BlockBatchInfo>> = vec![Vec::new(); live_indices.len()];
    let mut prev: Option<(u64, u64)> = None;
    let mut first_global: Option<BatchHeader> = None;
    let mut base_match: Option<u64> = None;

    for k in kept {
        let Some(header) = k.header else {
            return Err(StoreError::Corrupt(format!(
                "batch starting at LSN {} lost its header",
                k.first
            )));
        };
        if !k.intact {
            return Err(StoreError::Corrupt(format!(
                "batch starting at LSN {} failed body checksum or padding check",
                header.first.0
            )));
        }
        if let Some((prev_last, prev_hash)) = prev {
            if prev_last.checked_add(1) != Some(header.first.0) {
                return Err(StoreError::Corrupt(format!(
                    "non-contiguous batch LSN {} after {prev_last}",
                    header.first.0
                )));
            }
            if header.parent != prev_hash {
                return Err(StoreError::Corrupt(format!(
                    "chain hash break at LSN {}",
                    header.first.0
                )));
            }
        } else {
            first_global = Some(header);
            if table.base_lsn == 0 && (header.first.0 != 1 || header.parent != 0) {
                return Err(StoreError::Corrupt(format!(
                    "unanchored first batch starts at ({}, {:#018x}), expected (1, 0)",
                    header.first.0, header.parent
                )));
            }
        }
        let k_hash = batch_header_hash_for(&header, k.mark);
        if table.base_lsn > 0 && header.last().0 == table.base_lsn {
            base_match = Some(k_hash);
        }
        let Some(&slot_idx) = live_indices.get(k.seg) else {
            return Err(StoreError::Corrupt(format!(
                "recovered batch references out-of-range segment {}",
                k.seg
            )));
        };
        let slot = table.slots[slot_idx];
        let lba = slot
            .start_lba
            .checked_add(u64::from(k.at))
            .ok_or_else(|| StoreError::Corrupt("recovered batch LBA overflow".into()))?;
        per_seg[k.seg].push(BlockBatchInfo {
            seq: slot.seq,
            slot_index: slot.slot_index,
            unit_offset: k.at,
            units: k.units,
            lba,
            header,
            mark: k.mark,
        });
        prev = Some((header.last().0, k_hash));
    }

    if table.base_lsn > 0
        && let Some(first_h) = first_global
    {
        match base_match {
            Some(hash) => {
                if hash != table.base_chain_hash {
                    return Err(StoreError::Corrupt(format!(
                        "table base_chain_hash {:#018x} disagrees with batch hash {hash:#018x} at LSN {}",
                        table.base_chain_hash, table.base_lsn
                    )));
                }
            }
            None => {
                if table.base_lsn.checked_add(1) != Some(first_h.first.0)
                    || first_h.parent != table.base_chain_hash
                {
                    return Err(StoreError::Corrupt(format!(
                        "first recovered batch ({}, {:#018x}) does not anchor to table base ({}, {:#018x})",
                        first_h.first.0, first_h.parent, table.base_lsn, table.base_chain_hash
                    )));
                }
            }
        }
    }

    let last_non_empty = per_seg.iter().rposition(|b| !b.is_empty());
    for (seg_pos, &slot_idx) in live_indices.iter().enumerate() {
        let slot = table.slots[slot_idx];
        let seg_batches = &per_seg[seg_pos];
        if seg_batches.is_empty() {
            if slot.state == SlotState::Sealed || slot.last_lsn > 0 {
                return Err(StoreError::Corrupt(format!(
                    "slot {} (seq {}) claims committed data up to LSN {} but holds no batches",
                    slot.slot_index, slot.seq, slot.last_lsn
                )));
            }
            if last_non_empty.is_some_and(|last| seg_pos < last) {
                return Err(StoreError::Corrupt(format!(
                    "non-trailing slot {} (seq {}) holds no batches",
                    slot.slot_index, slot.seq
                )));
            }
            continue;
        }
        let (Some(first_b), Some(last_b)) = (seg_batches.first(), seg_batches.last()) else {
            return Err(StoreError::Corrupt("segment batch list empty".into()));
        };
        if last_b.header.last().0 <= table.base_lsn {
            return Err(StoreError::Corrupt(format!(
                "slot {} (seq {}) holds only released batches (last {} <= base {})",
                slot.slot_index,
                slot.seq,
                last_b.header.last().0,
                table.base_lsn
            )));
        }
        if slot.base_lsn != 0
            && (first_b.header.first.0 != slot.base_lsn
                || first_b.header.parent != slot.base_chain_hash)
        {
            return Err(StoreError::Corrupt(format!(
                "slot {} (seq {}) first batch ({}, {:#018x}) disagrees with table base ({}, {:#018x})",
                slot.slot_index,
                slot.seq,
                first_b.header.first.0,
                first_b.header.parent,
                slot.base_lsn,
                slot.base_chain_hash
            )));
        }
        if slot.last_lsn > 0 {
            if last_b.header.last().0 < slot.last_lsn {
                return Err(StoreError::Corrupt(format!(
                    "slot {} (seq {}) table last_lsn {} exceeds recovered last LSN {}",
                    slot.slot_index,
                    slot.seq,
                    slot.last_lsn,
                    last_b.header.last().0
                )));
            }
            if slot.state == SlotState::Sealed && last_b.header.last().0 != slot.last_lsn {
                return Err(StoreError::Corrupt(format!(
                    "sealed slot {} (seq {}) table last_lsn {} disagrees with recovered last LSN {}",
                    slot.slot_index,
                    slot.seq,
                    slot.last_lsn,
                    last_b.header.last().0
                )));
            }
            let matched = seg_batches
                .iter()
                .find(|b| b.header.last().0 == slot.last_lsn)
                .is_some_and(|b| b.chain_hash() == slot.last_chain_hash);
            if !matched {
                return Err(StoreError::Corrupt(format!(
                    "slot {} (seq {}) table last_chain_hash disagrees with recovered batch at LSN {}",
                    slot.slot_index, slot.seq, slot.last_lsn
                )));
            }
        }
    }

    Ok(per_seg)
}

fn make_mark(
    unit_bytes: u32,
    seq: u64,
    at_unit: u32,
    end_unit: u32,
    through: u64,
    hash: u64,
    copies: Vec<HeaderCopy>,
) -> Result<Mark, StoreError> {
    let unit = u64::from(unit_bytes);
    let at = u64::from(at_unit)
        .checked_mul(unit)
        .ok_or_else(|| StoreError::Invalid("mark offset overflow".into()))?;
    let end = u64::from(end_unit)
        .checked_mul(unit)
        .ok_or_else(|| StoreError::Invalid("mark end offset overflow".into()))?;
    Ok(Mark {
        through,
        hash,
        open: false,
        seq,
        at,
        end,
        copies,
    })
}

fn commit_table_raw<D: BlockDevice>(
    device: &mut D,
    geom: &BlockGeometry,
    current: &mut SegmentTable,
    mut next: SegmentTable,
    fua_writes: &mut u64,
) -> Result<(), StoreError> {
    let next_gen = current
        .generation
        .checked_add(1)
        .ok_or_else(|| StoreError::Invalid("segment table generation overflow".into()))?;
    next.generation = next_gen;
    let buf_a = next.encode(geom, 0)?;
    let buf_b = next.encode(geom, 1)?;
    device.write_units_fua(geom.table_a_lba, &buf_a)?;
    *fua_writes = fua_writes.saturating_add(1);
    device.write_units_fua(geom.table_b_lba, &buf_b)?;
    *fua_writes = fua_writes.saturating_add(1);
    next.copy_index = 0;
    *current = next;
    Ok(())
}

fn zero_units_raw<D: BlockDevice>(
    device: &mut D,
    unit_bytes: u32,
    start_lba: u64,
    unit_count: u32,
    fua_writes: &mut u64,
    zeroed_units: &mut u64,
) -> Result<(), StoreError> {
    if unit_count == 0 {
        return Ok(());
    }
    let unit_usize = check_unit_size(unit_bytes).map_err(|e| StoreError::Invalid(e.to_string()))?;
    let max_chunk_units = (ZERO_CHUNK_BYTES / unit_usize).max(1);
    let initial_units = max_chunk_units.min(unit_count as usize);
    let buf_bytes = initial_units
        .checked_mul(unit_usize)
        .ok_or_else(|| StoreError::Invalid("zero chunk byte length overflow".into()))?;
    let zeros = zeroed(buf_bytes)?;

    let mut done = 0u32;
    while done < unit_count {
        let take = ((unit_count - done) as usize).min(initial_units);
        let lba = start_lba
            .checked_add(u64::from(done))
            .ok_or_else(|| StoreError::Invalid("zero-fill LBA overflow".into()))?;
        device.write_units_fua(lba, &zeros[..take * unit_usize])?;
        *fua_writes = fua_writes.saturating_add(1);
        *zeroed_units = zeroed_units.saturating_add(take as u64);
        done += take as u32;
    }
    Ok(())
}

fn range_is_zero<D: BlockDevice + ?Sized>(
    device: &D,
    unit_bytes: u32,
    start_lba: u64,
    unit_count: u32,
) -> Result<bool, StoreError> {
    if unit_count == 0 {
        return Ok(true);
    }
    let unit_usize = check_unit_size(unit_bytes).map_err(|e| StoreError::Invalid(e.to_string()))?;
    let max_chunk_units = (ZERO_CHUNK_BYTES / unit_usize).max(1);
    let chunk_units = max_chunk_units.min(unit_count as usize);
    let buf_bytes = chunk_units
        .checked_mul(unit_usize)
        .ok_or_else(|| StoreError::Invalid("zero-check buffer overflow".into()))?;
    let mut buf = zeroed(buf_bytes)?;
    let mut done = 0u32;
    while done < unit_count {
        let take = ((unit_count - done) as usize).min(chunk_units);
        let lba = start_lba
            .checked_add(u64::from(done))
            .ok_or_else(|| StoreError::Invalid("zero-check LBA overflow".into()))?;
        let slice = &mut buf[..take * unit_usize];
        device.read_units(lba, slice)?;
        if slice.iter().any(|&b| b != 0) {
            return Ok(false);
        }
        done += take as u32;
    }
    Ok(true)
}

fn has_closing_mark(scan: &Scanned, seg_bytes: u64) -> bool {
    scan.items
        .iter()
        .any(|i| matches!(&i.kind, ItemKind::Mark(m) if m.end >= seg_bytes))
}

fn last_sealed_end(scan: &Scanned) -> u32 {
    scan.items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::Mark(_) | ItemKind::Frame { .. }))
        .map(|i| i.at.saturating_add(i.units))
        .max()
        .unwrap_or(1)
}

fn push_unique_finding(findings: &mut Vec<String>, msg: String) {
    if !findings.contains(&msg) {
        findings.push(msg);
    }
}

fn result_to_status<T>(res: &Result<T, String>, gen_of: impl Fn(&T) -> u64) -> CopyStatus {
    match res {
        Ok(v) => CopyStatus::Valid {
            generation: gen_of(v),
        },
        Err(reason) => CopyStatus::Invalid {
            reason: reason.clone(),
        },
    }
}

fn copy_label(copy_index: u32) -> &'static str {
    if copy_index == 0 { "A" } else { "B" }
}

fn format_copy_status(status: &CopyStatus) -> String {
    match status {
        CopyStatus::Valid { generation } => format!("valid (gen={generation})"),
        CopyStatus::Invalid { reason } => format!("invalid ({reason})"),
    }
}

fn push_copy_status_json(out: &mut String, status: &CopyStatus) {
    match status {
        CopyStatus::Valid { generation } => {
            let _ = write!(out, "{{\"status\":\"valid\",\"generation\":{generation}}}");
        }
        CopyStatus::Invalid { reason } => {
            out.push_str("{\"status\":\"invalid\",\"reason\":");
            push_json_string(out, reason);
            out.push('}');
        }
    }
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
