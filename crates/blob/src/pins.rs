//! Placement-keyed blob pin index, canonical `ZRPK` snapshot format, and
//! `write_unit`-aligned `ZRPL` / `ZRPB` append-only delta log format.
//!
//! Each pinned blob entry associates `(partition, placement_key)` with a
//! [`BlobRef`]. Releasing a placement key removes every entry under that
//! `(partition, placement_key)` and reports any blob whose total recorded pin
//! count dropped to zero, leaving blobs still pinned under any other placement
//! key untouched.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use zr_base::crc32c;
use zr_core::{BlobRef, PartitionId, StoreError};
use zr_io::check_write_unit;

/// File magic for per-partition placement-keyed pin tables.
pub(crate) const PIN_KEYS_MAGIC: [u8; 4] = *b"ZRPK";

/// Format version for `pins-<partition>.bin`.
pub(crate) const PIN_KEYS_VERSION: u32 = 1;

/// Fixed overhead: 4-byte magic + 4-byte version + 8-byte entry count + 4-byte CRC-32C.
pub(crate) const PIN_KEYS_OVERHEAD: usize = 4 + 4 + 8 + 4;

/// Fixed bytes per entry excluding the placement key: `2` key_len + `32` hash + `8` len.
const ENTRY_FIXED: usize = 2 + 32 + 8;

/// File magic for per-partition append-only pin delta logs (`pins-<partition>.log`).
pub(crate) const PIN_LOG_MAGIC: [u8; 4] = *b"ZRPL";

/// Format version for `pins-<partition>.log`.
pub(crate) const PIN_LOG_VERSION: u32 = 1;

/// Fixed header length before zero padding to `unit`:
/// 4-byte magic + 4-byte version + 4-byte write unit + 4-byte CRC-32C.
pub(crate) const PIN_LOG_HEADER_LEN: usize = 16;

/// Record magic for each `write_unit`-aligned batch frame inside `pins-<partition>.log`.
pub(crate) const PIN_BATCH_MAGIC: [u8; 4] = *b"ZRPB";

/// Fixed batch header length:
/// 4-byte magic + 4-byte payload_len + 4-byte payload CRC-32C + 4-byte offset-bound header CRC-32C.
pub(crate) const PIN_BATCH_HEADER_LEN: usize = 16;

/// Op tag for inserting a group of blobs under one placement key.
const PIN_OP_INSERT_GROUP: u8 = 1;

/// Op tag for releasing every pin under one placement key.
const PIN_OP_RELEASE_KEY: u8 = 2;

/// Minimum delta log size before proportional compaction triggers (4 MiB).
pub(crate) const PIN_LOG_COMPACT_MIN_BYTES: u64 = 4 * 1024 * 1024;

/// Delta log to live encoded `ZRPK` ratio threshold for compaction.
pub(crate) const PIN_LOG_COMPACT_RATIO: u64 = 2;

/// Canonical sorted entry key: `(placement_key, blob.hash, blob.len)`.
pub(crate) type PinEntry = (Box<[u8]>, [u8; 32], u64);

/// Canonical map key for blob refcounting.
pub(crate) type BlobKey = ([u8; 32], u64);

/// Per-partition placement-key pin set with incrementally maintained `ZRPK`
/// payload byte count.
#[derive(Default)]
pub(crate) struct PartitionPinSet {
    entries: BTreeSet<PinEntry>,
    payload_bytes: usize,
}

impl PartitionPinSet {
    /// Builds a set from already-validated `entries`.
    pub(crate) fn from_entries(entries: BTreeSet<PinEntry>) -> Self {
        let payload_bytes = entries.iter().map(|(k, _, _)| ENTRY_FIXED + k.len()).sum();
        Self {
            entries,
            payload_bytes,
        }
    }

    /// Borrows the canonical sorted entry set.
    pub(crate) fn entries(&self) -> &BTreeSet<PinEntry> {
        &self.entries
    }

    /// Whether this partition holds no placement-key pins.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exact byte length of `encode(self)` in `ZRPK` v1 format, computed in `O(1)`.
    pub(crate) fn live_encoded_bytes(&self) -> u64 {
        (PIN_KEYS_OVERHEAD + self.payload_bytes) as u64
    }

    /// Inserts `(placement_key, blob)`. Returns `true` if newly added, or
    /// `false` if already present.
    pub(crate) fn insert(
        &mut self,
        placement_key: &[u8],
        blob: BlobRef,
    ) -> Result<bool, StoreError> {
        check_placement_key_len(placement_key)?;
        let entry: PinEntry = (placement_key.into(), blob.hash, blob.len);
        if self.entries.insert(entry) {
            self.payload_bytes += ENTRY_FIXED + placement_key.len();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes every entry under `placement_key` in `O(log N + K)` time using
    /// `BTreeSet::range`, returning the released [`BlobRef`]s.
    pub(crate) fn release_key(&mut self, placement_key: &[u8]) -> Vec<BlobRef> {
        let pk: Box<[u8]> = placement_key.into();
        let lower: PinEntry = (pk.clone(), [0u8; 32], 0);
        let upper: PinEntry = (pk, [0xffu8; 32], u64::MAX);
        let to_remove: Vec<PinEntry> = self.entries.range(lower..=upper).cloned().collect();
        if to_remove.is_empty() {
            return Vec::new();
        }
        let mut removed = Vec::with_capacity(to_remove.len());
        for entry in to_remove {
            if self.entries.remove(&entry) {
                self.payload_bytes -= ENTRY_FIXED + entry.0.len();
                removed.push(BlobRef {
                    hash: entry.1,
                    len: entry.2,
                });
            }
        }
        removed
    }

    /// Encodes all pin entries for this partition in canonical `ZRPK` v1 format.
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_entries(&self.entries)
    }
}

pub(crate) fn check_placement_key_len(placement_key: &[u8]) -> Result<(), StoreError> {
    if u16::try_from(placement_key.len()).is_err() {
        return Err(StoreError::Invalid(format!(
            "placement key length {} exceeds u16::MAX for blob pin record",
            placement_key.len()
        )));
    }
    Ok(())
}

/// In-memory index of placement-keyed blob pins across all partitions.
#[derive(Default)]
pub(crate) struct PinKeyTable {
    partitions: BTreeMap<PartitionId, PartitionPinSet>,
    refcounts: HashMap<BlobKey, usize>,
}

impl PinKeyTable {
    /// Inserts `(placement_key, blob)` for `partition`. Returns `true` if the
    /// pin was newly added, or `false` if already present.
    pub(crate) fn insert(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        blob: BlobRef,
    ) -> Result<bool, StoreError> {
        check_placement_key_len(placement_key)?;
        let set = self.partitions.entry(partition).or_default();
        if set.insert(placement_key, blob)? {
            *self.refcounts.entry((blob.hash, blob.len)).or_insert(0) += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Releases every pin recorded under `(partition, placement_key)`.
    ///
    /// Returns `(entries_removed, blobs_now_unreferenced)`. Only blobs that
    /// previously had at least one recorded placement-key pin and now have zero
    /// pins across every partition and placement key are included in
    /// `blobs_now_unreferenced`.
    pub(crate) fn release_placement_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
    ) -> (usize, Vec<BlobRef>) {
        let Some(set) = self.partitions.get_mut(&partition) else {
            return (0, Vec::new());
        };
        let released = set.release_key(placement_key);
        if released.is_empty() {
            return (0, Vec::new());
        }
        let removed = released.len();
        let mut unreferenced = Vec::new();
        for blob in released {
            if dec_ref(&mut self.refcounts, (blob.hash, blob.len)) {
                unreferenced.push(blob);
            }
        }
        if set.is_empty() {
            self.partitions.remove(&partition);
        }
        (removed, unreferenced)
    }

    /// Returns the total number of placement-key pins across all partitions
    /// currently holding `blob`.
    pub(crate) fn pin_count(&self, blob: &BlobRef) -> usize {
        self.refcounts
            .get(&(blob.hash, blob.len))
            .copied()
            .unwrap_or(0)
    }

    /// Encodes all pin entries for `partition` in canonical deterministic
    /// `ZRPK` v1 format. An empty partition always produces the exact same
    /// 20-byte encoding.
    pub(crate) fn encode_partition(&self, partition: PartitionId) -> Vec<u8> {
        match self.partitions.get(&partition) {
            Some(set) => set.encode(),
            None => encode_entries(&BTreeSet::new()),
        }
    }
}

pub(crate) fn dec_ref(refcounts: &mut HashMap<BlobKey, usize>, key: BlobKey) -> bool {
    if let Some(count) = refcounts.get_mut(&key) {
        if *count <= 1 {
            refcounts.remove(&key);
            return true;
        }
        *count -= 1;
    }
    false
}

/// Encodes `entries` (sorted strictly ascending by `(placement_key, hash, len)`)
/// into the canonical `ZRPK` v1 format with a trailing CRC-32C.
pub(crate) fn encode_entries(entries: &BTreeSet<PinEntry>) -> Vec<u8> {
    let payload_len: usize = entries.iter().map(|(k, _, _)| ENTRY_FIXED + k.len()).sum();
    let mut out = Vec::with_capacity(PIN_KEYS_OVERHEAD + payload_len);
    out.extend_from_slice(&PIN_KEYS_MAGIC);
    out.extend_from_slice(&PIN_KEYS_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (key, hash, len) in entries {
        let key_len = key.len() as u16;
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(hash);
        out.extend_from_slice(&len.to_le_bytes());
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decodes and validates a `ZRPK` v1 pin table. Fails closed on truncation,
/// trailing bytes, bad magic/version, out-of-order/duplicate entries, or CRC
/// mismatch.
pub(crate) fn decode_entries(bytes: &[u8]) -> Result<BTreeSet<PinEntry>, StoreError> {
    let corrupt = |why: &str| StoreError::Corrupt(format!("pin key table: {why}"));
    if bytes.len() < PIN_KEYS_OVERHEAD {
        return Err(corrupt("truncated header or trailer"));
    }
    let (body, crc_bytes) = bytes.split_at(bytes.len() - 4);
    let stored_crc = u32::from_le_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
    if crc32c(body) != stored_crc {
        return Err(corrupt("checksum mismatch"));
    }
    if body[0..4] != PIN_KEYS_MAGIC {
        return Err(corrupt("bad magic"));
    }
    let version = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
    if version != PIN_KEYS_VERSION {
        return Err(StoreError::Corrupt(format!(
            "pin key table: unsupported version {version}"
        )));
    }
    let count = u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    let mut at = 16usize;
    let max_possible = (body.len() - at) / ENTRY_FIXED;
    if count > max_possible as u64 {
        return Err(corrupt("entry count exceeds remaining bytes"));
    }
    let mut entries = BTreeSet::new();
    let mut prev: Option<PinEntry> = None;
    for _ in 0..count {
        if at + 2 > body.len() {
            return Err(corrupt("truncated entry key length"));
        }
        let key_len = u16::from_le_bytes([body[at], body[at + 1]]) as usize;
        at += 2;
        if at + key_len + 40 > body.len() {
            return Err(corrupt("truncated entry body"));
        }
        let key: Box<[u8]> = body[at..at + key_len].into();
        at += key_len;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&body[at..at + 32]);
        at += 32;
        let len = u64::from_le_bytes([
            body[at],
            body[at + 1],
            body[at + 2],
            body[at + 3],
            body[at + 4],
            body[at + 5],
            body[at + 6],
            body[at + 7],
        ]);
        at += 8;
        let entry: PinEntry = (key, hash, len);
        if let Some(last) = &prev
            && entry <= *last
        {
            return Err(corrupt("entries out of strict ascending order"));
        }
        prev = Some(entry.clone());
        entries.insert(entry);
    }
    if at != body.len() {
        return Err(corrupt("trailing bytes after last entry"));
    }
    Ok(entries)
}

/// One delta operation stored inside a `ZRPB` batch frame.
pub(crate) enum PinLogOp<'a> {
    InsertGroup { key: &'a [u8], blobs: &'a [BlobRef] },
    ReleaseKey { key: &'a [u8] },
}

/// Summary returned by [`replay_pin_log`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PinLogReplay {
    /// End offset of the last intact `ZRPB` frame (or aligned header end when
    /// no frames are present). Less than `bytes.len()` means a torn tail was
    /// found and nothing valid follows it.
    pub(crate) valid_len: u64,
    /// Write unit recorded in the `ZRPL` header.
    pub(crate) unit: usize,
    /// Number of intact `ZRPB` frames replayed.
    pub(crate) records: u64,
}

fn header_offset_crc(offset: u64, header_prefix: &[u8]) -> u32 {
    let mut check = [0u8; 8 + 12];
    check[..8].copy_from_slice(&offset.to_le_bytes());
    check[8..20].copy_from_slice(&header_prefix[..12]);
    crc32c(&check)
}

/// Encodes the `write_unit`-padded `ZRPL` v1 header.
pub(crate) fn encode_pin_log_header(unit: usize) -> Result<Vec<u8>, StoreError> {
    let unit = check_write_unit(unit)?;
    let aligned = PIN_LOG_HEADER_LEN.next_multiple_of(unit);
    let mut out = vec![0u8; aligned];
    out[0..4].copy_from_slice(&PIN_LOG_MAGIC);
    out[4..8].copy_from_slice(&PIN_LOG_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&(unit as u32).to_le_bytes());
    let crc = crc32c(&out[..12]);
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Encodes `ops` as a `write_unit`-padded `ZRPB` frame bound to file `offset`.
/// Appends into `out` so first-batch creation can write header + first batch
/// contiguously in one buffer.
pub(crate) fn encode_pin_batch_into(
    offset: u64,
    unit: usize,
    ops: &[PinLogOp<'_>],
    out: &mut Vec<u8>,
) -> Result<(), StoreError> {
    let unit = check_write_unit(unit)?;
    if !offset.is_multiple_of(unit as u64) {
        return Err(StoreError::Invalid(format!(
            "pin log batch offset {offset} is not aligned to write unit {unit}"
        )));
    }
    let op_count = u32::try_from(ops.len())
        .map_err(|_| StoreError::Invalid("pin log batch op count exceeds u32::MAX".to_string()))?;
    let mut payload_len = 4usize;
    for op in ops {
        match op {
            PinLogOp::InsertGroup { key, blobs } => {
                check_placement_key_len(key)?;
                let blob_count = u32::try_from(blobs.len()).map_err(|_| {
                    StoreError::Invalid("pin log group blob count exceeds u32::MAX".to_string())
                })?;
                let add = 1usize
                    .checked_add(2)
                    .and_then(|n| n.checked_add(key.len()))
                    .and_then(|n| n.checked_add(4))
                    .and_then(|n| n.checked_add((blob_count as usize).checked_mul(40)?))
                    .ok_or_else(|| {
                        StoreError::Invalid("pin log batch size overflows usize".to_string())
                    })?;
                payload_len = payload_len.checked_add(add).ok_or_else(|| {
                    StoreError::Invalid("pin log batch size overflows usize".to_string())
                })?;
            }
            PinLogOp::ReleaseKey { key } => {
                check_placement_key_len(key)?;
                let add = 1usize
                    .checked_add(2)
                    .and_then(|n| n.checked_add(key.len()))
                    .ok_or_else(|| {
                        StoreError::Invalid("pin log batch size overflows usize".to_string())
                    })?;
                payload_len = payload_len.checked_add(add).ok_or_else(|| {
                    StoreError::Invalid("pin log batch size overflows usize".to_string())
                })?;
            }
        }
    }
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| StoreError::Invalid("pin log batch payload exceeds u32::MAX".to_string()))?;
    let frame_len = PIN_BATCH_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| StoreError::Invalid("pin log batch size overflows usize".to_string()))?;
    let aligned_len = frame_len
        .checked_next_multiple_of(unit)
        .ok_or_else(|| StoreError::Invalid("pin log batch size overflows usize".to_string()))?;

    let start = out.len();
    out.reserve(aligned_len);
    out.resize(start + PIN_BATCH_HEADER_LEN, 0);
    out.extend_from_slice(&op_count.to_le_bytes());
    for op in ops {
        match op {
            PinLogOp::InsertGroup { key, blobs } => {
                out.push(PIN_OP_INSERT_GROUP);
                out.extend_from_slice(&(key.len() as u16).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
                for blob in *blobs {
                    out.extend_from_slice(&blob.hash);
                    out.extend_from_slice(&blob.len.to_le_bytes());
                }
            }
            PinLogOp::ReleaseKey { key } => {
                out.push(PIN_OP_RELEASE_KEY);
                out.extend_from_slice(&(key.len() as u16).to_le_bytes());
                out.extend_from_slice(key);
            }
        }
    }
    let payload_end = start + frame_len;
    debug_assert_eq!(out.len(), payload_end);
    let payload_crc = crc32c(&out[start + PIN_BATCH_HEADER_LEN..payload_end]);
    out[start..start + 4].copy_from_slice(&PIN_BATCH_MAGIC);
    out[start + 4..start + 8].copy_from_slice(&payload_len_u32.to_le_bytes());
    out[start + 8..start + 12].copy_from_slice(&payload_crc.to_le_bytes());
    let header_crc = header_offset_crc(offset, &out[start..start + 12]);
    out[start + 12..start + 16].copy_from_slice(&header_crc.to_le_bytes());
    out.resize(start + aligned_len, 0);
    Ok(())
}

/// Decodes and validates a `ZRPL` v1 header, returning `(unit, first_record_offset)`.
fn decode_pin_log_header(bytes: &[u8]) -> Result<(usize, usize), StoreError> {
    let corrupt = |why: &str| StoreError::Corrupt(format!("pin log: {why}"));
    if bytes.len() < PIN_LOG_HEADER_LEN {
        return Err(corrupt("truncated header"));
    }
    if bytes[0..4] != PIN_LOG_MAGIC {
        return Err(corrupt("bad header magic"));
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != PIN_LOG_VERSION {
        return Err(StoreError::Corrupt(format!(
            "pin log: unsupported version {version}"
        )));
    }
    let unit_raw = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let unit = check_write_unit(unit_raw)
        .map_err(|_| StoreError::Corrupt(format!("pin log: unsupported write unit {unit_raw}")))?;
    let stored_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if crc32c(&bytes[..12]) != stored_crc {
        return Err(corrupt("header checksum mismatch"));
    }
    let start = PIN_LOG_HEADER_LEN.next_multiple_of(unit);
    if bytes.len() < start {
        return Err(corrupt("truncated header padding"));
    }
    if bytes[PIN_LOG_HEADER_LEN..start].iter().any(|&b| b != 0) {
        return Err(corrupt("non-zero header padding"));
    }
    Ok((unit, start))
}

enum DecodedOp<'a> {
    InsertGroup { key: &'a [u8], blobs: &'a [u8] },
    ReleaseKey { key: &'a [u8] },
}

fn parse_batch_frame<'a>(
    bytes: &'a [u8],
    offset: usize,
    unit: usize,
    ops_out: Option<&mut Vec<DecodedOp<'a>>>,
) -> Option<usize> {
    let slice = bytes.get(offset..)?;
    if slice.len() < PIN_BATCH_HEADER_LEN || slice[0..4] != PIN_BATCH_MAGIC {
        return None;
    }
    let payload_len = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]) as usize;
    let payload_crc = u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
    let header_crc = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]);
    if header_offset_crc(offset as u64, &slice[..12]) != header_crc {
        return None;
    }
    if payload_len < 4 {
        return None;
    }
    let frame_len = PIN_BATCH_HEADER_LEN.checked_add(payload_len)?;
    let aligned_len = frame_len.checked_next_multiple_of(unit)?;
    if slice.len() < aligned_len {
        return None;
    }
    let payload = &slice[PIN_BATCH_HEADER_LEN..frame_len];
    if crc32c(payload) != payload_crc {
        return None;
    }
    if slice[frame_len..aligned_len].iter().any(|&b| b != 0) {
        return None;
    }
    let op_count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let mut at = 4usize;
    let mut ops_out = ops_out;
    if let Some(ops) = ops_out.as_deref_mut() {
        ops.clear();
    }
    for _ in 0..op_count {
        let tag = *payload.get(at)?;
        at += 1;
        let key_len_bytes = payload.get(at..at + 2)?;
        let key_len = u16::from_le_bytes([key_len_bytes[0], key_len_bytes[1]]) as usize;
        at += 2;
        let key = payload.get(at..at + key_len)?;
        at += key_len;
        match tag {
            PIN_OP_INSERT_GROUP => {
                let count_bytes = payload.get(at..at + 4)?;
                let blob_count = u32::from_le_bytes([
                    count_bytes[0],
                    count_bytes[1],
                    count_bytes[2],
                    count_bytes[3],
                ]) as usize;
                at += 4;
                let blobs_len = blob_count.checked_mul(40)?;
                let blobs = payload.get(at..at + blobs_len)?;
                at += blobs_len;
                if let Some(ops) = ops_out.as_deref_mut() {
                    ops.push(DecodedOp::InsertGroup { key, blobs });
                }
            }
            PIN_OP_RELEASE_KEY => {
                if let Some(ops) = ops_out.as_deref_mut() {
                    ops.push(DecodedOp::ReleaseKey { key });
                }
            }
            _ => return None,
        }
    }
    if at != payload.len() {
        return None;
    }
    Some(offset + aligned_len)
}

/// Validates and replays a `ZRPL` v1 delta log onto `set`.
///
/// A truncated or corrupt trailing frame with no valid `ZRPB` frame after it
/// is returned as a clean torn tail (`valid_len < bytes.len() as u64`). If any
/// valid `ZRPB` frame exists at a later `unit`-aligned offset past an invalid
/// frame, returns [`StoreError::Corrupt`] (interior corruption) without
/// applying further records.
pub(crate) fn replay_pin_log(
    bytes: &[u8],
    set: &mut PartitionPinSet,
) -> Result<PinLogReplay, StoreError> {
    let (unit, start) = decode_pin_log_header(bytes)?;
    let mut offset = start;
    let mut records = 0u64;
    let mut ops = Vec::new();
    while offset < bytes.len() {
        if let Some(next) = parse_batch_frame(bytes, offset, unit, Some(&mut ops)) {
            for op in ops.drain(..) {
                match op {
                    DecodedOp::InsertGroup { key, blobs } => {
                        for chunk in blobs.as_chunks::<40>().0 {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(&chunk[..32]);
                            let len = u64::from_le_bytes([
                                chunk[32], chunk[33], chunk[34], chunk[35], chunk[36], chunk[37],
                                chunk[38], chunk[39],
                            ]);
                            set.insert(key, BlobRef { hash, len })?;
                        }
                    }
                    DecodedOp::ReleaseKey { key } => {
                        set.release_key(key);
                    }
                }
            }
            records += 1;
            offset = next;
        } else {
            let mut probe = offset.saturating_add(unit);
            while probe < bytes.len() {
                if parse_batch_frame(bytes, probe, unit, None).is_some() {
                    return Err(StoreError::Corrupt(format!(
                        "pin log: interior corruption at offset {offset} before valid frame at {probe}"
                    )));
                }
                probe = probe.saturating_add(unit);
            }
            break;
        }
    }
    Ok(PinLogReplay {
        valid_len: offset as u64,
        unit,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(byte: u8, len: u64) -> BlobRef {
        BlobRef {
            hash: [byte; 32],
            len,
        }
    }

    #[test]
    fn pin_key_table_round_trip_and_shared_blob_refcount() {
        let mut t = PinKeyTable::default();
        let shared = blob(1, 100);
        let only_a = blob(2, 200);
        assert!(t.insert(0, b"scope-a", shared).unwrap());
        assert!(!t.insert(0, b"scope-a", shared).unwrap());
        assert!(t.insert(0, b"scope-a", only_a).unwrap());
        assert!(t.insert(0, b"scope-b", shared).unwrap());

        let enc = t.encode_partition(0);
        let dec = decode_entries(&enc).unwrap();
        assert_eq!(dec.len(), 3);
        assert_eq!(encode_entries(&dec), enc);

        // Releasing scope-a releases only_a, keeping shared because scope-b still pins it.
        let (removed, orphans) = t.release_placement_key(0, b"scope-a");
        assert_eq!(removed, 2);
        assert_eq!(orphans, vec![only_a]);

        // Releasing scope-b now releases shared.
        let (removed, orphans) = t.release_placement_key(0, b"scope-b");
        assert_eq!(removed, 1);
        assert_eq!(orphans, vec![shared]);

        // Empty partition matches a fresh table byte for byte.
        assert_eq!(
            t.encode_partition(0),
            PinKeyTable::default().encode_partition(0)
        );
    }

    #[test]
    fn release_key_range_bounds_and_live_encoded_bytes() {
        let mut set = PartitionPinSet::default();
        assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);

        let keys: [&[u8]; 5] = [b"", b"k", b"k0", &[0xff, 0xff], &[0xff, 0xff, 0x00]];
        for (idx, key) in keys.iter().enumerate() {
            assert!(set.insert(key, blob(idx as u8, idx as u64 + 1)).unwrap());
            assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);
        }
        // Duplicate insert must not inflate live_encoded_bytes.
        assert!(!set.insert(b"k", blob(1, 2)).unwrap());
        assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);

        // Releasing b"k" must leave b"k0" intact.
        assert_eq!(set.release_key(b"k"), vec![blob(1, 2)]);
        assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);
        assert_eq!(set.release_key(b"k0"), vec![blob(2, 3)]);
        assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);
        assert_eq!(set.release_key(b""), vec![blob(0, 1)]);
        assert_eq!(set.release_key(&[0xff, 0xff]), vec![blob(3, 4)]);
        assert_eq!(set.release_key(&[0xff, 0xff, 0x00]), vec![blob(4, 5)]);
        assert!(set.is_empty());
        assert_eq!(set.live_encoded_bytes(), PIN_KEYS_OVERHEAD as u64);
        assert_eq!(set.live_encoded_bytes(), set.encode().len() as u64);
    }

    #[test]
    fn decode_rejects_corruption_and_truncation() {
        let mut t = PinKeyTable::default();
        t.insert(0, b"k", blob(7, 10)).unwrap();
        let good = t.encode_partition(0);
        assert!(decode_entries(&good[..good.len() - 1]).is_err());
        let mut bad_crc = good.clone();
        bad_crc[0] ^= 1;
        assert!(decode_entries(&bad_crc).is_err());
        let mut extra = good.clone();
        extra.push(0);
        assert!(decode_entries(&extra).is_err());
    }

    #[test]
    fn pin_log_round_trip_torn_tail_and_interior_corruption() {
        let unit = 4096usize;
        let b1 = blob(1, 10);
        let b2 = blob(2, 20);
        let b3 = blob(3, 30);

        let mut log = encode_pin_log_header(unit).unwrap();
        assert_eq!(log.len(), unit);
        let off1 = log.len() as u64;
        encode_pin_batch_into(
            off1,
            unit,
            &[
                PinLogOp::InsertGroup {
                    key: b"user-a",
                    blobs: &[b1, b2],
                },
                PinLogOp::InsertGroup {
                    key: b"user-b",
                    blobs: &[b2, b3],
                },
            ],
            &mut log,
        )
        .unwrap();
        let off2 = log.len() as u64;
        encode_pin_batch_into(
            off2,
            unit,
            &[PinLogOp::ReleaseKey { key: b"user-a" }],
            &mut log,
        )
        .unwrap();

        let mut set = PartitionPinSet::default();
        let info = replay_pin_log(&log, &mut set).unwrap();
        assert_eq!(
            info,
            PinLogReplay {
                valid_len: log.len() as u64,
                unit,
                records: 2,
            }
        );
        assert_eq!(set.entries().len(), 2);
        assert_eq!(set.release_key(b"user-a"), Vec::<BlobRef>::new());
        assert_eq!(set.release_key(b"user-b"), vec![b2, b3]);

        // Torn tail (truncated final record) replays cleanly up to off2.
        let mut torn = log[..log.len() - 17].to_vec();
        let mut set2 = PartitionPinSet::default();
        let info2 = replay_pin_log(&torn, &mut set2).unwrap();
        assert_eq!(info2.valid_len, off2);
        assert_eq!(info2.records, 1);
        assert_eq!(set2.entries().len(), 4);

        // Non-zero byte in tail padding is a torn tail.
        torn = log.clone();
        *torn.last_mut().unwrap() = 1;
        let mut set3 = PartitionPinSet::default();
        let info3 = replay_pin_log(&torn, &mut set3).unwrap();
        assert_eq!(info3.valid_len, off2);
        assert_eq!(info3.records, 1);

        // Interior corruption (corrupt frame 1 followed by intact frame 2) fails closed.
        let mut interior = log.clone();
        interior[off1 as usize + 20] ^= 0xff;
        assert!(matches!(
            replay_pin_log(&interior, &mut PartitionPinSet::default()),
            Err(StoreError::Corrupt(_))
        ));

        // Corrupt padding byte in frame 1 followed by intact frame 2 fails closed.
        let mut bad_pad = log.clone();
        bad_pad[off2 as usize - 1] = 0xaa;
        assert!(matches!(
            replay_pin_log(&bad_pad, &mut PartitionPinSet::default()),
            Err(StoreError::Corrupt(_))
        ));

        // Offset-bound CRC rejects moving frame 1 to offset off2.
        let mut moved = encode_pin_log_header(unit).unwrap();
        let frame1 = &log[off1 as usize..off2 as usize];
        moved.extend_from_slice(&log[off1 as usize..off2 as usize]);
        moved.extend_from_slice(frame1);
        let mut set4 = PartitionPinSet::default();
        let info4 = replay_pin_log(&moved, &mut set4).unwrap();
        assert_eq!(info4.valid_len, off2);
        assert_eq!(info4.records, 1);
    }
}
