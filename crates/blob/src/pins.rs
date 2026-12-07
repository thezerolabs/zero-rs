//! Placement-keyed blob pin index and its canonical `ZRPK` binary format.
//!
//! Each pinned blob entry associates `(partition, placement_key)` with a
//! [`BlobRef`]. Releasing a placement key removes every entry under that
//! `(partition, placement_key)` and reports any blob whose total recorded pin
//! count dropped to zero, leaving blobs still pinned under any other placement
//! key untouched.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use zr_base::crc32c;
use zr_core::{BlobRef, PartitionId, StoreError};

/// File magic for per-partition placement-keyed pin tables.
pub(crate) const PIN_KEYS_MAGIC: [u8; 4] = *b"ZRPK";

/// Format version for `pins-<partition>.bin`.
pub(crate) const PIN_KEYS_VERSION: u32 = 1;

/// Fixed overhead: 4-byte magic + 4-byte version + 8-byte entry count + 4-byte CRC-32C.
pub(crate) const PIN_KEYS_OVERHEAD: usize = 4 + 4 + 8 + 4;

/// Fixed bytes per entry excluding the placement key: `2` key_len + `32` hash + `8` len.
const ENTRY_FIXED: usize = 2 + 32 + 8;

/// Canonical sorted entry key: `(placement_key, blob.hash, blob.len)`.
pub(crate) type PinEntry = (Box<[u8]>, [u8; 32], u64);

/// Canonical map key for blob refcounting.
type BlobKey = ([u8; 32], u64);

/// In-memory index of placement-keyed blob pins across all partitions.
#[derive(Default)]
pub(crate) struct PinKeyTable {
    partitions: BTreeMap<PartitionId, BTreeSet<PinEntry>>,
    refcounts: HashMap<BlobKey, usize>,
}

impl PinKeyTable {
    /// Loads a validated set of entries for `partition`, updating refcounts.
    pub(crate) fn load_partition(&mut self, partition: PartitionId, entries: BTreeSet<PinEntry>) {
        if let Some(old) = self.partitions.remove(&partition) {
            for (_, hash, len) in old {
                Self::dec_ref(&mut self.refcounts, (hash, len));
            }
        }
        for (_, hash, len) in &entries {
            *self.refcounts.entry((*hash, *len)).or_insert(0) += 1;
        }
        if !entries.is_empty() {
            self.partitions.insert(partition, entries);
        }
    }

    /// Inserts `(placement_key, blob)` for `partition`. Returns `true` if the
    /// pin was newly added, or `false` if already present.
    pub(crate) fn insert(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        blob: BlobRef,
    ) -> Result<bool, StoreError> {
        if u16::try_from(placement_key.len()).is_err() {
            return Err(StoreError::Invalid(format!(
                "placement key length {} exceeds u16::MAX for blob pin record",
                placement_key.len()
            )));
        }
        let set = self.partitions.entry(partition).or_default();
        let entry: PinEntry = (placement_key.into(), blob.hash, blob.len);
        if set.insert(entry) {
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
        let to_remove: Vec<PinEntry> = set
            .iter()
            .filter(|(k, _, _)| k.as_ref() == placement_key)
            .cloned()
            .collect();
        if to_remove.is_empty() {
            return (0, Vec::new());
        }
        let removed = to_remove.len();
        let mut unreferenced = Vec::new();
        for entry in to_remove {
            if set.remove(&entry) {
                let blob_key = (entry.1, entry.2);
                if Self::dec_ref(&mut self.refcounts, blob_key) {
                    unreferenced.push(BlobRef {
                        hash: entry.1,
                        len: entry.2,
                    });
                }
            }
        }
        if set.is_empty() {
            self.partitions.remove(&partition);
        }
        (removed, unreferenced)
    }

    fn dec_ref(refcounts: &mut HashMap<BlobKey, usize>, key: BlobKey) -> bool {
        if let Some(count) = refcounts.get_mut(&key) {
            if *count <= 1 {
                refcounts.remove(&key);
                return true;
            }
            *count -= 1;
        }
        false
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
        let empty = BTreeSet::new();
        let set = self.partitions.get(&partition).unwrap_or(&empty);
        encode_entries(set)
    }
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
}
