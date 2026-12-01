//! What a replica knows of its own log: one entry per batch.

use std::collections::BTreeSet;

use zr_wal::batch::BatchHeader;

/// One batch of the log.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// Its first position.
    pub first: u64,
    /// Its last position. For a faulty last batch whose header is lost, this
    /// is `first` and `hash` is `None`: its real end is unknown.
    pub last: u64,
    /// Its chain hash, when known: from its header, from the next batch's
    /// parent, from the superblock's commit point, or from a header the
    /// primary sent.
    pub hash: Option<u64>,
    /// Its header, when known.
    pub header: Option<BatchHeader>,
    /// Whether the batch on disk is whole. A batch that is not is faulty:
    /// never taken for absent (DX0514, DX0515).
    pub intact: bool,
    /// The number of the disk operation that last wrote it, 0 if it was
    /// found at start. It is durable once that operation has completed.
    pub written: u64,
}

/// The batches of a log, in order of position, with no gaps, from
/// position 1, and the sets of those that are faulty or whose chain hash is
/// not known.
#[derive(Clone, Debug, Default)]
pub(crate) struct Log {
    entries: Vec<Entry>,
    faulty: BTreeSet<u64>,
    unknown: BTreeSet<u64>,
}

impl Log {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The first positions of the faulty batches.
    pub fn faulty(&self) -> &BTreeSet<u64> {
        &self.faulty
    }

    /// The first positions of the batches whose chain hash is not known.
    pub fn unknown(&self) -> &BTreeSet<u64> {
        &self.unknown
    }

    /// The last position, 0 for an empty log.
    pub fn head(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.last)
    }

    /// The index of the batch that holds position `pos`.
    pub fn index_holding(&self, pos: u64) -> Option<usize> {
        if pos == 0 || pos > self.head() {
            return None;
        }
        let i = self.entries.partition_point(|e| e.first <= pos);
        Some(i - 1)
    }

    /// The index of the first batch that ends after position `pos`, or the
    /// number of batches if none does.
    pub fn index_after(&self, pos: u64) -> usize {
        self.entries.partition_point(|e| e.last <= pos)
    }

    /// The index of the batch that starts at `first`.
    pub fn index_starting(&self, first: u64) -> Option<usize> {
        let i = self.index_holding(first)?;
        (self.entries[i].first == first).then_some(i)
    }

    /// The batch that starts at `first`.
    pub fn starting(&self, first: u64) -> Option<&Entry> {
        self.index_starting(first).map(|i| &self.entries[i])
    }

    /// The chain hash at position `pos`: 0 for 0, that of the batch ending
    /// there if it is known, `None` otherwise.
    pub fn hash_at(&self, pos: u64) -> Option<u64> {
        if pos == 0 {
            return Some(0);
        }
        let e = &self.entries[self.index_holding(pos)?];
        if e.last == pos { e.hash } else { None }
    }

    /// Whether a batch ends at `pos`, or `pos` is 0.
    pub fn ends_at(&self, pos: u64) -> bool {
        pos == 0
            || self
                .index_holding(pos)
                .is_some_and(|i| self.entries[i].last == pos)
    }

    pub fn get(&self, i: usize) -> &Entry {
        &self.entries[i]
    }

    /// Adds a batch after the last.
    pub fn push(&mut self, e: Entry) {
        debug_assert_eq!(e.first, self.head() + 1);
        if !e.intact {
            self.faulty.insert(e.first);
        }
        if e.hash.is_none() {
            self.unknown.insert(e.first);
        }
        self.entries.push(e);
    }

    /// Records the chain hash of batch `i`, and its header when given.
    pub fn learn(&mut self, i: usize, hash: u64, header: Option<BatchHeader>) {
        let e = &mut self.entries[i];
        e.hash = Some(hash);
        if header.is_some() {
            e.header = header;
        }
        self.unknown.remove(&e.first);
    }

    /// Marks batch `i` faulty. Returns whether it was intact.
    pub fn mark_faulty(&mut self, i: usize) -> bool {
        let e = &mut self.entries[i];
        let was = e.intact;
        e.intact = false;
        self.faulty.insert(e.first);
        was
    }

    /// Records that batch `i` was written whole again by operation `seq`.
    pub fn rewritten(&mut self, i: usize, header: BatchHeader, seq: u64) {
        let e = &mut self.entries[i];
        e.intact = true;
        e.header = Some(header);
        e.written = seq;
        self.faulty.remove(&e.first);
    }

    /// Sets the last position of the last batch, whose end was unknown.
    pub fn set_last_end(&mut self, last: u64) {
        if let Some(e) = self.entries.last_mut() {
            e.last = last;
        }
    }

    /// Removes every batch after position `after`. Returns how many.
    pub fn truncate_after(&mut self, after: u64) -> usize {
        let keep = self.index_after(after);
        let removed = self.entries.len() - keep;
        self.entries.truncate(keep);
        let _ = self.faulty.split_off(&(after + 1));
        let _ = self.unknown.split_off(&(after + 1));
        removed
    }

    /// Fills in chain hashes that follow from what is known: the hash of a
    /// batch is the parent named by the next batch's header.
    pub fn derive_hashes(&mut self) {
        for i in (1..self.entries.len()).rev() {
            if self.entries[i - 1].hash.is_none()
                && let Some(h) = self.entries[i].header
            {
                self.learn(i - 1, h.parent, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(first: u64, last: u64, hash: Option<u64>, intact: bool) -> Entry {
        Entry {
            first,
            last,
            hash,
            header: None,
            intact,
            written: 0,
        }
    }

    #[test]
    fn positions_find_their_batches_and_truncation_forgets_what_it_removes() {
        let mut log = Log::default();
        log.push(entry(1, 3, Some(10), true));
        log.push(entry(4, 4, None, false));
        log.push(entry(5, 9, Some(30), true));
        assert_eq!(log.head(), 9);
        assert_eq!(log.index_holding(3), Some(0));
        assert_eq!(log.index_holding(4), Some(1));
        assert_eq!(log.index_holding(7), Some(2));
        assert_eq!(log.index_holding(10), None);
        assert_eq!(log.index_after(3), 1);
        assert_eq!(log.index_after(0), 0);
        assert_eq!(log.hash_at(3), Some(10));
        assert_eq!(log.hash_at(4), None);
        assert_eq!(log.hash_at(6), None);
        assert!(log.ends_at(4) && !log.ends_at(5) && log.ends_at(0));
        assert_eq!(log.faulty().len(), 1);
        assert_eq!(log.unknown().len(), 1);
        assert_eq!(log.truncate_after(3), 2);
        assert_eq!(log.head(), 3);
        assert!(log.faulty().is_empty() && log.unknown().is_empty());
    }
}
