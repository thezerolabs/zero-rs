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
    /// never taken for absent (D315, D316).
    pub intact: bool,
    /// The number of the disk operation that last wrote it, 0 if it was
    /// found at start. It is durable once that operation has completed.
    pub written: u64,
}

/// The batches of a log, in order of position, with no gaps, from the
/// position after its base, and the sets of those that are faulty or whose
/// chain hash is not known.
///
/// The base is the last position released: everything up to it is held by
/// a snapshot instead, and is committed. A log that never released anything
/// has base 0, whose chain hash is 0. The chain hash at the base is not
/// known only in a log found beside no superblock the replica trusts, whose
/// first batch lost its header.
#[derive(Clone, Debug)]
pub(crate) struct Log {
    base: u64,
    base_hash: Option<u64>,
    entries: Vec<Entry>,
    faulty: BTreeSet<u64>,
    unknown: BTreeSet<u64>,
}

impl Default for Log {
    fn default() -> Log {
        Log::after(0, 0)
    }
}

impl Log {
    /// An empty log that starts after `base`, whose chain hash is `hash`.
    pub fn after(base: u64, hash: u64) -> Log {
        Log {
            base_hash: Some(hash),
            ..Log::after_unknown(base)
        }
    }

    /// An empty log that starts after `base`, whose chain hash is not known.
    pub fn after_unknown(base: u64) -> Log {
        Log {
            base,
            base_hash: None,
            entries: Vec::new(),
            faulty: BTreeSet::new(),
            unknown: BTreeSet::new(),
        }
    }

    /// The last position released.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// The chain hash at the base, if it is known.
    pub fn base_hash(&self) -> Option<u64> {
        self.base_hash
    }

    /// Records the chain hash at the base, if it was not known.
    pub fn learn_base(&mut self, hash: u64) {
        self.base_hash.get_or_insert(hash);
    }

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

    /// The last position: the base for an empty log.
    pub fn head(&self) -> u64 {
        self.entries.last().map_or(self.base, |e| e.last)
    }

    /// The index of the batch that holds position `pos`.
    pub fn index_holding(&self, pos: u64) -> Option<usize> {
        if pos <= self.base || pos > self.head() {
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

    /// The chain hash at position `pos`: the base's at the base, that of
    /// the batch ending there, either if it is known, `None` otherwise and
    /// below the base.
    pub fn hash_at(&self, pos: u64) -> Option<u64> {
        if pos == self.base {
            return self.base_hash;
        }
        let e = &self.entries[self.index_holding(pos)?];
        if e.last == pos { e.hash } else { None }
    }

    /// Whether a batch ends at `pos`, or `pos` is the base.
    pub fn ends_at(&self, pos: u64) -> bool {
        pos == self.base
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

    /// The first position of the lowest faulty batch that has no header. Of
    /// such a batch the log knows where it starts, not that it is one
    /// batch: a store that finds two neighbouring batches without their
    /// headers may report them as one.
    pub fn first_without_header(&self) -> Option<u64> {
        self.faulty
            .iter()
            .copied()
            .find(|&first| self.starting(first).is_some_and(|e| e.header.is_none()))
    }

    /// Splits batch `i`, a faulty batch without a header, where the batch
    /// that `header` describes ends inside it: that batch starts where
    /// batch `i` starts. The first part becomes that batch, with its header
    /// and chain hash; the second is what follows it, without a header,
    /// with the chain hash the whole had. Both stay faulty.
    pub fn split(&mut self, i: usize, header: BatchHeader) {
        let e = &mut self.entries[i];
        let at = header.last().0;
        debug_assert!(e.header.is_none() && !e.intact);
        debug_assert!(header.first.0 == e.first && at < e.last);
        let rest = Entry {
            first: at + 1,
            last: e.last,
            hash: e.hash,
            header: None,
            intact: false,
            written: e.written,
        };
        e.last = at;
        e.hash = Some(header.hash());
        e.header = Some(header);
        self.unknown.remove(&e.first);
        self.faulty.insert(rest.first);
        if rest.hash.is_none() {
            self.unknown.insert(rest.first);
        }
        self.entries.insert(i + 1, rest);
    }

    /// Cuts batch `i`, a faulty batch without a header, after position `at`
    /// inside it, where a batch is known to end without its header being
    /// known. The first part's chain hash is not known; the second keeps
    /// what was known of the whole (its end, and its chain hash if the
    /// batch after it told it). Both stay faulty and without a header.
    pub fn cut(&mut self, i: usize, at: u64) {
        let e = &mut self.entries[i];
        debug_assert!(e.header.is_none() && !e.intact);
        debug_assert!(e.first <= at && at < e.last);
        let rest = Entry {
            first: at + 1,
            last: e.last,
            hash: e.hash,
            header: None,
            intact: false,
            written: e.written,
        };
        e.last = at;
        e.hash = None;
        self.unknown.insert(e.first);
        self.faulty.insert(rest.first);
        if rest.hash.is_none() {
            self.unknown.insert(rest.first);
        }
        self.entries.insert(i + 1, rest);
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

    /// Releases every batch up to `upto`, where a batch whose chain hash is
    /// known ends or which is the base: the log then starts after it.
    /// Returns how many batches went, or `None`, changing nothing, if
    /// `upto` is not such a position.
    pub fn release_to(&mut self, upto: u64) -> Option<usize> {
        if upto < self.base || upto > self.head() || !self.ends_at(upto) {
            return None;
        }
        let hash = self.hash_at(upto)?;
        let gone = self.index_after(upto);
        self.entries.drain(..gone);
        self.faulty = self.faulty.split_off(&(upto + 1));
        self.unknown = self.unknown.split_off(&(upto + 1));
        self.base = upto;
        self.base_hash = Some(hash);
        Some(gone)
    }

    /// Makes the log start after `base`, whose chain hash is `hash`, as a
    /// snapshot taken there is installed. The batches after `base` stay if
    /// they follow it: a batch ends there with that chain hash. Otherwise
    /// every batch goes, and the log is empty. Returns how many batches
    /// went.
    pub fn rebase(&mut self, base: u64, hash: u64) -> usize {
        if base >= self.base && base <= self.head() && self.hash_at(base) == Some(hash) {
            return self.release_to(base).unwrap_or(0);
        }
        let gone = self.entries.len();
        *self = Log::after(base, hash);
        gone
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

    fn header(first: u64, count: u32, parent: u64) -> BatchHeader {
        BatchHeader {
            first: zr_core::Lsn(first),
            count,
            view: 1,
            parent,
            body_len: 0,
            body_crc: 0,
        }
    }

    #[test]
    fn a_batch_without_a_header_is_split_where_a_batch_ends_inside_it() {
        let mut log = Log::default();
        log.push(entry(1, 3, Some(10), true));
        log.push(entry(4, 12, Some(40), false));
        log.push(entry(13, 14, Some(50), true));
        assert_eq!(log.first_without_header(), Some(4));

        // A batch of three ends inside it, then one of four.
        let a = header(4, 3, 10);
        log.split(1, a);
        let parts: Vec<_> = log.entries().iter().map(|e| (e.first, e.last)).collect();
        assert_eq!(parts, [(1, 3), (4, 6), (7, 12), (13, 14)]);
        assert_eq!(log.hash_at(6), Some(a.hash()));
        assert_eq!(log.hash_at(12), Some(40));
        assert_eq!(log.get(1).header, Some(a));
        assert!(!log.get(1).intact && !log.get(2).intact);
        assert_eq!(log.faulty().iter().copied().collect::<Vec<_>>(), [4, 7]);
        assert!(log.unknown().is_empty());
        assert_eq!(log.first_without_header(), Some(7));

        let b = header(7, 4, a.hash());
        log.split(2, b);
        let parts: Vec<_> = log.entries().iter().map(|e| (e.first, e.last)).collect();
        assert_eq!(parts, [(1, 3), (4, 6), (7, 10), (11, 12), (13, 14)]);
        assert_eq!(log.hash_at(10), Some(b.hash()));
        assert_eq!(log.hash_at(12), Some(40));
        assert_eq!(log.faulty().iter().copied().collect::<Vec<_>>(), [4, 7, 11]);
        assert_eq!(log.first_without_header(), Some(11));
        assert_eq!(log.index_holding(11), Some(3));

        // The last part is one batch: its header is learned, and it is
        // faulty until it is written again.
        let c = header(11, 2, b.hash());
        log.learn(3, 40, Some(c));
        assert_eq!(log.first_without_header(), None);
        assert_eq!(log.faulty().len(), 3);
    }

    #[test]
    fn a_split_keeps_what_is_not_known_of_the_part_that_follows() {
        let mut log = Log::default();
        log.push(entry(1, 9, None, false));
        assert_eq!(log.unknown().iter().copied().collect::<Vec<_>>(), [1]);
        let a = header(1, 4, 0);
        log.split(0, a);
        assert_eq!(log.hash_at(4), Some(a.hash()));
        assert_eq!(log.hash_at(9), None);
        assert_eq!(log.unknown().iter().copied().collect::<Vec<_>>(), [5]);
        assert_eq!(log.faulty().iter().copied().collect::<Vec<_>>(), [1, 5]);
    }

    #[test]
    fn a_batch_without_a_header_is_cut_where_a_batch_is_known_to_end_inside_it() {
        let mut log = Log::default();
        log.push(entry(1, 2, Some(10), true));
        log.push(entry(3, 6, Some(30), false));
        log.push(entry(7, 7, Some(40), true));
        log.cut(1, 4);
        let parts: Vec<_> = log.entries().iter().map(|e| (e.first, e.last)).collect();
        assert_eq!(parts, [(1, 2), (3, 4), (5, 6), (7, 7)]);
        assert_eq!(log.hash_at(4), None);
        assert_eq!(log.hash_at(6), Some(30));
        assert!(log.get(1).header.is_none() && log.get(2).header.is_none());
        assert_eq!(log.faulty().iter().copied().collect::<Vec<_>>(), [3, 5]);
        assert_eq!(log.unknown().iter().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(log.first_without_header(), Some(3));

        // The chain hash of the first part is learned as any other.
        log.learn(1, 20, None);
        assert_eq!(log.hash_at(4), Some(20));
        assert!(log.unknown().is_empty());
    }

    #[test]
    fn a_released_log_starts_after_its_base_and_knows_the_chain_hash_there() {
        let mut log = Log::default();
        log.push(entry(1, 3, Some(10), true));
        log.push(entry(4, 4, None, false));
        log.push(entry(5, 9, Some(30), true));
        log.push(entry(10, 12, Some(40), false));
        // Only where a batch with a known chain hash ends.
        assert_eq!(log.release_to(4), None);
        assert_eq!(log.release_to(7), None);
        assert_eq!(log.release_to(13), None);
        assert_eq!(log.release_to(0), Some(0));
        assert_eq!(log.release_to(9), Some(3));
        assert_eq!((log.base(), log.base_hash(), log.head()), (9, Some(30), 12));
        assert_eq!(log.hash_at(9), Some(30));
        assert_eq!(log.hash_at(3), None);
        assert_eq!(log.index_holding(9), None);
        assert_eq!(log.index_holding(10), Some(0));
        assert!(log.ends_at(9) && !log.ends_at(0));
        assert!(log.unknown().is_empty());
        assert_eq!(log.faulty().iter().copied().collect::<Vec<_>>(), vec![10]);
        // Released at its head, the log is empty and its head is the base.
        assert_eq!(log.release_to(12), Some(1));
        assert_eq!((log.len(), log.head(), log.hash_at(12)), (0, 12, Some(40)));
        assert!(log.faulty().is_empty());
        assert_eq!(log.release_to(9), None);
    }

    #[test]
    fn a_rebased_log_keeps_the_batches_that_follow_the_new_base_and_only_those() {
        let mut log = Log::default();
        log.push(entry(1, 3, Some(10), true));
        log.push(entry(4, 6, Some(20), true));
        assert_eq!(log.rebase(3, 10), 1);
        assert_eq!((log.base(), log.len(), log.head()), (3, 1, 6));
        // A base whose chain hash differs from the log's there.
        assert_eq!(log.rebase(6, 99), 1);
        assert_eq!(
            (log.base(), log.base_hash(), log.len(), log.head()),
            (6, Some(99), 0, 6)
        );
        // A base past the end of the log.
        assert_eq!(log.rebase(50, 7), 0);
        assert_eq!((log.base(), log.base_hash(), log.head()), (50, Some(7), 50));
    }

    #[test]
    fn a_log_that_does_not_know_the_chain_hash_at_its_base_learns_it_once() {
        let mut log = Log::after_unknown(5);
        log.push(entry(6, 6, Some(60), false));
        log.push(entry(7, 9, Some(70), true));
        assert_eq!((log.base_hash(), log.hash_at(5)), (None, None));
        assert_eq!(log.hash_at(6), Some(60));
        // Nothing is released at a base whose chain hash is not known.
        assert_eq!(log.release_to(5), None);
        log.learn_base(50);
        log.learn_base(51);
        assert_eq!((log.base_hash(), log.hash_at(5)), (Some(50), Some(50)));
        assert_eq!(Log::default().hash_at(0), Some(0));
        // Released past it, the log knows the chain hash at its new base.
        let mut log = Log::after_unknown(5);
        log.push(entry(6, 6, Some(60), false));
        log.push(entry(7, 9, Some(70), true));
        assert_eq!(log.release_to(6), Some(1));
        assert_eq!((log.base(), log.base_hash()), (6, Some(60)));
    }

    /// The cost of one release step at a full log of the default size:
    /// the time to release its first quarter, printed and not judged.
    /// Each entry is one an append leaves: whole, with its header and its
    /// chain hash. Run it in release mode with `--nocapture` to read it.
    #[test]
    fn releasing_the_first_quarter_of_a_full_log_prints_how_long_it_took() {
        let max = crate::Config::new(1, 0, 0, 3, 0).max_batches;
        let mut log = Log::default();
        let mut parent = 0;
        for first in 1..=max as u64 {
            let h = header(first, 1, parent);
            parent = h.hash();
            log.push(Entry {
                first,
                last: first,
                hash: Some(parent),
                header: Some(h),
                intact: true,
                written: first,
            });
        }
        let quarter = max as u64 / 4;
        let started = std::time::Instant::now();
        let gone = std::hint::black_box(&mut log).release_to(quarter);
        let took = started.elapsed();
        assert_eq!(std::hint::black_box(gone), Some(quarter as usize));
        assert_eq!((log.base(), log.len()), (quarter, max - quarter as usize));
        assert_eq!(
            log.hash_at(quarter),
            Some(log.get(0).header.unwrap().parent)
        );
        println!(
            "release of the first quarter: {} ns ({quarter} of {max} entries of {} bytes, room for {})",
            took.as_nanos(),
            size_of::<Entry>(),
            log.entries.capacity(),
        );
    }
}
