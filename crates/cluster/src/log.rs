//! What a replica knows of its own log: one entry per batch.

use std::collections::{BTreeSet, VecDeque};

use zr_core::Nanos;
use zr_wal::batch::{BatchHeader, BatchMark, batch_header_hash_for};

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
    /// Control-entry mark (`Plain`, `Group` bit 0, or `Incarnation` bit 1).
    pub mark: BatchMark,
    /// Whether the batch on disk is whole. A batch that is not is faulty:
    /// never taken for absent (D315, D316).
    pub intact: bool,
    /// The number of the disk operation that last wrote it, 0 if it was
    /// found at start. It is durable once that operation has completed.
    pub written: u64,
    /// The bytes of the log's batches up to this one's end, counted from
    /// the log's first batch, as [`Log::push`] sets it: what it is given is
    /// not read.
    pub total: u64,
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
///
/// The batches are a ring, so that a release, which takes them from the
/// front while the replica's thread waits, moves none of those that stay:
/// it costs what goes, never what stays. The ring keeps its room once it
/// has grown, as a release or a rebase leaves it, until a trim hands back
/// to the allocator what a log that stayed short no longer needs
/// ([`Log::trim`]); it grows
/// only when the log is longer than its room, so its room is what the
/// log's longest held, as with a plain vector. Unlike a plain vector, which
/// touched only the longest length it held, a ring that runs round its end
/// touches all of its room: up to twice that length is resident. A log with
/// a snapshot every 100,000 batches peaks near 200,000 when its snapshots
/// lag nothing and near 220,000 when they lag up to 20,000 positions: a
/// plain vector kept about 20 MiB and about 22 MiB resident, the ring keeps
/// 26 MiB in both, at 104 bytes a batch. It grows by doubling, as a vector
/// does: growing it closer to its length would, once it runs round its end,
/// move batches on the replica's thread each time the longest log grows,
/// and sizing it once to the bound would make all of the bound resident.
///
/// Each batch carries the bytes of the log up to its end, so that the bytes
/// after any position cost one search and one subtraction. A batch without
/// a header counts as the most a batch may be, and keeps that count when its
/// header is learned later: the count is never below what the log holds.
#[derive(Clone, Debug)]
pub(crate) struct Log {
    base: u64,
    base_hash: Option<u64>,
    entries: VecDeque<Entry>,
    faulty: BTreeSet<u64>,
    unknown: BTreeSet<u64>,
    /// The first positions of batches split or cut out of a faulty run
    /// without a header whose preceding batch has not yet been rewritten:
    /// the store holds no batch starting there until the batch before it
    /// is written, or released through it.
    joined: BTreeSet<u64>,
    /// The first positions of batches carrying the group-entry mark (flag bit 0).
    /// Membership rules (`first_marked_after`) intentionally exclude incarnation
    /// entries.
    marked: BTreeSet<u64>,
    /// The first positions of batches carrying the incarnation-entry mark
    /// (flag bit 1).
    incarnations: BTreeSet<u64>,
    /// Since when the log has held at most a quarter of its room, at every
    /// look [`Log::trim`] took: `None` while it holds more.
    low_since: Option<Nanos>,
    /// The bytes counted up to the base: the running count the first
    /// batch's continues.
    base_total: u64,
    /// The bytes a batch without a header counts as.
    headerless: u64,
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
            entries: VecDeque::new(),
            faulty: BTreeSet::new(),
            unknown: BTreeSet::new(),
            joined: BTreeSet::new(),
            marked: BTreeSet::new(),
            incarnations: BTreeSet::new(),
            low_since: None,
            base_total: 0,
            headerless: 0,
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

    /// Counts each batch added without a header as `len` bytes.
    pub fn count_headerless_as(&mut self, len: u64) {
        self.headerless = len;
    }

    /// The bytes of the batches after position `pos`, a batch that holds
    /// `pos` counted whole: all of them below the base.
    pub fn bytes_after(&self, pos: u64) -> u64 {
        self.end_total() - self.total_before(self.index_after(pos))
    }

    /// The bytes counted up to the end of the batch before batch `i`.
    fn total_before(&self, i: usize) -> u64 {
        match i {
            0 => self.base_total,
            _ => self.entries[i - 1].total,
        }
    }

    /// The bytes counted up to the end of the last batch.
    fn end_total(&self) -> u64 {
        self.entries.back().map_or(self.base_total, |e| e.total)
    }

    /// How many batches the ring has room for before it grows.
    pub fn room(&self) -> usize {
        self.entries.capacity()
    }

    /// The batches, in order. A run of them from index `i` is
    /// `entries().range(i..)`.
    pub fn entries(&self) -> &VecDeque<Entry> {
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

    /// Whether the batch starting at `first` was split or cut from a
    /// joined run and waits for the batch before it to be rewritten before
    /// the store holds a batch starting there.
    pub fn is_joined(&self, first: u64) -> bool {
        self.joined.contains(&first)
    }

    /// The lowest position strictly above `pos` holding a marked group-entry
    /// batch, if any.
    #[inline]
    pub fn first_marked_after(&self, pos: u64) -> Option<u64> {
        if self.marked.is_empty() {
            return None;
        }
        let next = pos.checked_add(1)?;
        self.marked.range(next..).next().copied()
    }

    /// Whether the log holds any marked group-entry batch strictly above `pos`.
    #[inline]
    pub fn has_marked_after(&self, pos: u64) -> bool {
        self.first_marked_after(pos).is_some()
    }

    /// The lowest position strictly above `pos` holding an incarnation-entry
    /// batch (flag bit 1), if any.
    #[inline]
    pub fn first_incarnation_after(&self, pos: u64) -> Option<u64> {
        if self.incarnations.is_empty() {
            return None;
        }
        let next = pos.checked_add(1)?;
        self.incarnations.range(next..).next().copied()
    }

    #[cfg(test)]
    pub fn joined(&self) -> &BTreeSet<u64> {
        &self.joined
    }

    /// The last position: the base for an empty log.
    pub fn head(&self) -> u64 {
        self.entries.back().map_or(self.base, |e| e.last)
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

    /// The chain hash of the batch holding `pos`, or the base's at the base
    /// (0 at position 0), if known. `None` below the base, past the head, or
    /// when the batch's hash is unknown.
    pub fn chain_hash_at(&self, pos: u64) -> Option<u64> {
        if pos == 0 {
            return Some(0);
        }
        if pos == self.base {
            return self.base_hash;
        }
        self.entries[self.index_holding(pos)?].hash
    }

    /// The view of the batch holding `pos`, if the batch is held, intact, and
    /// its header is known.
    pub fn view_at(&self, pos: u64) -> Option<u64> {
        let entry = &self.entries[self.index_holding(pos)?];
        entry.intact.then_some(entry.header?.view)
    }

    /// The highest position in `(above, min(upto, head)]` belonging to a batch
    /// prepared in `view`, or `None` if there is none or if any faulty batch
    /// overlaps that range. Views never decrease along the log, so when no
    /// faulty batch overlaps the range the lookup is a binary search.
    pub fn last_in_view(&self, view: u64, above: u64, upto: u64) -> Option<u64> {
        let hi_pos = upto.min(self.head());
        if hi_pos <= above || hi_pos <= self.base {
            return None;
        }
        let lo_pos = above.max(self.base) + 1;
        let lo_idx = self.index_holding(lo_pos)?;
        let hi_idx = self.index_holding(hi_pos)?;
        let first_lo = self.entries[lo_idx].first;
        let first_hi = self.entries[hi_idx].first;
        if self.faulty.range(first_lo..=first_hi).next().is_some() {
            return None;
        }
        let mut lo = lo_idx;
        let mut hi = hi_idx + 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let v = self.entries[mid].header?.view;
            if v <= view {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == lo_idx {
            return None;
        }
        let entry = &self.entries[lo - 1];
        (entry.header?.view == view).then_some(entry.last.min(hi_pos))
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

    /// Adds a batch after the last, counting its bytes.
    pub fn push(&mut self, mut e: Entry) {
        debug_assert_eq!(e.first, self.head() + 1);
        e.total = self.end_total() + e.header.map_or(self.headerless, |h| h.len() as u64);
        if !e.intact {
            self.faulty.insert(e.first);
        }
        if e.hash.is_none() {
            self.unknown.insert(e.first);
        }
        match e.mark {
            BatchMark::Plain => {}
            BatchMark::Group => {
                self.marked.insert(e.first);
            }
            BatchMark::Incarnation => {
                self.incarnations.insert(e.first);
            }
        }
        self.entries.push_back(e);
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

    /// Records the control-entry mark of batch `i`.
    pub fn set_mark(&mut self, i: usize, mark: BatchMark) {
        let e = &mut self.entries[i];
        e.mark = mark;
        match mark {
            BatchMark::Plain => {
                self.marked.remove(&e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Group => {
                self.marked.insert(e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Incarnation => {
                self.marked.remove(&e.first);
                self.incarnations.insert(e.first);
            }
        }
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
    /// with the chain hash the whole had. Both stay faulty. The first part
    /// counts its header's length, at most what the whole counted, and the
    /// rest what remains.
    #[cfg(test)]
    pub fn split(&mut self, i: usize, header: BatchHeader) {
        self.split_mark(i, header, BatchMark::Plain);
    }

    /// Splits batch `i` like [`Log::split`], recording the first part's
    /// control-entry mark and computing its hash accordingly.
    pub fn split_mark(&mut self, i: usize, header: BatchHeader, mark: BatchMark) {
        let before = self.total_before(i);
        let e = &mut self.entries[i];
        let at = header.last().0;
        debug_assert!(e.header.is_none() && !e.intact);
        debug_assert!(header.first.0 == e.first && at < e.last);
        let rest = Entry {
            first: at + 1,
            last: e.last,
            hash: e.hash,
            header: None,
            mark: BatchMark::Plain,
            intact: false,
            written: e.written,
            total: e.total,
        };
        e.total = (before + header.len() as u64).min(e.total);
        e.last = at;
        e.hash = Some(batch_header_hash_for(&header, mark));
        e.header = Some(header);
        e.mark = mark;
        match mark {
            BatchMark::Plain => {
                self.marked.remove(&e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Group => {
                self.marked.insert(e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Incarnation => {
                self.marked.remove(&e.first);
                self.incarnations.insert(e.first);
            }
        }
        self.unknown.remove(&e.first);
        self.faulty.insert(rest.first);
        self.joined.insert(rest.first);
        if rest.hash.is_none() {
            self.unknown.insert(rest.first);
        }
        self.entries.insert(i + 1, rest);
    }

    /// Cuts batch `i`, a faulty batch without a header, after position `at`
    /// inside it, where a batch is known to end without its header being
    /// known. The first part's chain hash is not known; the second keeps
    /// what was known of the whole (its end, and its chain hash if the
    /// batch after it told it). Both stay faulty and without a header. The
    /// first part counts as a batch without a header, at most what the
    /// whole counted, and the rest what remains.
    pub fn cut(&mut self, i: usize, at: u64) {
        let before = self.total_before(i);
        let headerless = self.headerless;
        let e = &mut self.entries[i];
        debug_assert!(e.header.is_none() && !e.intact);
        debug_assert!(e.first <= at && at < e.last);
        let rest = Entry {
            first: at + 1,
            last: e.last,
            hash: e.hash,
            header: None,
            mark: BatchMark::Plain,
            intact: false,
            written: e.written,
            total: e.total,
        };
        e.total = (before + headerless).min(e.total);
        e.last = at;
        e.hash = None;
        self.unknown.insert(e.first);
        self.faulty.insert(rest.first);
        self.joined.insert(rest.first);
        if rest.hash.is_none() {
            self.unknown.insert(rest.first);
        }
        self.entries.insert(i + 1, rest);
    }

    /// Records that batch `i` was written whole again by operation `seq`.
    #[cfg(test)]
    pub fn rewritten(&mut self, i: usize, header: BatchHeader, seq: u64) {
        self.rewritten_mark(i, header, BatchMark::Plain, seq);
    }

    /// Records that batch `i` was written whole again by operation `seq`,
    /// recording its control-entry mark.
    pub fn rewritten_mark(&mut self, i: usize, header: BatchHeader, mark: BatchMark, seq: u64) {
        let e = &mut self.entries[i];
        e.intact = true;
        e.header = Some(header);
        e.mark = mark;
        e.written = seq;
        match mark {
            BatchMark::Plain => {
                self.marked.remove(&e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Group => {
                self.marked.insert(e.first);
                self.incarnations.remove(&e.first);
            }
            BatchMark::Incarnation => {
                self.marked.remove(&e.first);
                self.incarnations.insert(e.first);
            }
        }
        self.faulty.remove(&e.first);
        self.joined.remove(&e.first);
        if let Some(next) = header.last().0.checked_add(1) {
            self.joined.remove(&next);
        }
    }

    /// Sets the last position of the last batch, whose end was unknown.
    pub fn set_last_end(&mut self, last: u64) {
        if let Some(e) = self.entries.back_mut() {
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
        self.base_total = self.total_before(gone);
        // From the front of the ring: none of the batches that stay moves.
        self.entries.drain(..gone);
        // `split_off` walks one of the set's two halves to count it, not each
        // member that goes. Timed against taking the members one at a time
        // from the front, on logs whose batches are all faulty, a release of
        // 4,096 was faster with `split_off` at the median and in the worst
        // round, at every size from 8,192 batches to the bound.
        self.faulty = self.faulty.split_off(&(upto + 1));
        self.unknown = self.unknown.split_off(&(upto + 1));
        self.joined = self.joined.split_off(&(upto + 1));
        self.marked = self.marked.split_off(&(upto + 1));
        self.incarnations = self.incarnations.split_off(&(upto + 1));
        // A release through a headerless run relabels what remains to start
        // right after `upto`, so the store holds a batch there.
        self.joined.remove(&(upto + 1));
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
        // Emptied in place, keeping the ring's room, so that the log that
        // follows does not grow it again from nothing, copying as it grows.
        self.entries.clear();
        self.faulty.clear();
        self.unknown.clear();
        self.joined.clear();
        self.marked.clear();
        self.incarnations.clear();
        self.base = base;
        self.base_hash = Some(hash);
        gone
    }

    /// Removes every batch after position `after`. Returns how many.
    pub fn truncate_after(&mut self, after: u64) -> usize {
        let keep = self.index_after(after);
        let removed = self.entries.len() - keep;
        self.entries.truncate(keep);
        // As in a release, `split_off`: timed against taking the members one
        // at a time from the back, a truncation of 64 batches cost the same
        // to within the noise, and taking them one at a time was not faster
        // at every size.
        let _ = self.faulty.split_off(&(after + 1));
        let _ = self.unknown.split_off(&(after + 1));
        let _ = self.joined.split_off(&(after + 1));
        let _ = self.marked.split_off(&(after + 1));
        let _ = self.incarnations.split_off(&(after + 1));
        removed
    }

    /// Gives back the room the log no longer needs, keeping room for twice
    /// its length, up to a power of two and never less than `floor`, once
    /// that has been less than its room at every look for `after` and the
    /// look is `quiet`: when nothing waits on the log, so that no command is
    /// waiting when the copy is made. Returns whether it trimmed. Zero
    /// `after` never trims.
    ///
    /// A room that doubling left is a power of two, so the log counts as
    /// short while it holds at most a quarter of its room, and the trim
    /// leaves it room to double before it grows again. A log under steady
    /// load, whose shortest length is at least half its longest, is thus
    /// never trimmed, however long it is quiet, and one whose length swings
    /// wider than that is trimmed at most once each `after`. A trim moves
    /// the batches the log holds, at most a quarter of its room, and hands
    /// the rest of the room back to the allocator. The allocator returns it
    /// to the system when the room is a mapping of its own; when the room
    /// lies in a larger heap it keeps it for the process's later
    /// allocations, and the process's resident bytes do not fall. The
    /// trim's time is mostly that return to the system, up to 104 MiB at the
    /// default bound, for a full log that a rebase emptied.
    pub fn trim(&mut self, now: Nanos, after: Nanos, floor: usize, quiet: bool) -> bool {
        let target = (2 * self.entries.len()).max(floor).next_power_of_two();
        if after == 0 || target >= self.entries.capacity() {
            self.low_since = None;
            return false;
        }
        let since = *self.low_since.get_or_insert(now);
        if !quiet || now < since.saturating_add(after) {
            return false;
        }
        self.entries.shrink_to(target);
        self.low_since = None;
        true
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
    use zr_base::Rng;

    use super::*;

    fn entry(first: u64, last: u64, hash: Option<u64>, intact: bool) -> Entry {
        Entry {
            first,
            last,
            hash,
            header: None,
            mark: BatchMark::Plain,
            intact,
            written: 0,
            total: 0,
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
    fn the_bytes_after_a_position_follow_the_batches_as_they_are_added_released_split_and_removed()
    {
        // A batch with a header of `bytes` bytes in all.
        let with = |first: u64, last: u64, bytes: u32| Entry {
            header: Some(BatchHeader {
                body_len: bytes - zr_wal::batch::BATCH_HEADER as u32,
                ..header(first, (last - first + 1) as u32, 0)
            }),
            ..entry(first, last, Some(first * 10), true)
        };
        let mut log = Log::default();
        log.count_headerless_as(1_000);
        log.push(with(1, 1, 100));
        log.push(with(2, 3, 200));
        // Without a header: counted as the most a batch may be.
        log.push(entry(4, 6, None, false));
        log.push(with(7, 7, 300));
        assert_eq!(log.bytes_after(0), 1_600);
        assert_eq!(log.bytes_after(1), 1_500);
        // A position inside a batch counts the whole batch.
        assert_eq!(log.bytes_after(2), 1_500);
        assert_eq!(log.bytes_after(3), 1_300);
        assert_eq!(log.bytes_after(6), 300);
        assert_eq!(log.bytes_after(7), 0);
        assert_eq!(log.bytes_after(9), 0);

        // A release leaves the bytes after the new base as they were, and
        // a position below it counts every batch the log holds.
        assert_eq!(log.release_to(3), Some(2));
        assert_eq!(log.bytes_after(3), 1_300);
        assert_eq!(log.bytes_after(0), 1_300);

        // A split gives the first part its header's length and the rest
        // what remains of the whole.
        log.split(
            0,
            BatchHeader {
                body_len: 100 - zr_wal::batch::BATCH_HEADER as u32,
                ..header(4, 1, 30)
            },
        );
        assert_eq!(log.bytes_after(3), 1_300);
        assert_eq!(log.bytes_after(4), 1_200);
        // A cut counts the first part as a batch without a header, at most
        // the whole: never less than the batch holds.
        log.cut(1, 5);
        assert_eq!(log.bytes_after(4), 1_200);
        assert_eq!(log.bytes_after(5), 300);

        // What is removed from the end is not counted, and what is added
        // after it is.
        assert_eq!(log.truncate_after(5), 2);
        assert_eq!(log.bytes_after(3), 1_000);
        assert_eq!(log.bytes_after(5), 0);
        log.push(with(6, 6, 100));
        assert_eq!(log.bytes_after(5), 100);
        assert_eq!(log.bytes_after(3), 1_100);

        // A rebase past the head empties the log; it counts from there.
        assert_eq!(log.rebase(20, 99), 3);
        assert_eq!(log.bytes_after(20), 0);
        log.push(with(21, 22, 400));
        assert_eq!(log.bytes_after(20), 400);
        assert_eq!(log.bytes_after(21), 400);
        assert_eq!(log.bytes_after(22), 0);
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
                mark: BatchMark::Plain,
                intact: true,
                written: first,
                total: 0,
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

    /// The cost of a release step and of a truncation where the two sets
    /// hold the most they can: every batch faulty and of unknown chain hash,
    /// but the one the release stops at. At sizes from two release steps to
    /// the default bound, 200,000 being about as long as the log grows at
    /// the runtime's default snapshot interval with one record a batch. Each log
    /// is filled before the clock starts; the times are printed and not
    /// judged. Run it in release mode with `--nocapture` to read them.
    #[test]
    fn steps_on_logs_whose_batches_are_all_faulty_print_how_long_they_took() {
        let cfg = crate::Config::new(1, 0, 0, 3, 0);
        let (step, pipeline) = (cfg.release_step, cfg.pipeline);
        for size in [2 * step, 8 * step, 200_000, cfg.max_batches] {
            let mut log = Log::default();
            for first in 1..=size as u64 {
                log.push(Entry {
                    first,
                    last: first,
                    hash: (first == step as u64).then_some(first),
                    header: None,
                    mark: BatchMark::Plain,
                    intact: false,
                    written: first,
                    total: 0,
                });
            }
            let mut cut = log.clone();
            let started = std::time::Instant::now();
            let gone = std::hint::black_box(&mut log).release_to(step as u64);
            let release = started.elapsed();
            assert_eq!(std::hint::black_box(gone), Some(step));
            assert_eq!(
                (log.faulty().len(), log.unknown().len()),
                (size - step, size - step)
            );
            let started = std::time::Instant::now();
            let removed = std::hint::black_box(&mut cut).truncate_after((size - pipeline) as u64);
            let truncation = started.elapsed();
            assert_eq!(std::hint::black_box(removed), pipeline);
            assert_eq!(
                (cut.faulty().len(), cut.unknown().len()),
                (size - pipeline, size - pipeline - 1)
            );
            println!(
                "dense log of {size}: release of {step}: {} ns, truncation of the last {pipeline}: {} ns",
                release.as_nanos(),
                truncation.as_nanos(),
            );
        }
    }

    /// A release takes its batches from the front of the ring: each batch it
    /// keeps stays where it was in memory, whether or not the ring runs
    /// round its end.
    #[test]
    fn a_release_leaves_every_batch_it_keeps_where_it_was() {
        let mut log = Log::default();
        let mut next = 1;
        let mut add = |log: &mut Log| {
            log.push(entry(next, next, Some(next), true));
            next += 1;
        };
        for _ in 0..64 {
            add(&mut log);
        }
        for wrapped in [false, true] {
            if wrapped {
                // Added to after the release, until the ring runs round its end.
                while log.entries.as_slices().1.is_empty() {
                    add(&mut log);
                }
            }
            assert_eq!(log.entries.as_slices().1.is_empty(), !wrapped);
            let kept: Vec<*const Entry> =
                log.entries.range(16..).map(|e| e as *const Entry).collect();
            assert_eq!(log.release_to(log.get(15).last), Some(16));
            assert_eq!(log.len(), kept.len());
            assert!(
                log.entries
                    .iter()
                    .zip(&kept)
                    .all(|(e, &at)| std::ptr::eq(e, at))
            );
        }
    }

    /// A rebase that empties the log keeps the ring's room, as a release
    /// does, so that the log that follows does not grow it again.
    #[test]
    fn a_rebase_that_empties_the_log_keeps_its_room() {
        let mut log = Log::default();
        for first in 1..=100 {
            log.push(entry(first, first, Some(first), first % 3 != 0));
        }
        let room = log.entries.capacity();
        assert!(room >= 100);
        assert_eq!(log.rebase(500, 7), 100);
        assert_eq!((log.len(), log.base(), log.base_hash()), (0, 500, Some(7)));
        assert!(log.faulty().is_empty() && log.unknown().is_empty());
        assert_eq!(log.entries.capacity(), room);
    }

    /// A log that held at most a quarter of its room at every look for the
    /// period is trimmed, at a look when it is quiet, to twice its length up
    /// to a power of two, never below the floor, and keeps every batch.
    #[test]
    fn a_log_at_most_a_quarter_of_its_room_for_the_period_is_trimmed_to_twice_its_length() {
        let mut log = Log::default();
        for first in 1..=1000 {
            log.push(entry(first, first, Some(first), first % 7 != 0));
        }
        assert_eq!(log.room(), 1024);
        assert_eq!(log.release_to(900), Some(900));
        let kept: Vec<(u64, u64)> = log.entries.iter().map(|e| (e.first, e.last)).collect();
        let faulty = log.faulty().clone();
        // Off when the period is zero.
        assert!(!log.trim(0, 0, 4, true));
        assert!(!log.trim(1_000, 0, 4, true));
        // The period starts at the first look under a quarter.
        assert!(!log.trim(100, 10, 4, true));
        assert!(!log.trim(109, 10, 4, true));
        // A look at a quarter or more starts it again.
        for first in 1001..=1200 {
            log.push(entry(first, first, Some(first), true));
        }
        assert!(!log.trim(110, 10, 4, true));
        assert_eq!(log.truncate_after(1000), 200);
        assert!(!log.trim(111, 10, 4, true));
        assert!(!log.trim(120, 10, 4, true));
        // Not while something waits on the log.
        assert!(!log.trim(121, 10, 4, false));
        assert_eq!(log.room(), 1024);
        assert!(log.trim(122, 10, 4, true));
        assert_eq!(log.room(), 256);
        assert_eq!(
            log.entries
                .iter()
                .map(|e| (e.first, e.last))
                .collect::<Vec<_>>(),
            kept
        );
        assert_eq!(log.faulty(), &faulty);
        // Now over a quarter: no other trim, however long.
        assert!(!log.trim(1_000, 10, 4, true));
        assert!(!log.trim(1_000_000, 10, 4, true));
        // Emptied, it keeps the floor, up to a power of two.
        assert_eq!(log.rebase(5_000, 9), 100);
        assert!(!log.trim(2_000_000, 10, 100, true));
        assert!(log.trim(2_000_010, 10, 100, true));
        assert_eq!(log.room(), 128);
        assert!(!log.trim(3_000_000, 10, 100, true));
        assert!(!log.trim(4_000_000, 10, 100, true));
    }

    /// A log emptied by a rebase that fills again slowly is trimmed once,
    /// part way, then grows by doubling and is not trimmed again: at each
    /// size twice its length is more than the room doubling gave it. One that
    /// passes a quarter of its room within the period is not trimmed.
    #[test]
    fn a_log_that_fills_again_after_it_was_emptied_is_trimmed_at_most_once() {
        for (per_look, trims) in [(1, 1), (100, 0)] {
            let mut log = Log::default();
            for first in 1..=1000 {
                log.push(entry(first, first, Some(first), true));
            }
            assert_eq!(log.rebase(2_000, 1), 1000);
            assert_eq!((log.len(), log.room()), (0, 1024));
            let (mut done, mut next) = (0, 2_001);
            for look in 0..10_000 {
                for _ in 0..per_look {
                    log.push(entry(next, next, Some(next), true));
                    next += 1;
                }
                done += u32::from(log.trim(look, 10, 4, true));
                if log.len() >= 5_000 {
                    break;
                }
            }
            assert_eq!(done, trims, "{per_look} batches a look");
            assert_eq!(log.len(), 5_000);
        }
    }

    /// The cost of one trim at the default bound, in its two worst
    /// arrangements: a full log released to a quarter of its room, the most
    /// batches a trim moves, its batches at the end of the buffer, past the
    /// room it is trimmed to, so every one is moved, and three quarters of
    /// the room given back; and a full log emptied by a rebase, nothing
    /// moved and all but the floor given back. The times are printed and not
    /// judged. Run it in release mode with `--nocapture` to read them.
    #[test]
    fn a_trim_of_a_full_log_released_to_a_quarter_or_emptied_prints_how_long_it_took() {
        let cfg = crate::Config::new(1, 0, 0, 3, 0);
        let max = cfg.max_batches;
        let floor = cfg.release_step.max(cfg.pipeline);
        for len in [max / 4, 0] {
            let mut log = Log::default();
            for first in 1..=max as u64 {
                log.push(entry(first, first, Some(first), true));
            }
            assert_eq!(log.room(), max);
            if len == 0 {
                assert_eq!(log.rebase(2 * max as u64, 1), max);
            } else {
                assert_eq!(log.release_to((max - len) as u64), Some(max - len));
            }
            assert!(!log.trim(0, 1, floor, true));
            let started = std::time::Instant::now();
            let trimmed = std::hint::black_box(&mut log).trim(1, 1, floor, true);
            let took = started.elapsed();
            assert!(trimmed);
            assert_eq!(log.room(), (2 * len).max(floor));
            assert_eq!(log.len(), len);
            if len > 0 {
                assert_eq!(log.get(0).first, (max - len + 1) as u64);
                assert_eq!(log.get(len - 1).last, max as u64);
            }
            println!(
                "trim of a full log of {max} holding {len}: {} ns (room {} entries of {} bytes after it)",
                took.as_nanos(),
                log.room(),
                size_of::<Entry>(),
            );
        }
    }

    /// The log as it was kept before its batches became a ring: a plain
    /// vector, drained from the front at a release. Its methods are the
    /// ones the log had, unchanged, so that the ring can be checked
    /// against them.
    struct VecLog {
        base: u64,
        base_hash: Option<u64>,
        entries: Vec<Entry>,
        faulty: BTreeSet<u64>,
        unknown: BTreeSet<u64>,
        joined: BTreeSet<u64>,
    }

    impl VecLog {
        fn after(base: u64, hash: u64) -> VecLog {
            VecLog {
                base_hash: Some(hash),
                ..VecLog::after_unknown(base)
            }
        }

        fn after_unknown(base: u64) -> VecLog {
            VecLog {
                base,
                base_hash: None,
                entries: Vec::new(),
                faulty: BTreeSet::new(),
                unknown: BTreeSet::new(),
                joined: BTreeSet::new(),
            }
        }

        fn learn_base(&mut self, hash: u64) {
            self.base_hash.get_or_insert(hash);
        }

        fn head(&self) -> u64 {
            self.entries.last().map_or(self.base, |e| e.last)
        }

        fn index_holding(&self, pos: u64) -> Option<usize> {
            if pos <= self.base || pos > self.head() {
                return None;
            }
            let i = self.entries.partition_point(|e| e.first <= pos);
            Some(i - 1)
        }

        fn index_after(&self, pos: u64) -> usize {
            self.entries.partition_point(|e| e.last <= pos)
        }

        fn index_starting(&self, first: u64) -> Option<usize> {
            let i = self.index_holding(first)?;
            (self.entries[i].first == first).then_some(i)
        }

        fn starting(&self, first: u64) -> Option<&Entry> {
            self.index_starting(first).map(|i| &self.entries[i])
        }

        fn hash_at(&self, pos: u64) -> Option<u64> {
            if pos == self.base {
                return self.base_hash;
            }
            let e = &self.entries[self.index_holding(pos)?];
            if e.last == pos { e.hash } else { None }
        }

        fn ends_at(&self, pos: u64) -> bool {
            pos == self.base
                || self
                    .index_holding(pos)
                    .is_some_and(|i| self.entries[i].last == pos)
        }

        fn push(&mut self, e: Entry) {
            debug_assert_eq!(e.first, self.head() + 1);
            if !e.intact {
                self.faulty.insert(e.first);
            }
            if e.hash.is_none() {
                self.unknown.insert(e.first);
            }
            self.entries.push(e);
        }

        fn learn(&mut self, i: usize, hash: u64, header: Option<BatchHeader>) {
            let e = &mut self.entries[i];
            e.hash = Some(hash);
            if header.is_some() {
                e.header = header;
            }
            self.unknown.remove(&e.first);
        }

        fn mark_faulty(&mut self, i: usize) -> bool {
            let e = &mut self.entries[i];
            let was = e.intact;
            e.intact = false;
            self.faulty.insert(e.first);
            was
        }

        fn first_without_header(&self) -> Option<u64> {
            self.faulty
                .iter()
                .copied()
                .find(|&first| self.starting(first).is_some_and(|e| e.header.is_none()))
        }

        fn split(&mut self, i: usize, header: BatchHeader) {
            let e = &mut self.entries[i];
            let at = header.last().0;
            debug_assert!(e.header.is_none() && !e.intact);
            debug_assert!(header.first.0 == e.first && at < e.last);
            let rest = Entry {
                first: at + 1,
                last: e.last,
                hash: e.hash,
                header: None,
                mark: BatchMark::Plain,
                intact: false,
                written: e.written,
                total: 0,
            };
            e.last = at;
            e.hash = Some(header.hash());
            e.header = Some(header);
            self.unknown.remove(&e.first);
            self.faulty.insert(rest.first);
            self.joined.insert(rest.first);
            if rest.hash.is_none() {
                self.unknown.insert(rest.first);
            }
            self.entries.insert(i + 1, rest);
        }

        fn cut(&mut self, i: usize, at: u64) {
            let e = &mut self.entries[i];
            debug_assert!(e.header.is_none() && !e.intact);
            debug_assert!(e.first <= at && at < e.last);
            let rest = Entry {
                first: at + 1,
                last: e.last,
                hash: e.hash,
                header: None,
                mark: BatchMark::Plain,
                intact: false,
                written: e.written,
                total: 0,
            };
            e.last = at;
            e.hash = None;
            self.unknown.insert(e.first);
            self.faulty.insert(rest.first);
            self.joined.insert(rest.first);
            if rest.hash.is_none() {
                self.unknown.insert(rest.first);
            }
            self.entries.insert(i + 1, rest);
        }

        fn rewritten(&mut self, i: usize, header: BatchHeader, seq: u64) {
            let e = &mut self.entries[i];
            e.intact = true;
            e.header = Some(header);
            e.written = seq;
            self.faulty.remove(&e.first);
            self.joined.remove(&e.first);
            self.joined.remove(&header.last().0.saturating_add(1));
        }

        fn set_last_end(&mut self, last: u64) {
            if let Some(e) = self.entries.last_mut() {
                e.last = last;
            }
        }

        fn release_to(&mut self, upto: u64) -> Option<usize> {
            if upto < self.base || upto > self.head() || !self.ends_at(upto) {
                return None;
            }
            let hash = self.hash_at(upto)?;
            let gone = self.index_after(upto);
            self.entries.drain(..gone);
            self.faulty = self.faulty.split_off(&(upto + 1));
            self.unknown = self.unknown.split_off(&(upto + 1));
            self.joined = self.joined.split_off(&(upto + 1));
            self.joined.remove(&(upto + 1));
            self.base = upto;
            self.base_hash = Some(hash);
            Some(gone)
        }

        fn rebase(&mut self, base: u64, hash: u64) -> usize {
            if base >= self.base && base <= self.head() && self.hash_at(base) == Some(hash) {
                return self.release_to(base).unwrap_or(0);
            }
            let gone = self.entries.len();
            *self = VecLog::after(base, hash);
            gone
        }

        fn truncate_after(&mut self, after: u64) -> usize {
            let keep = self.index_after(after);
            let removed = self.entries.len() - keep;
            self.entries.truncate(keep);
            let _ = self.faulty.split_off(&(after + 1));
            let _ = self.unknown.split_off(&(after + 1));
            let _ = self.joined.split_off(&(after + 1));
            removed
        }

        fn derive_hashes(&mut self) {
            for i in (1..self.entries.len()).rev() {
                if self.entries[i - 1].hash.is_none()
                    && let Some(h) = self.entries[i].header
                {
                    self.learn(i - 1, h.parent, None);
                }
            }
        }
    }

    /// Everything an entry holds, to compare.
    type Seen = (u64, u64, Option<u64>, Option<BatchHeader>, bool, u64);

    fn seen(e: &Entry) -> Seen {
        (e.first, e.last, e.hash, e.header, e.intact, e.written)
    }

    /// Checks that the log and the model answer alike about position `pos`.
    fn same_at(log: &Log, model: &VecLog, pos: u64, at: (u64, u64)) {
        assert_eq!(log.hash_at(pos), model.hash_at(pos), "{at:?} {pos}");
        assert_eq!(log.ends_at(pos), model.ends_at(pos), "{at:?} {pos}");
        assert_eq!(log.index_after(pos), model.index_after(pos), "{at:?} {pos}");
        assert_eq!(
            log.index_holding(pos),
            model.index_holding(pos),
            "{at:?} {pos}"
        );
        assert_eq!(
            log.starting(pos).map(seen),
            model.starting(pos).map(seen),
            "{at:?} {pos}"
        );
    }

    /// Checks that the log and the model hold the same: their bounds,
    /// every entry by iteration, by index and as a run from `from`, and
    /// their two sets.
    fn same_whole(log: &Log, model: &VecLog, from: usize, at: (u64, u64)) {
        assert_eq!(
            (log.base(), log.base_hash(), log.head(), log.len()),
            (
                model.base,
                model.base_hash,
                model.head(),
                model.entries.len()
            ),
            "{at:?}"
        );
        assert!(
            log.entries()
                .iter()
                .map(seen)
                .eq(model.entries.iter().map(seen)),
            "{at:?}"
        );
        for (i, e) in model.entries.iter().enumerate() {
            assert_eq!(seen(log.get(i)), seen(e), "{at:?} {i}");
        }
        let from = from.min(log.len());
        assert!(
            log.entries()
                .range(from..)
                .map(seen)
                .eq(model.entries[from..].iter().map(seen)),
            "{at:?} {from}"
        );
        assert_eq!(log.faulty(), &model.faulty, "{at:?}");
        assert_eq!(log.unknown(), &model.unknown, "{at:?}");
        assert_eq!(log.joined(), &model.joined, "{at:?}");
        assert!(log.joined().is_subset(log.faulty()), "{at:?}");
        assert_eq!(
            log.first_without_header(),
            model.first_without_header(),
            "{at:?}"
        );
    }

    /// A position from a little below the model's base to a little past
    /// its head.
    fn near(rng: &mut Rng, model: &VecLog) -> u64 {
        rng.range(model.base.saturating_sub(2), model.head() + 2)
    }

    /// The end of a batch of the model whose chain hash is known, or its
    /// base: where a release can be made. Within the first two batches,
    /// unless `far`.
    fn release_point(rng: &mut Rng, model: &VecLog, far: bool) -> u64 {
        let n = model.entries.len() as u64;
        if n == 0 {
            return model.base;
        }
        let i = rng.below(if far { n } else { n.min(2) }) as usize;
        model.entries[..=i]
            .iter()
            .rev()
            .find(|e| e.hash.is_some())
            .map_or(model.base, |e| e.last)
    }

    /// The index of a batch of the model that a split or a cut can be made
    /// in: faulty, without a header, and longer than one position.
    fn divisible(rng: &mut Rng, model: &VecLog) -> Option<usize> {
        let n = model.entries.len();
        let start = rng.below(n as u64) as usize;
        (0..n).map(|k| (start + k) % n).find(|&i| {
            let e = &model.entries[i];
            e.header.is_none() && !e.intact && e.first < e.last
        })
    }

    /// Runs `steps` random operations on a log and on the model, from the
    /// same start, checking every answer and, every so often, all that
    /// they hold. The log's length hovers round a target the seed picks,
    /// from 2 to 512 batches, as appends and small releases follow each
    /// other, with now and then a far release, a far truncation or a
    /// rebase that empties it. Returns after how many steps the ring was
    /// found wrapped round its end, and how many times it grew while
    /// wrapped.
    fn run_against_the_model(seed: u64, steps: u64) -> (u64, u64) {
        let mut rng = Rng::new(seed);
        let target = 1 << rng.range(1, 9);
        let base = rng.below(1000);
        let (mut log, mut model) = if rng.below(2) == 0 {
            let hash = rng.next_u64();
            (Log::after(base, hash), VecLog::after(base, hash))
        } else {
            (Log::after_unknown(base), VecLog::after_unknown(base))
        };
        let (mut wrapped, mut grew_wrapped) = (0, 0);
        for step in 0..steps {
            let at = (seed, step);
            let n = model.entries.len();
            let room = log.entries.capacity();
            let was_wrapped = !log.entries.as_slices().1.is_empty();
            let mut kind = rng.below(100);
            // Over the target an append becomes a release, a rebase or a
            // truncation; under it, half of those become appends.
            if kind < 40 && n > target {
                kind = 40 + kind % 20;
            } else if (40..60).contains(&kind) && n < target && rng.below(2) == 0 {
                kind = 0;
            }
            if n == 0 && (60..96).contains(&kind) {
                kind = 0;
            }
            match kind {
                0..40 => {
                    let first = model.head() + 1;
                    let count = 1 + rng.below(4);
                    let intact = rng.below(100) < 88;
                    let parent = model.hash_at(first - 1).unwrap_or(0);
                    let h =
                        (intact || rng.below(2) == 0).then(|| header(first, count as u32, parent));
                    let hash = h.map(|h| h.hash()).filter(|_| rng.below(100) < 85);
                    let e = Entry {
                        first,
                        last: first + count - 1,
                        hash,
                        header: h,
                        mark: BatchMark::Plain,
                        intact,
                        written: step,
                        total: 0,
                    };
                    log.push(e.clone());
                    model.push(e);
                }
                40..55 => {
                    let upto = match rng.below(100) {
                        0..10 => near(&mut rng, &model),
                        10..12 => release_point(&mut rng, &model, true),
                        _ => release_point(&mut rng, &model, false),
                    };
                    assert_eq!(log.release_to(upto), model.release_to(upto), "{at:?}");
                }
                55..58 => {
                    let (base, hash) = if rng.below(20) == 0 {
                        (near(&mut rng, &model) + rng.below(8), rng.next_u64())
                    } else {
                        let far = rng.below(20) == 0;
                        let base = release_point(&mut rng, &model, far);
                        (base, model.hash_at(base).unwrap_or_else(|| rng.next_u64()))
                    };
                    assert_eq!(log.rebase(base, hash), model.rebase(base, hash), "{at:?}");
                }
                58..60 => {
                    let after = if rng.below(10) == 0 {
                        near(&mut rng, &model)
                    } else {
                        model.head().saturating_sub(rng.below(6))
                    };
                    assert_eq!(
                        log.truncate_after(after),
                        model.truncate_after(after),
                        "{at:?}"
                    );
                }
                60..68 => {
                    let i = rng.below(n as u64) as usize;
                    let e = &model.entries[i];
                    let h = (rng.below(2) == 0)
                        .then(|| header(e.first, (e.last - e.first + 1) as u32, rng.next_u64()));
                    let hash = rng.next_u64();
                    log.learn(i, hash, h);
                    model.learn(i, hash, h);
                }
                68..73 => {
                    let i = rng.below(n as u64) as usize;
                    assert_eq!(log.mark_faulty(i), model.mark_faulty(i), "{at:?}");
                }
                73..78 => {
                    let i = rng.below(n as u64) as usize;
                    let e = &model.entries[i];
                    let h = header(e.first, (e.last - e.first + 1) as u32, rng.next_u64());
                    log.rewritten(i, h, step);
                    model.rewritten(i, h, step);
                }
                78..85 => {
                    if let Some(i) = divisible(&mut rng, &model) {
                        let e = &model.entries[i];
                        let count = rng.range(1, e.last - e.first);
                        let h = header(e.first, count as u32, rng.next_u64());
                        log.split(i, h);
                        model.split(i, h);
                    }
                }
                85..92 => {
                    if let Some(i) = divisible(&mut rng, &model) {
                        let e = &model.entries[i];
                        let cut_at = rng.range(e.first, e.last - 1);
                        log.cut(i, cut_at);
                        model.cut(i, cut_at);
                    }
                }
                92..94 => {
                    let e = &model.entries[n - 1];
                    if e.header.is_none() && !e.intact {
                        let last = e.first + rng.below(4);
                        log.set_last_end(last);
                        model.set_last_end(last);
                    }
                }
                94..96 => {
                    log.derive_hashes();
                    model.derive_hashes();
                }
                _ => {
                    let hash = rng.next_u64();
                    log.learn_base(hash);
                    model.learn_base(hash);
                }
            }
            for _ in 0..3 {
                let pos = near(&mut rng, &model);
                same_at(&log, &model, pos, at);
            }
            if step % 16 == 15 || step + 1 == steps {
                let from = rng.below(model.entries.len() as u64 + 1) as usize;
                same_whole(&log, &model, from, at);
            }
            if !log.entries.as_slices().1.is_empty() {
                wrapped += 1;
            }
            if was_wrapped && log.entries.capacity() > room {
                grew_wrapped += 1;
            }
        }
        (wrapped, grew_wrapped)
    }

    #[test]
    fn the_ring_answers_every_question_as_the_plain_vector_did_over_random_operations() {
        let (seeds, steps) = (100, 10_000);
        let (mut wrapped, mut grew_wrapped) = (0, 0);
        for seed in 0..seeds {
            let (w, g) = run_against_the_model(seed, steps);
            wrapped += w;
            grew_wrapped += g;
        }
        println!(
            "{} steps; the ring was wrapped after {wrapped} of them and grew while wrapped {grew_wrapped} times",
            seeds * steps
        );
        // The ring was checked where it differs from a vector: wrapped round
        // its end, and growing from there.
        assert!(
            wrapped * 100 >= seeds * steps,
            "wrapped after {wrapped} steps"
        );
        assert!(grew_wrapped > 0);
    }

    #[test]
    fn last_in_view_for_a_forged_token_is_a_binary_search() {
        let mut log = Log::default();
        let mut parent = 0u64;
        // 4,000 intact multi-record batches across non-decreasing views 1, 2, 5, 9.
        let mut first = 1u64;
        for i in 0..4_000u64 {
            let view = match i {
                0..1_000 => 1,
                1_000..2_000 => 2,
                2_000..3_000 => 5,
                _ => 9,
            };
            let h = BatchHeader {
                view,
                ..header(first, 2, parent)
            };
            parent = h.hash();
            log.push(Entry {
                first,
                last: first + 1,
                hash: Some(parent),
                header: Some(h),
                mark: BatchMark::Plain,
                intact: true,
                written: i + 1,
                total: 0,
            });
            first += 2;
        }
        assert_eq!(log.view_at(1), Some(1));
        assert_eq!(log.view_at(2_000), Some(1));
        assert_eq!(log.view_at(2_001), Some(2));
        assert_eq!(log.view_at(6_000), Some(5));
        assert_eq!(log.view_at(8_000), Some(9));
        assert_eq!(log.view_at(8_001), None);

        // Exact last position in each view, clamped to upto.
        assert_eq!(log.last_in_view(1, 0, 8_000), Some(2_000));
        assert_eq!(log.last_in_view(1, 0, 1_500), Some(1_500));
        assert_eq!(log.last_in_view(2, 2_000, 8_000), Some(4_000));
        assert_eq!(log.last_in_view(2, 3_999, 8_000), Some(4_000));
        assert_eq!(log.last_in_view(2, 4_000, 8_000), None);
        assert_eq!(log.last_in_view(5, 0, 8_000), Some(6_000));
        assert_eq!(log.last_in_view(9, 0, 99_999), Some(8_000));

        // Forged views absent from the log return None cleanly over the full range.
        for forged in [0, 3, 4, 6, 7, 8, 10, u64::MAX - 1] {
            assert_eq!(log.last_in_view(forged, 0, u64::MAX), None);
        }

        // An overlapping faulty batch forces None so the caller falls back to floor F,
        // while a range strictly below or above the faulty batch still works.
        assert!(log.mark_faulty(1_500)); // positions 3_001..=3_002, view 2
        assert_eq!(log.last_in_view(2, 2_000, 4_000), None);
        assert_eq!(log.last_in_view(1, 0, 2_000), Some(2_000));
        assert_eq!(log.last_in_view(5, 4_000, 8_000), Some(6_000));
    }
}
