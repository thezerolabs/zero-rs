//! What the store's versions keep that its newest does not, counted to the
//! versions that keep it.
//!
//! Every node and long value of a tree is stamped with the version it was
//! written for: from then it is in that version and in every one after,
//! until a step copies it or lets it go. So what a step stops sharing is
//! held by the versions from its stamp to the one before the step, and by
//! no other; of those, the ones still alive keep it. The ledger keeps it
//! under the newest of them. When that one goes, it moves to the newest
//! alive below it if that one is not older than its stamp, and otherwise
//! no version keeps it any more and it is let go.
//!
//! What a version and every newer one keep beyond the newest is then the
//! sum of what is kept under each, and what holding one version costs
//! beyond holding a newer one is the difference of the two sums. Both are
//! exact at each publish, byte for byte as a node and a long value are
//! counted (see the tree), and [`Version::kept`](crate::Version::kept)
//! reads them.
//!
//! Which versions are alive the ledger learns from the versions
//! themselves: it keeps a weak reference to each, and one that no reader,
//! slot or caller holds any more has gone. Counting what a write copies or
//! lets go costs one search of the stamps of the versions alive, a compare
//! or two while no reader holds an old version, and an add; the rest is
//! done once a publish.

use std::sync::{Arc, Mutex, PoisonError, TryLockError, Weak};

use zr_core::Lsn;

use crate::version::Version;

/// What the store counted, at its last publish, of the versions alive then,
/// for the versions to read on other threads.
///
/// The store only tries its lock, and leaves the figures as they were for
/// one publish when a reader is reading them.
#[derive(Default)]
pub(crate) struct Figures {
    table: Mutex<Vec<Figure>>,
}

/// One version alive at the store's last publish.
#[derive(Clone, Copy, Default)]
struct Figure {
    stamp: u64,
    position: u64,
    /// What it and the newer versions keep that the newest does not.
    kept: u64,
}

impl Figures {
    /// What the versions from the oldest alive at or after `older` up to
    /// the one stamped `stamp`, that one left out, keep that it and the
    /// newer ones do not. Zero when nothing older is alive. A version not
    /// counted yet is newer than every one counted, and keeps nothing
    /// beyond them.
    pub(crate) fn kept(&self, stamp: u64, older: Lsn) -> u64 {
        let table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let from = table.partition_point(|figure| figure.position < older.0);
        let to = table.partition_point(|figure| figure.stamp < stamp);
        if from >= to {
            return 0;
        }
        let mine = table
            .get(to)
            .filter(|figure| figure.stamp == stamp)
            .map_or(0, |figure| figure.kept);
        table[from].kept.saturating_sub(mine)
    }
}

/// A version alive at the last publish, and what is kept under it: the
/// bytes it keeps that no newer version keeps.
struct Live {
    stamp: u64,
    position: u64,
    version: Weak<Version>,
    /// The bytes, by the stamp of the oldest version alive, when they were
    /// counted, at or after the stamp of what they were: none of the
    /// versions alive below that one holds them. In the order of that
    /// stamp.
    column: Vec<(u64, u64)>,
}

/// Adds `bytes` under `lo` to `column`.
fn keep(column: &mut Vec<(u64, u64)>, lo: u64, bytes: u64) {
    match column.binary_search_by_key(&lo, |&(at, _)| at) {
        Ok(at) => column[at].1 += bytes,
        Err(at) => column.insert(at, (lo, bytes)),
    }
}

/// The store's count of what its versions keep.
pub(crate) struct Ledger {
    /// The stamp of the version being written: what a write stamps.
    now: u64,
    /// The stamps of the versions alive at the last publish, oldest first.
    stamps: Vec<u64>,
    /// What the writes since the last publish stopped sharing, by the
    /// index in `stamps` of the oldest version at or after its stamp.
    step: Vec<u64>,
    /// The versions alive at the last publish, as `stamps` orders them.
    live: Vec<Live>,
    figures: Arc<Figures>,
}

impl Default for Ledger {
    /// A ledger that counts nothing until a version is published to it.
    fn default() -> Ledger {
        Ledger {
            now: 1,
            stamps: Vec::new(),
            step: Vec::new(),
            live: Vec::new(),
            figures: Arc::default(),
        }
    }
}

impl Ledger {
    /// The stamp a write stamps what it writes with.
    pub(crate) fn now(&self) -> u64 {
        self.now
    }

    /// Stamps what is written from now on later, as a publish does, for
    /// the tests of a tree alone.
    #[cfg(test)]
    pub(crate) fn advance(&mut self) {
        self.now += 1;
    }

    /// The figures its versions read.
    pub(crate) fn figures(&self) -> Arc<Figures> {
        self.figures.clone()
    }

    /// Counts `bytes` that the newest tree stops sharing, of a node or long
    /// value stamped `birth`. One written since the last publish is in no
    /// version, and is not counted.
    #[inline]
    pub(crate) fn charge(&mut self, birth: u64, bytes: u64) {
        let at = self.stamps.partition_point(|&stamp| stamp < birth);
        if let Some(sum) = self.step.get_mut(at) {
            *sum += bytes;
        }
    }

    /// Counts the version just published, stamped [`Ledger::now`], once
    /// the store and the readers' slot hold it in place of the one before;
    /// a slot that a reader held keeps that one alive until the next
    /// publish. Then lets go the versions no one holds, and writes the
    /// figures.
    pub(crate) fn settle(&mut self, newest: &Arc<Version>) {
        debug_assert_eq!(newest.stamp, self.now, "a version of the step written");
        // What the step stopped sharing, the version before it kept.
        if let Some(last) = self.live.last_mut() {
            for (&lo, &bytes) in self.stamps.iter().zip(&self.step) {
                if bytes > 0 {
                    keep(&mut last.column, lo, bytes);
                }
            }
        }
        self.live.push(Live {
            stamp: newest.stamp,
            position: newest.at.0,
            version: Arc::downgrade(newest),
            column: Vec::new(),
        });
        self.now = newest.stamp + 1;
        // From the oldest: what a version that went kept moves to the newest
        // alive below it, which holds it if it is not older than its stamp.
        let mut alive = 0;
        for at in 0..self.live.len() {
            if self.live[at].version.strong_count() > 0 {
                self.live.swap(alive, at);
                alive += 1;
                continue;
            }
            let (below, rest) = self.live.split_at_mut(at);
            let column = std::mem::take(&mut rest[0].column);
            if let Some(below) = below[..alive].last_mut() {
                for (lo, bytes) in column {
                    if lo <= below.stamp {
                        keep(&mut below.column, lo, bytes);
                    }
                }
            }
        }
        self.live.truncate(alive);
        self.stamps.clear();
        self.stamps.extend(self.live.iter().map(|live| live.stamp));
        self.step.clear();
        self.step.resize(self.live.len(), 0);
        let mut table = match self.figures.table.try_lock() {
            Ok(table) => table,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        table.clear();
        table.resize(self.live.len(), Figure::default());
        let mut kept = 0;
        for (figure, live) in table.iter_mut().zip(&self.live).rev() {
            kept += live.column.iter().map(|&(_, bytes)| bytes).sum::<u64>();
            *figure = Figure {
                stamp: live.stamp,
                position: live.position,
                kept,
            };
        }
    }
}
