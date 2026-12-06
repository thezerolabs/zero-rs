//! Pinning: keeping every blob a committed fact names, and knowing how far
//! a sweep of staged blobs may go. [`BlobPins`] sets out the rule.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::CachePadded;
use zr_core::record::RecordView;
use zr_core::{App, BlobPin, BlobRef, BlobStore, LogReader, Lsn, PartitionId, Timestamp};

use crate::error::EngineError;
use crate::follow::{Follower, read_records};

/// How many missing blobs [`BlobPins`] remembers, the latest ones.
pub const RECENT_MISSING: usize = 16;

/// A blob a committed fact names that the store did not hold when the fact
/// was pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingBlob {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The blob.
    pub blob: BlobRef,
}

/// One partition's floor and horizon.
#[derive(Default)]
struct Floor {
    /// The position the partition's next record gets.
    next: AtomicU64,
    /// The time the partition stamps its next records with, or later.
    at: AtomicU64,
    /// Every record of the partition stamped before this time has had its
    /// blobs pinned.
    horizon: AtomicU64,
}

/// What the partitions, their pin followers and the sweep share: each
/// partition's floor and horizon, and counts of the blobs pinned and found
/// missing.
///
/// When the application says which blobs its facts name
/// ([`App::TRACKS_BLOBS`]) and the blob store stages, an upload is kept only
/// until an expiry. A [`BlobPinFollower`] for each partition reads the
/// committed records behind the partition core and pins the blobs their
/// facts name, so they are kept for good. A sweep then removes the staged
/// blobs that expired unpinned.
///
/// # How far a sweep may go
///
/// A sweep must never remove a blob a committed fact still needs. The rule:
/// a fact may name a staged blob only if its record is stamped at or before
/// the blob's expiry, and only if it is decided after the blob was stored.
/// A sweep removes a staged blob only if its expiry is before the
/// [horizon](BlobPins::horizon), a time such that, in every partition,
/// every record stamped before it has had its blobs pinned.
///
/// Each partition publishes a floor at every turn, once it has set its
/// time: the position its next record gets, and the time it stamps records
/// with, which never goes back. Every record from that position on is
/// stamped at that time or later. Once the follower has pinned every record
/// before the position, every record stamped before the time has been
/// pinned, and the partition's horizon is raised to the time. The horizon
/// of all of them is the lowest.
///
/// A fact that keeps the rule and names a blob that expired before the
/// horizon was decided before the floor's time, so it is in a record the
/// follower pinned before the sweep. A record that may never become
/// durable, as in a partition that has stopped, holds its partition's
/// horizon, and so every sweep, where it is: after a restart it may be in
/// the log.
///
/// The horizon is kept in memory and starts again from zero at every
/// start. The time a sweep removed blobs before is kept by the store
/// ([`BlobStore::swept`]); a runtime stamps records no earlier than it after
/// a start, so that a fact stamped at or before the expiry of a blob that
/// was swept cannot be decided any more, whatever the clock says.
///
/// Records released from the log that no pin follower read, as when
/// uploads were not staged for a while, may name blobs still staged. A
/// follower that finds its checkpoint before the first record the log
/// holds keeps every staged blob for good before it starts
/// ([`BlobPinFollower::new`]).
///
/// A fact that names a blob the store does not hold, because it was swept
/// or never stored, is counted and remembered as a [`MissingBlob`]; it does
/// not stop the follower.
pub struct BlobPins {
    floors: Box<[CachePadded<Floor>]>,
    pinned: AtomicU64,
    missing: AtomicU64,
    recent: Mutex<VecDeque<MissingBlob>>,
}

impl BlobPins {
    /// For `partitions` partitions, each with a horizon of zero.
    pub fn new(partitions: u32) -> BlobPins {
        BlobPins {
            floors: (0..partitions)
                .map(|_| CachePadded::new(Floor::default()))
                .collect(),
            pinned: AtomicU64::new(0),
            missing: AtomicU64::new(0),
            recent: Mutex::new(VecDeque::new()),
        }
    }

    fn floor_of(&self, partition: PartitionId) -> &Floor {
        &self.floors[partition as usize]
    }

    /// Publishes a partition's floor: `next` is the position its next
    /// record gets, and `at` its time, which every record from `next` on is
    /// stamped with or later. Called by the partition, from one thread,
    /// with neither ever going back.
    pub fn publish(&self, partition: PartitionId, next: Lsn, at: Timestamp) {
        let floor = self.floor_of(partition);
        // The position goes first and the time second, and a reader takes
        // them in the other order. A reader that sees a time sees the
        // position published with it or a later one, and every record from
        // a later position is stamped later still.
        floor.next.store(next.0, Ordering::Release);
        floor.at.store(at.0, Ordering::Release);
    }

    /// A floor of the partition: a position and a time such that every
    /// record from the position on is stamped at the time or later.
    pub fn floor(&self, partition: PartitionId) -> (Lsn, Timestamp) {
        let floor = self.floor_of(partition);
        let at = floor.at.load(Ordering::Acquire);
        let next = floor.next.load(Ordering::Acquire);
        (Lsn(next), Timestamp(at))
    }

    /// Raises the partition's horizon to `to`, once every record stamped
    /// before it has had its blobs pinned. A horizon never goes back.
    pub fn raise(&self, partition: PartitionId, to: Timestamp) {
        self.floor_of(partition)
            .horizon
            .fetch_max(to.0, Ordering::AcqRel);
    }

    /// The horizon of every partition: in each, every record stamped
    /// before it has had its blobs pinned. A sweep may remove the staged
    /// blobs that expired before it.
    pub fn horizon(&self) -> Timestamp {
        Timestamp(
            self.floors
                .iter()
                .map(|floor| floor.horizon.load(Ordering::Acquire))
                .min()
                .unwrap_or(0),
        )
    }

    /// The latest time any partition has published: no partition stamps
    /// its records much later than this, nor than the clock, in the near
    /// future. Expiries are counted from it.
    pub fn latest(&self) -> Timestamp {
        Timestamp(
            self.floors
                .iter()
                .map(|floor| floor.at.load(Ordering::Acquire))
                .max()
                .unwrap_or(0),
        )
    }

    /// How many staged blobs the followers have pinned since the start.
    pub fn pinned(&self) -> u64 {
        self.pinned.load(Ordering::Relaxed)
    }

    /// How many times since the start a committed fact has named a blob
    /// the store did not hold. A fact read again after a restart counts
    /// again.
    pub fn missing(&self) -> u64 {
        self.missing.load(Ordering::Relaxed)
    }

    /// The latest missing blobs, up to [`RECENT_MISSING`], oldest first.
    pub fn recent_missing(&self) -> Vec<MissingBlob> {
        self.recent().iter().copied().collect()
    }

    fn recent(&self) -> MutexGuard<'_, VecDeque<MissingBlob>> {
        self.recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn note_missing(&self, missing: MissingBlob) {
        self.missing.fetch_add(1, Ordering::Relaxed);
        let mut recent = self.recent();
        if recent.len() == RECENT_MISSING {
            recent.pop_front();
        }
        recent.push_back(missing);
    }
}

/// A blob store handle that the pin followers of one thread share.
pub type SharedBlobStore = Arc<Mutex<Box<dyn BlobStore>>>;

fn lock(store: &SharedBlobStore) -> MutexGuard<'_, Box<dyn BlobStore>> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Pins the blobs the committed facts of one partition name, and raises the
/// partition's horizon as it goes. [`BlobPins`] says how far that lets a
/// sweep go.
///
/// Its checkpoint is the position up to which every named blob has been
/// pinned, kept by the blob store ([`BlobStore::pinned`]). The log is
/// released no further than the checkpoint, and a restart pins again from
/// there. Pinning a blob twice changes nothing, so reading records again is
/// safe.
pub struct BlobPinFollower<A: App> {
    app: Arc<A>,
    partition: PartitionId,
    store: SharedBlobStore,
    reader: Box<dyn LogReader>,
    pins: Arc<BlobPins>,
    /// How far every named blob has been pinned.
    at: Lsn,
    /// The checkpoint in the store.
    saved: Lsn,
    /// The floor the horizon is raised to once `at` reaches it.
    floor: Option<(Lsn, Timestamp)>,
    /// The most records read in one step.
    max: usize,
    /// A step stops reading at the end of the record that brings its blobs
    /// to this many.
    max_blobs: usize,
    /// How far `at` may run ahead of the checkpoint before it is saved.
    slack: u64,
    named: Vec<BlobRef>,
    blobs: Vec<BlobRef>,
    lsns: Vec<Lsn>,
    found: Vec<BlobPin>,
}

impl<A: App> BlobPinFollower<A> {
    /// A follower for `partition` that resumes from the store's checkpoint.
    /// `first` is the first record the log still holds.
    ///
    /// Call it before the partition writes anything. A checkpoint beyond
    /// the end of the log, which a log cut short when it opened leaves, is
    /// brought back to the end, and one before the first record the log
    /// holds is brought forward to it; either is saved at once. The records
    /// that will take the positions a cut-off checkpoint covered are then
    /// pinned.
    ///
    /// Records released before the checkpoint were released while nothing
    /// pinned them: while uploads were not staged, or by a version that
    /// does not stage. Blobs stored then were kept for good, but one staged
    /// before may be named by one of those records and was never pinned.
    /// So every staged blob is kept for good before the checkpoint is
    /// brought forward.
    pub fn new(
        app: Arc<A>,
        partition: PartitionId,
        store: SharedBlobStore,
        reader: Box<dyn LogReader>,
        pins: Arc<BlobPins>,
        first: Lsn,
    ) -> Result<BlobPinFollower<A>, EngineError> {
        let saved = lock(&store).pinned(partition)?;
        let start = saved.min(reader.last()).max(Lsn(first.0.saturating_sub(1)));
        if start > saved {
            lock(&store).keep_staged()?;
        }
        if start != saved {
            lock(&store).save_pinned(partition, start)?;
        }
        Ok(BlobPinFollower {
            app,
            partition,
            store,
            reader,
            pins,
            at: start,
            saved: start,
            floor: None,
            max: 1024,
            max_blobs: 4096,
            slack: 4096,
            named: Vec::new(),
            blobs: Vec::new(),
            lsns: Vec::new(),
            found: Vec::new(),
        })
    }

    /// How far every named blob has been pinned, saved or not.
    pub fn pinned_to(&self) -> Lsn {
        self.at
    }

    /// Changes the most records and blobs one step takes, and how far the
    /// follower may run ahead of its saved checkpoint. For tests.
    pub fn set_limits(&mut self, max: usize, max_blobs: usize, slack: u64) {
        self.max = max.max(1);
        self.max_blobs = max_blobs.max(1);
        self.slack = slack;
    }

    /// Gathers the blobs named by the records from `from`, a whole record
    /// at a time, and returns the last record gathered.
    fn gather(&mut self, from: Lsn) -> Result<Option<Lsn>, EngineError> {
        self.blobs.clear();
        self.lsns.clear();
        let app = &self.app;
        let named = &mut self.named;
        let blobs = &mut self.blobs;
        let lsns = &mut self.lsns;
        let max_blobs = self.max_blobs;
        let mut last = None;
        read_records(self.reader.as_mut(), from, self.max, |lsn, payload| {
            if blobs.len() >= max_blobs {
                return Ok(());
            }
            let view =
                RecordView::parse(payload).map_err(|error| EngineError::Record { lsn, error })?;
            for bytes in view.facts() {
                let fact = app
                    .decode_fact(bytes)
                    .map_err(|error| EngineError::Record { lsn, error })?;
                named.clear();
                app.blob_refs(&fact, named);
                for blob in named.drain(..) {
                    blobs.push(blob);
                    lsns.push(lsn);
                }
            }
            last = Some(lsn);
            Ok(())
        })?;
        Ok(last)
    }
}

impl<A: App> Follower for BlobPinFollower<A> {
    fn name(&self) -> &str {
        "blob pins"
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        let floor = *self
            .floor
            .get_or_insert_with(|| self.pins.floor(self.partition));
        let last = self.gather(self.at.next())?;
        if let Some(last) = last {
            if !self.blobs.is_empty() {
                self.found.clear();
                lock(&self.store).pin(&self.blobs, &mut self.found)?;
                for ((blob, lsn), found) in self.blobs.iter().zip(&self.lsns).zip(&self.found) {
                    match found {
                        BlobPin::Pinned => {
                            self.pins.pinned.fetch_add(1, Ordering::Relaxed);
                        }
                        BlobPin::Kept => {}
                        BlobPin::Missing => self.pins.note_missing(MissingBlob {
                            partition: self.partition,
                            lsn: *lsn,
                            blob: *blob,
                        }),
                    }
                }
            }
            self.at = last;
        }
        let (next, at) = floor;
        if self.at.next() >= next {
            self.pins.raise(self.partition, at);
            self.floor = None;
        }
        // Pins are durable when `pin` returns, so the checkpoint is only
        // what a restart starts from and how far the log may be released.
        // It is saved once it has fallen far enough behind.
        if self.at.0 - self.saved.0 >= self.slack.max(1) {
            lock(&self.store).save_pinned(self.partition, self.at)?;
            self.saved = self.at;
        }
        Ok(last.is_some())
    }

    fn settled(&self) -> Lsn {
        self.saved
    }

    fn lag_from(&self) -> Lsn {
        self.at
    }

    fn log_last(&self) -> Option<Lsn> {
        Some(self.reader.last())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.reader.held_bytes(from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(byte: u8) -> BlobRef {
        BlobRef {
            hash: [byte; 32],
            len: byte as u64,
        }
    }

    #[test]
    fn the_horizon_is_the_lowest_of_the_partitions_and_never_goes_back() {
        let pins = BlobPins::new(3);
        assert_eq!(pins.horizon(), Timestamp(0));
        pins.raise(0, Timestamp(50));
        pins.raise(1, Timestamp(30));
        assert_eq!(
            pins.horizon(),
            Timestamp(0),
            "partition 2 has pinned nothing"
        );
        pins.raise(2, Timestamp(40));
        assert_eq!(pins.horizon(), Timestamp(30));
        pins.raise(1, Timestamp(10));
        assert_eq!(pins.horizon(), Timestamp(30), "a horizon never goes back");
        pins.raise(1, Timestamp(60));
        assert_eq!(pins.horizon(), Timestamp(40));
    }

    #[test]
    fn a_floor_is_what_was_published_and_the_latest_is_the_highest_time() {
        let pins = BlobPins::new(2);
        assert_eq!(pins.floor(1), (Lsn(0), Timestamp(0)));
        assert_eq!(pins.latest(), Timestamp(0));
        pins.publish(0, Lsn(5), Timestamp(100));
        pins.publish(1, Lsn(9), Timestamp(70));
        assert_eq!(pins.floor(0), (Lsn(5), Timestamp(100)));
        assert_eq!(pins.floor(1), (Lsn(9), Timestamp(70)));
        assert_eq!(pins.latest(), Timestamp(100));
    }

    #[test]
    fn only_the_latest_missing_blobs_are_remembered_but_all_are_counted() {
        let pins = BlobPins::new(1);
        for at in 0..RECENT_MISSING as u64 + 3 {
            pins.note_missing(MissingBlob {
                partition: 0,
                lsn: Lsn(at + 1),
                blob: blob(at as u8),
            });
        }
        assert_eq!(pins.missing(), RECENT_MISSING as u64 + 3);
        let recent = pins.recent_missing();
        assert_eq!(recent.len(), RECENT_MISSING);
        assert_eq!(recent[0].lsn, Lsn(4));
        assert_eq!(
            recent[RECENT_MISSING - 1].lsn,
            Lsn(RECENT_MISSING as u64 + 3)
        );
    }
}
