//! Storage interfaces beside the log: snapshots, views, blobs and sinks.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::app::App;
use crate::error::{SinkError, StoreError};
use crate::ids::{Lsn, PartitionId, Position, Timestamp};
use crate::log::LogAnchor;
use crate::scrub::Scrub;
use crate::state::{KeyRange, NotLoaded, StateWrite, TableId, TableSpec};

/// Holds snapshots of one partition's state, so a restart does not have to
/// replay the whole log.
///
/// A snapshot is never ahead of the log: it is saved only for a position that
/// is already durable there. `save` returns only once the snapshot is durable
/// and has replaced the previous one atomically, so a crash at any moment
/// leaves either the old snapshot or the new one, never a mix.
pub trait SnapshotStore: Send + 'static {
    /// Saves a snapshot taken at `lsn`.
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError>;

    /// The newest snapshot that reads back intact, if any.
    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError>;

    /// The snapshot to start from with a log whose first record is at
    /// `first`: what [`SnapshotStore::latest`] returns, unless the disk has
    /// damaged what the start needs.
    ///
    /// When the store passed over snapshots that do not read back whole,
    /// one of them would have reached the record before `first`, and what
    /// it found instead (an older snapshot, or none) does not, the records
    /// in between are in no whole snapshot and no longer in the log. It
    /// then fails with [`StoreError::Corrupt`], naming the snapshots it
    /// found damaged and the records that are lacking, and changes nothing:
    /// a start can go no further, and the disk did it.
    ///
    /// Without such damage it answers as `latest` does, and a start that
    /// finds the log beginning past the snapshot reports the gap itself:
    /// that gap is a release made past every whole snapshot, not damage.
    /// The default is `latest`, which suits a store whose snapshots cannot
    /// decay. A store that wraps another must pass the call on.
    fn latest_for(&mut self, first: Lsn) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        let _ = first;
        self.latest()
    }

    /// Reads the snapshot taken at `lsn` again and says whether it is still
    /// whole.
    ///
    /// The log is kept from the snapshot before the newest one, so that it
    /// can be brought up to date if the newest turns out to be damaged. A
    /// snapshot that decayed where it lay would be found out only then, with
    /// the log behind it gone. So whoever lets the log go asks this of a
    /// snapshot first, once, and lets the log go up to it only when the
    /// answer is `Ok(true)`.
    ///
    /// `Ok(true)` says that the store read every byte of the snapshot back
    /// and found what was saved. `Ok(false)` says that the snapshot is
    /// damaged, gone, or not one the store holds; the store no longer counts
    /// a snapshot it found so among those it keeps, so that a later save
    /// does not remove a better one to make room for it. An error says that
    /// the store could not tell: nothing may be released on the strength of
    /// it. Whoever asks may ask again each time it tries, so a store for
    /// which the question is costly should not go through the same failure
    /// each time.
    ///
    /// The default reads nothing and answers `Ok(true)`. With a store that
    /// leaves it at that, the log is released behind a snapshot on the
    /// strength of its save alone. That is right for a store whose snapshots
    /// cannot decay, such as one in memory. For a store that keeps them
    /// where they can, it means nothing was checked: implement this. A store
    /// that wraps another must pass the call on, or the same holds for it.
    fn check(&mut self, lsn: Lsn) -> Result<bool, StoreError> {
        let _ = lsn;
        Ok(true)
    }
}

/// Changes to a view, gathered while projecting facts.
#[derive(Clone, Debug, Default)]
pub struct ViewBatch {
    /// Keys to set, with their values. A later entry for a key wins.
    pub puts: Vec<(Vec<u8>, Vec<u8>)>,
    /// Keys to remove. Removals are applied after the puts of the same batch.
    pub deletes: Vec<Vec<u8>>,
}

impl ViewBatch {
    /// An empty batch.
    pub fn new() -> ViewBatch {
        ViewBatch::default()
    }

    /// Sets `key` to `value`.
    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.puts.push((key.into(), value.into()));
    }

    /// Removes `key`.
    pub fn delete(&mut self, key: impl Into<Vec<u8>>) {
        self.deletes.push(key.into());
    }

    /// Whether the batch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }

    /// Empties the batch and keeps its buffers.
    pub fn clear(&mut self) {
        self.puts.clear();
        self.deletes.clear();
    }
}

/// A key-value store for a read model built from facts.
///
/// The one rule: a batch and its checkpoint are written in the same atomic
/// write. After a crash the store holds either all of a batch together with
/// its checkpoint, or none of it. That is what lets a projection resume from
/// `checkpoint()` without applying a fact twice or skipping one.
pub trait ViewStore: Send + 'static {
    /// The position up to which facts have been applied. A batch taken by
    /// [`ViewStore::submit`] counts only once it is durable and applied.
    fn checkpoint(&self) -> Lsn;

    /// Applies `batch` and moves the checkpoint to `checkpoint`, atomically
    /// and durably. A store that takes batches with
    /// [`ViewStore::submit`] first makes every batch it took before this one
    /// durable, in order, and applies them, so the batches of both calls are
    /// applied in the order they were given.
    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError>;

    /// Hands `batch` over to be applied with `checkpoint`, as
    /// [`ViewStore::commit`] applies it, without waiting for it to be made
    /// durable. A store that writes in the background takes it and returns
    /// at once; [`ViewStore::poll_durable`] then says when it is durable and
    /// applied. Batches are applied in the order they are taken, each whole
    /// and with its checkpoint, and none before it is durable: the store's
    /// reads, its reader and [`ViewStore::checkpoint`] show a batch only
    /// then.
    ///
    /// A store that holds as many batches as it may takes nothing and gives
    /// the batch back ([`Submitted::Full`]); it never waits for the device
    /// here. A checkpoint behind the newest one taken, and a batch over the
    /// store's limits, are [`StoreError::Invalid`], and change nothing. A
    /// storage failure stops the store, and the batches it held and had not
    /// made durable are never applied: its caller starts again from
    /// [`ViewStore::checkpoint`].
    ///
    /// The calls that follow a submission, [`ViewStore::poll_durable`],
    /// [`ViewStore::wait_durable`] and any `commit`, are made on the thread
    /// that made it: a store may write through a file that only the thread
    /// that began a write can collect it on.
    ///
    /// The default commits the batch and says it was taken: a store that
    /// does not write in the background is durable when this returns.
    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        self.commit(&batch, checkpoint)?;
        Ok(Submitted::Taken)
    }

    /// Takes in what the store has finished writing, applies it, and sends
    /// on what waits, without waiting for the device. Returns the position
    /// durable and applied: the checkpoint of the last batch made durable,
    /// as [`ViewStore::checkpoint`] then says. An error is a storage failure
    /// that stopped the store (see [`ViewStore::submit`]).
    ///
    /// The default returns [`ViewStore::checkpoint`].
    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        Ok(self.checkpoint())
    }

    /// Waits until a write in flight may have finished, or until `timeout`
    /// has passed. It may return early, and says nothing of the outcome:
    /// [`ViewStore::poll_durable`] does.
    ///
    /// The default returns at once: nothing is in flight.
    fn wait_durable(&mut self, timeout: Duration) {
        let _ = timeout;
    }

    /// The value for `key`, if any.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Calls `visit` with every entry whose key starts with `prefix`, in key
    /// order, until it returns `false`.
    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError>;

    /// A reader of this view for other threads, which a commit does not hold
    /// up while it writes and syncs. It sees a batch, together with its
    /// checkpoint, only once the batch is durable, as the store's own reads
    /// do, whether the batch was committed or submitted.
    ///
    /// The default is none. The view is then read under the same lock as its
    /// commits, so a read waits for any commit in progress.
    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        None
    }

    /// How many commits the store has taken, if it counts them. Every
    /// commit that writes, that is every call of [`ViewStore::commit`] that
    /// returns `Ok` and of [`ViewStore::commit_if_count`] that returns
    /// `Ok(true)`, raises the count by one, whoever made it: through this
    /// value or through any other that shares the same entries, as a clone
    /// of a store kept in memory does. So does every batch the store takes
    /// through [`ViewStore::submit`] or [`ViewStore::submit_if_count`], as it
    /// takes it and not once it is durable. So two reads that give the same
    /// count show that nothing was committed between them, whatever the
    /// checkpoint says, and a caller that read the count just before its own
    /// commit knows the count that commit left. Where the count starts is
    /// the store's own affair, and it need not survive a restart.
    ///
    /// The default is none: the store does not say. A store that wraps
    /// another passes this on, or gives a count of its own.
    fn commit_count(&self) -> Option<u64> {
        None
    }

    /// Commits as [`ViewStore::commit`] does, but only if the store's count
    /// of commits ([`ViewStore::commit_count`]) is `count`, and returns
    /// whether it did. If the count is another, nothing is written and the
    /// result is `Ok(false)`. The count is compared under the same lock as
    /// the commit takes, so no other commit comes between the two: a caller
    /// that read `count` before it began to work out `batch` writes it only
    /// over the view it read.
    ///
    /// A store that does not count its commits cannot tell. It commits as
    /// `commit` does and returns `Ok(true)`, and its caller must be its only
    /// writer. That is the default for such a store. For a store that
    /// counts, the default reads the count and then commits, which holds
    /// when only commits through this value raise the count, since
    /// `&mut self` keeps any other from coming between. A store whose
    /// entries other values share, as the clones of a store kept in memory
    /// do, compares the count under the lock its commit takes. A store that
    /// wraps another passes this on: the default over a wrapper would read
    /// the count and commit apart.
    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        if self.commit_count().is_some_and(|now| now != count) {
            return Ok(false);
        }
        self.commit(batch, checkpoint)?;
        Ok(true)
    }

    /// Hands `batch` over as [`ViewStore::submit`] does, but only if the
    /// store's count of commits ([`ViewStore::commit_count`]) is `count`.
    /// If the count is another, nothing is taken and the result is
    /// `Ok(None)`; otherwise it is what `submit` gives. A batch taken raises
    /// the count as it is taken, so a caller that hands over a batch while
    /// those before it are still being written reads a count that holds
    /// them, and one that read the count before them takes nothing.
    ///
    /// The default goes through [`ViewStore::commit_if_count`], so that a
    /// store whose entries other values share compares the count under the
    /// lock its commit takes. A store that writes in the background compares
    /// it under `&mut self`. A store that wraps another passes this on.
    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        if self.commit_if_count(&batch, checkpoint, count)? {
            Ok(Some(Submitted::Taken))
        } else {
            Ok(None)
        }
    }

    /// Says whether the caller is catching up: far behind what it follows,
    /// with more batches to hand over straight away. While it is, a store
    /// that writes in the background may hold back the batches it takes
    /// and write them in fewer, larger groups, so that it syncs less often.
    /// A batch is still durable and applied only after the sync of the write
    /// that holds it, and what the store holds stays within its bound. Once
    /// the caller says it is not, the store sends on what it holds, without
    /// waiting for the device. Made on the thread that submits; an error is
    /// a storage failure that stopped the store (see [`ViewStore::submit`]).
    ///
    /// The default does nothing: a store that does not write in the
    /// background holds nothing back. A store that wraps another passes
    /// this on.
    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        let _ = catching_up;
        Ok(())
    }

    /// The text of the durable damage mark if this view is known to be damaged
    /// and must stay out of service until repaired offline, or `None` while no
    /// damage is known.
    ///
    /// The default returns `None`. A store that wraps another passes this on.
    fn damage(&self) -> Option<String> {
        None
    }

    /// The checkpoint position of this view's newest complete backup that
    /// should pin the partition's log up to the runtime's configured bound, or
    /// `None` when the view has no complete backup.
    ///
    /// Available even when the view is marked damaged so an existing backup
    /// keeps pinning the log while the view is out of service. The default
    /// returns `None`. A store that wraps another passes this on.
    fn pin(&self) -> Option<Lsn> {
        None
    }

    /// Cumulative durable count of damage marks removed offline after a clean
    /// whole-view check.
    ///
    /// The default returns `0`. A store that wraps another passes this on.
    fn marks_cleared(&self) -> u64 {
        0
    }

    /// Whether a runtime should place this view out of service on its own
    /// instead of failing node startup when its checkpoint is behind the start
    /// of the partition's log.
    ///
    /// On-disk views larger than memory return `true` so a behind view stays
    /// isolated while the partition and healthy views serve. The default
    /// returns `false`. A store that wraps another passes this on.
    fn isolates_behind(&self) -> bool {
        false
    }

    /// Whether this view persists its state on durable storage and must never
    /// be silently replaced with a volatile in-memory store during an online
    /// rebuild.
    ///
    /// Defaults to [`ViewStore::isolates_behind`]. Durable map-view stores that
    /// still fail startup when behind (rather than isolating themselves out of
    /// service) override this to return `true`. A store that wraps another
    /// passes this on.
    fn is_durable(&self) -> bool {
        self.isolates_behind()
    }

    /// Atomically replaces the entire contents of this view with `entries` at
    /// `checkpoint` in one durable step when supported, returning `Ok(true)` if
    /// handled or `Ok(false)` when the caller should fall back to chunked
    /// [`ViewStore::commit`] batches.
    ///
    /// A store that wraps another passes this on.
    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        let _ = (entries, checkpoint);
        Ok(false)
    }

    /// Serves any pending owner-thread maintenance request (such as an online
    /// backup queued through a handle), querying `anchor` once with the
    /// flushed checkpoint position to record the log's batch anchor.
    ///
    /// Must be cheap when nothing is queued. The default does nothing and
    /// returns `Ok(())`. A store that wraps another passes this on.
    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<LogAnchor>,
    ) -> Result<(), StoreError> {
        let _ = anchor;
        Ok(())
    }

    /// Performs one bounded slice of background maintenance owed by the store
    /// (such as incremental LSM merges, frozen-table handoff, or journal preparation)
    /// and returns an estimate of remaining owed work in bytes (`0` when caught up).
    fn step(&mut self) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// What became of a batch handed to [`ViewStore::submit`].
#[derive(Debug)]
pub enum Submitted {
    /// The store took the batch. It is durable and applied once
    /// [`ViewStore::poll_durable`] returns its checkpoint or a later one.
    Taken,
    /// The store holds as many batches as it may, and took nothing: the
    /// batch comes back whole, to be handed over again once
    /// [`ViewStore::poll_durable`] has moved on.
    Full(ViewBatch),
}

/// Reads a view from any thread while its store goes on taking commits. A
/// store hands one out with [`ViewStore::reader`].
pub trait ViewReader: Send + Sync + 'static {
    /// The position up to which facts have been applied.
    fn checkpoint(&self) -> Lsn;

    /// The value for `key`, if any.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Calls `visit` with every entry whose key starts with `prefix`, in key
    /// order, until it returns `false`.
    ///
    /// A scan visits keys in ascending order, each once at most, and every
    /// entry it visits had been committed when the store read it. It need
    /// not show the view as it was at one moment: a store may read the
    /// range a part at a time and call `visit` between the parts, and a
    /// batch committed meanwhile then shows in the parts after it and not
    /// in those before. A store may read the disk on the caller's thread.
    ///
    /// The readers of `MemViewStore` and `FileViewStore` call `visit` with
    /// no lock held, so no commit waits for it, however long it takes, and
    /// it may read the same view. A store that holds its commits back while
    /// `visit` runs says so.
    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError>;
}

/// Builds a read model from committed facts, away from the partition cores.
///
/// A projection is given the facts of each record in order, and its changes
/// are committed to the view a batch of records at a time, together with
/// the position they reach ([`ViewStore::commit`]). It may be given the
/// same facts again: after a read of the log or of the view that failed,
/// after a commit that failed, after a panic in the projection, and after a
/// restart, it starts once more from the last position that was committed,
/// and every fact after that position comes a second time. A record left to
/// the next batch, to keep a batch within its bound in bytes, has its facts
/// given again there if anything else committed to the view in between, or
/// if the store does not count its commits ([`ViewStore::commit_count`]).
/// And a batch is not committed, and its facts are given again from the
/// view's checkpoint, if something else committed to the view while the
/// batch was being made ([`ViewStore::commit_if_count`]). Changes that were
/// not committed are dropped, so the view holds a
/// fact's changes once however often the fact was projected, as long as
/// the projection asks for the same changes each time.
///
/// A projection must therefore depend only on its arguments, the view it is
/// given to read included. A value it keeps in `self` from one call to the
/// next and adds to, such as a running total, counts the repeated facts
/// twice, and nothing tells a projection that a batch was committed or
/// dropped. A put or a removal that follows from the fact's own content is
/// always safe: it gives the same view however often it is asked for.
///
/// # Reading the view
///
/// A projection whose changes depend on what its view holds, such as one
/// that adds to a count, keeps a balance or moves an entry of an index,
/// implements [`Projection::project_read`] and reads the view it is given
/// there, and nowhere else. That view is the view as it stands after every
/// fact before the one being projected, the changes of facts in the same
/// batch included, which are not committed yet.
///
/// A reader of the store taken elsewhere, as in the closure that makes the
/// projection and its store, shows only what is committed. Two facts on
/// one key in one batch then both read the value from before the batch,
/// and the change the second makes is made over that value, so the first
/// is lost. A batch can hold many records, so this happens with any store
/// and at any size of view.
///
/// A projection that reads its view only through `project_read`, and
/// depends on nothing else but its arguments (no state kept from one call
/// to the next, no clock, no blob store), builds the same view from the
/// same log on every replica. A view store that can be repaired from
/// another replica's copy of the view asks the application to declare
/// this where the view is defined: the disk view's setting
/// `reads_only_through_step`. Only a view that declares it is repaired
/// that way, so a declaration that is not true gives replicas views that
/// differ.
pub trait Projection<A: App>: Send + 'static {
    /// A stable name, used for the projection's files.
    fn name(&self) -> &str;

    /// Turns one committed fact into changes to the view.
    ///
    /// May be called again with a fact it was given before, as the trait's
    /// documentation says, and must then ask for the same changes. Whoever
    /// drives a projection calls [`Projection::project_read`], whose
    /// default calls this.
    fn project(&mut self, lsn: Lsn, at: Timestamp, key: &[u8], fact: &A::Fact, out: &mut ViewBatch);

    /// As [`Projection::project`], with `view` to read: the view as it
    /// stands after every fact before this one, the changes of those not
    /// yet committed included.
    ///
    /// An error fails the batch the fact is in, whether this returns it or
    /// a read of `view` met it and the projection let it go: none of the
    /// batch's changes are committed, and its facts are given again.
    ///
    /// The default reads nothing and calls `project`. A projection that
    /// wraps another must pass this call on to it, and not only `project`,
    /// or the one inside never reads.
    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &A::Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        let _ = view;
        self.project(lsn, at, key, fact, out);
        Ok(())
    }
}

/// The view as a projection reads it while it projects
/// ([`Projection::project_read`]): as it stands after every fact before the
/// one being projected, whether or not their changes have been committed.
pub trait ViewRead {
    /// The value for `key`, if any.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;
}

/// The name of a stored blob: the SHA-256 of its content, and its length.
///
/// A store that keeps blobs apart by tenant puts in `hash` a name it
/// derives from the SHA-256 with a key of the tenant's, instead of the
/// SHA-256 itself; the length is the content's all the same.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlobRef {
    /// SHA-256 of the content, or the name a store derived from it.
    pub hash: [u8; 32],
    /// Length of the content in bytes.
    pub len: u64,
}

impl BlobRef {
    /// The hash as 64 lowercase hex digits.
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.hash {
            s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            s.push(char::from_digit((b & 15) as u32, 16).unwrap());
        }
        s
    }

    /// Parses 64 hex digits and a length.
    pub fn from_hex(hex: &str, len: u64) -> Option<BlobRef> {
        let h = hex.as_bytes();
        if h.len() != 64 {
            return None;
        }
        let mut hash = [0u8; 32];
        for (i, pair) in h.chunks(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            hash[i] = (hi * 16 + lo) as u8;
        }
        Some(BlobRef { hash, len })
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.hex(), self.len)
    }
}

/// Identifies a blob being written.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlobWriteId(pub u64);

/// What pinning a blob found. See [`BlobStore::pin`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlobPin {
    /// The blob was staged, and is now kept for good.
    Pinned,
    /// The blob was kept for good already.
    Kept,
    /// The store holds no such blob, staged or kept.
    Missing,
}

/// Metadata for a durable blob held in a [`BlobStore`]. See [`BlobStore::stat`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlobStat {
    /// SHA-256 digest of the blob's content.
    pub sha256: [u8; 32],
    /// Expiry timestamp if the blob is staged, or `None` if kept for good.
    pub staged: Option<Timestamp>,
}

/// What a blob store counts for one tenant, when it keeps blobs apart by
/// tenant. See [`BlobStore::tenant_use`]. More may be counted later, so a
/// store outside this crate makes one from [`TenantUse::default`] and sets
/// its fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TenantUse {
    /// The tenant's blobs staged now, not counting those found staged when
    /// the store was opened.
    pub staged: usize,
    /// The length of the content of those blobs, added up.
    pub staged_bytes: u64,
    /// The bytes of new blobs the tenant has kept for good by `finish`
    /// since the store was opened. Counted only where the store bounds what
    /// one tenant may add, and 0 otherwise.
    pub added_bytes: u64,
}

/// Stores bodies that are too large for the log, named by their content.
///
/// `finish` returns only once the blob is durable under its final name, so a
/// command that names a blob can always be written after it.
///
/// A store may also stage blobs: keep one only until an expiry unless it is
/// pinned first. [`BlobStore::stages`] says whether it does. The runtime
/// stages uploads when the application reports the blobs its facts name,
/// and pins every blob a committed fact names.
///
/// A store may keep blobs apart by tenant. The `_for` methods carry the
/// tenant a request came from; a store that does not keep blobs apart
/// ignores it, and the methods without it act for the empty tenant.
pub trait BlobStore: Send + 'static {
    /// Starts a new blob.
    fn begin(&mut self) -> Result<BlobWriteId, StoreError>;
    /// Appends bytes to a blob being written.
    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError>;
    /// Makes the blob durable and returns its name.
    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError>;
    /// Abandons a blob being written.
    fn abort(&mut self, id: BlobWriteId);
    /// Whether the store holds the blob.
    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError>;
    /// Reads from a stored blob at `offset` into `buf`. Returns the number of
    /// bytes read, which is zero at the end.
    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError>;
    /// Another handle onto the same store, for another thread to use at the
    /// same time as this one, or `None` if the store cannot give one. What
    /// one handle stores, every other can read. A write in progress may
    /// belong to the handle that began it.
    ///
    /// The default is `None`: a store that cannot be used from two threads
    /// at once.
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        None
    }

    /// Starts a new blob for `tenant`, to be named in the tenant's space.
    /// The default ignores the tenant and calls [`BlobStore::begin`].
    fn begin_for(&mut self, tenant: &[u8]) -> Result<BlobWriteId, StoreError> {
        let _ = tenant;
        self.begin()
    }

    /// Whether the store holds the blob for `tenant`. A name from another
    /// tenant's space is not held. The default ignores the tenant and calls
    /// [`BlobStore::contains`].
    fn contains_for(&self, tenant: &[u8], blob: &BlobRef) -> Result<bool, StoreError> {
        let _ = tenant;
        self.contains(blob)
    }

    /// Reads from a blob the store holds for `tenant`, as
    /// [`BlobStore::read`] does. A name from another tenant's space is
    /// [`StoreError::NotFound`]. The default ignores the tenant.
    fn read_for(
        &self,
        tenant: &[u8],
        blob: &BlobRef,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let _ = tenant;
        self.read(blob, offset, buf)
    }

    /// Whether the store stages blobs: whether
    /// [`BlobStore::finish_staged`], [`BlobStore::pin`] and
    /// [`BlobStore::sweep`] do what they say. The default is `false`.
    fn stages(&self) -> bool {
        false
    }

    /// Makes the blob durable as a staged blob and returns its name. A
    /// staged blob is read like any other, and is removed by a sweep after
    /// `expires` unless it is pinned before.
    ///
    /// A blob that is kept for good already stays so. One that is staged
    /// already keeps the later of the two expiries. A store with no room
    /// left for staged blobs refuses with [`StoreError::Full`] and drops
    /// the write.
    ///
    /// The default, for a store that does not stage, keeps the blob for
    /// good: it calls [`BlobStore::finish`].
    fn finish_staged(
        &mut self,
        id: BlobWriteId,
        expires: Timestamp,
    ) -> Result<BlobRef, StoreError> {
        let _ = expires;
        self.finish(id)
    }

    /// Keeps each blob of `blobs` for good, durably, and pushes what it
    /// found for each onto `out`, in the same order. Pinning a blob that is
    /// kept already changes nothing, so the same names can be pinned again.
    ///
    /// The default, for a store that does not stage, reports each blob it
    /// holds as [`BlobPin::Kept`] and each other one as
    /// [`BlobPin::Missing`].
    fn pin(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) -> Result<(), StoreError> {
        for blob in blobs {
            out.push(match self.contains(blob)? {
                true => BlobPin::Kept,
                false => BlobPin::Missing,
            });
        }
        Ok(())
    }

    /// Keeps each blob of `blobs` for good and records a pin linking
    /// `(partition, placement_key)` to each held blob so cryptographic erasure
    /// of `placement_key` can later release its pins while preserving blobs
    /// still pinned under any other placement key.
    ///
    /// The default ignores the placement key and delegates to
    /// [`BlobStore::pin`].
    fn pin_for_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        blobs: &[BlobRef],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        let _ = (partition, placement_key);
        self.pin(blobs, out)
    }

    /// Keeps every blob across `groups` for good and records placement-key pins
    /// for `partition`, pushing one [`BlobPin`] outcome per blob across all
    /// groups in order onto `out`.
    ///
    /// The default calls [`BlobStore::pin_for_key`] for each `(placement_key,
    /// blobs)` group in order.
    fn pin_batch_for_keys(
        &mut self,
        partition: PartitionId,
        groups: &[(&[u8], &[BlobRef])],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        for &(placement_key, blobs) in groups {
            self.pin_for_key(partition, placement_key, blobs, out)?;
        }
        Ok(())
    }

    /// Releases every blob pin recorded under `(partition, placement_key)`,
    /// returning the number of pin entries released, as
    /// [`BlobStore::release_placement_key_at`] does for an erasure stamped at
    /// time zero. Blobs still pinned under any other placement key remain
    /// held.
    ///
    /// The default releases nothing and returns `Ok(0)`.
    fn release_placement_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
    ) -> Result<usize, StoreError> {
        let _ = (partition, placement_key);
        Ok(0)
    }

    /// Releases every blob pin recorded under `(partition, placement_key)`
    /// for an erasure whose record is stamped `at` or earlier, returning the
    /// number of pin entries released. Blobs still pinned under any other
    /// placement key remain held.
    ///
    /// A blob whose last recorded pin is released is not removed at once.
    /// It is held until a time no earlier than `at` and than the expiry of
    /// every upload of it answered so far, and a [`BlobStore::sweep`] past
    /// that time removes it unless a fact has pinned it again. A store that
    /// may hold blobs that facts name with no recorded pin (one that has
    /// kept blobs for good by [`BlobStore::finish`], [`BlobStore::pin`] or
    /// [`BlobStore::keep_staged`], or one written by an earlier version)
    /// removes none.
    ///
    /// The default calls [`BlobStore::release_placement_key`].
    fn release_placement_key_at(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        at: Timestamp,
    ) -> Result<usize, StoreError> {
        let _ = at;
        self.release_placement_key(partition, placement_key)
    }

    /// Returns the canonical deterministic binary encoding of all placement-key
    /// pin entries recorded for `partition`, for byte-for-byte replica
    /// convergence verification and inspection.
    ///
    /// The default returns an empty vector.
    fn pin_entries_snapshot(&self, partition: PartitionId) -> Result<Vec<u8>, StoreError> {
        let _ = partition;
        Ok(Vec::new())
    }

    /// Keeps every staged blob for good, durably, as [`BlobStore::pin`]
    /// does, and returns how many it kept. For a runtime that finds records
    /// released from the log that nothing pinned, any of which may name a
    /// staged blob. The default, for a store that does not stage, keeps
    /// none.
    fn keep_staged(&mut self) -> Result<usize, StoreError> {
        Ok(0)
    }

    /// Removes at most `max` staged blobs whose expiry is before `before`,
    /// those with the earliest expiry first and, among equals, in the order
    /// of their names, and returns how many it removed. Blobs whose last
    /// pin an erasure released ([`BlobStore::release_placement_key_at`])
    /// are removed in the same way once the time they are held until is
    /// before `before`. Before it removes any, it records `before` durably
    /// for [`BlobStore::swept`], unless a later time is recorded already.
    /// The default removes none.
    fn sweep(&mut self, before: Timestamp, max: usize) -> Result<usize, StoreError> {
        let _ = (before, max);
        Ok(0)
    }

    /// The latest time a sweep removed blobs before: every blob a sweep has
    /// removed expired before it. It survives a restart, so that the
    /// runtime can stamp the records it writes after one no earlier. Zero
    /// if no sweep has removed a blob. The default is zero.
    fn swept(&self) -> Result<Timestamp, StoreError> {
        Ok(Timestamp(0))
    }

    /// How far the blobs named in `partition`'s log have been pinned: the
    /// position last saved with [`BlobStore::save_pinned`], or zero. The
    /// default is zero.
    fn pinned(&self, partition: PartitionId) -> Result<Lsn, StoreError> {
        let _ = partition;
        Ok(Lsn::ZERO)
    }

    /// Records, durably, that every blob named in `partition`'s log up to
    /// `upto` has been pinned. The default records nothing.
    fn save_pinned(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        let _ = (partition, upto);
        Ok(())
    }

    /// A scrubber of the blobs the store keeps for good, for another thread
    /// to step: one that reads each back at a rate the caller sets and
    /// checks it against its name. `None`, the default, for a store that has
    /// none; then nothing is read back.
    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        None
    }

    /// What the store counts for `tenant`, read by code that holds the
    /// store as a `dyn BlobStore`. A store that keeps blobs apart by tenant
    /// counts each tenant's on its own; one whose blob names are shared
    /// counts 0 for every tenant. `None` from a store that keeps no such
    /// counts, which is the default.
    fn tenant_use(&self, tenant: &[u8]) -> Option<TenantUse> {
        let _ = tenant;
        None
    }

    /// Inspects whether `blob` is held durably by name without a tenant check.
    /// Returns its content SHA-256 and whether it is staged (`Some(expires)`)
    /// or kept for good (`None`), or `Ok(None)` if not held.
    ///
    /// The default refuses with [`StoreError::Invalid`].
    fn stat(&self, blob: &BlobRef) -> Result<Option<BlobStat>, StoreError> {
        let _ = blob;
        Err(StoreError::Invalid(
            "this blob store cannot inspect blobs by name".to_string(),
        ))
    }

    /// Extends the staged expiry of an already-held blob to at least
    /// `expires` (or promotes it to permanent when `expires` is `None`)
    /// without re-transferring its bytes.
    ///
    /// Returns `Ok(Some(stat))` with the verified SHA-256 and resulting
    /// staged expiry (`None` if kept for good), `Ok(None)` if the blob is
    /// not held (or if the store does not implement in-place restaging),
    /// `Err(StoreError::Invalid)` if `expected_sha256` does not match, or
    /// `Err(StoreError::Corrupt)` if the stored bytes fail verification.
    fn restage(
        &mut self,
        name: &BlobRef,
        expected_sha256: Option<[u8; 32]>,
        expires: Option<Timestamp>,
    ) -> Result<Option<BlobStat>, StoreError> {
        let _ = (name, expected_sha256, expires);
        Ok(None)
    }

    /// Reads raw content bytes of `blob` starting at `offset` into `buf`
    /// without a tenant check, for peer replication across a group.
    ///
    /// The default refuses with [`StoreError::Invalid`].
    fn read_raw(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        let _ = (blob, offset, buf);
        Err(StoreError::Invalid(
            "this blob store cannot read raw blobs by name".to_string(),
        ))
    }

    /// Verifies that the bytes written under `id` match `name.len` and
    /// `sha256` (and `name.hash == sha256` when names are shared), then makes
    /// the body durable under `name` — kept for good when `expires` is `None`,
    /// or staged until at least `expires` when `Some`. Returns the effective
    /// durable expiry (`None` if kept for good, or `Some(until)` with
    /// `until >= expires`).
    ///
    /// A length or SHA-256 mismatch consumes and discards write `id` and
    /// returns [`StoreError::Invalid`] without stopping the store. The default
    /// refuses with [`StoreError::Invalid`].
    fn finish_copy(
        &mut self,
        id: BlobWriteId,
        name: BlobRef,
        sha256: [u8; 32],
        expires: Option<Timestamp>,
    ) -> Result<Option<Timestamp>, StoreError> {
        let _ = (id, name, sha256, expires);
        Err(StoreError::Invalid(
            "this blob store cannot finish copied blobs".to_string(),
        ))
    }

    /// Lists up to `max` durable blobs (kept and staged) strictly after
    /// `after` in canonical `(hash, len)` order, appending `(blob, staged)` to
    /// `out`. Returns `Ok(true)` if no further blobs follow the last entry
    /// appended, or `Ok(false)` if more remain.
    ///
    /// The default refuses with [`StoreError::Invalid`].
    fn names(
        &self,
        after: Option<&BlobRef>,
        max: usize,
        out: &mut Vec<(BlobRef, Option<Timestamp>)>,
    ) -> Result<bool, StoreError> {
        let _ = (after, max, out);
        Err(StoreError::Invalid(
            "this blob store cannot list blob names".to_string(),
        ))
    }

    /// Whether every replica of a replication group already shares this
    /// backing store, so peer-to-peer body copying is skipped. Default `false`.
    fn shared_by_group(&self) -> bool {
        false
    }

    /// Check value of the store's naming scope for peer compatibility checks:
    /// `0` when blob names are shared across tenants, or a non-zero check
    /// value derived from the tenant secret when tenant-keyed. Default `0`.
    fn scope_check(&self) -> u64 {
        0
    }

    /// Whether `blob` could be a name produced for `tenant`, checked from the
    /// name alone without touching storage. Default `true`.
    fn admits_for(&self, tenant: &[u8], blob: &BlobRef) -> bool {
        let _ = (tenant, blob);
        true
    }

    /// Whether this store has previously joined and served a replication group
    /// as a whole replica (`joined.mark`). Default `false`.
    fn joined(&self) -> Result<bool, StoreError> {
        Ok(false)
    }

    /// Durably records that this store has joined a replication group
    /// (`joined.mark`). Default does nothing.
    fn mark_joined(&mut self) -> Result<(), StoreError> {
        Ok(())
    }

    /// Reads the pending wholeness sync target position for `partition`
    /// (`sync-<partition>.lsn`), if any. Default `Ok(None)`.
    fn sync_mark(&self, partition: PartitionId) -> Result<Option<Lsn>, StoreError> {
        let _ = partition;
        Ok(None)
    }

    /// Durably records the wholeness sync target position `upto` for
    /// `partition` (`sync-<partition>.lsn`). Default does nothing.
    fn save_sync_mark(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        let _ = (partition, upto);
        Ok(())
    }

    /// Durably removes the wholeness sync target mark for `partition`
    /// (`sync-<partition>.lsn`) once the merge completes. Default does nothing.
    fn clear_sync_mark(&mut self, partition: PartitionId) -> Result<(), StoreError> {
        let _ = partition;
        Ok(())
    }

    /// Quarantines a stored or staged copy of `blob` after a read or inspection
    /// found it damaged, moving it aside so it is no longer served or listed as
    /// held and clearing any durable whole-replica join mark (`joined.mark`)
    /// until repair completes.
    ///
    /// Returns `Ok(Some(None))` when a permanent copy was quarantined,
    /// `Ok(Some(Some(expires)))` when a staged copy was quarantined, `Ok(None)`
    /// when neither copy was present, or `Err(StoreError::Io(_))` on a
    /// directory rename or sync failure. The default does nothing and returns
    /// `Ok(None)`.
    fn quarantine(&mut self, blob: &BlobRef) -> Result<Option<Option<Timestamp>>, StoreError> {
        let _ = blob;
        Ok(None)
    }
}

/// One committed record, as a sink sees it. Facts are in their encoded form.
///
/// Built outside this crate with [`Committed::new`], so that a field added
/// later is not a breaking change.
///
/// ```
/// use zero_rs_core::{Committed, Lsn, Timestamp};
///
/// let committed = Committed::new(0, Lsn(1), Timestamp(10), b"acct", vec![b"fact".as_slice()]);
/// assert_eq!(committed.lsn, Lsn(1));
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_core::{Committed, Lsn, Timestamp};
///
/// let _ = Committed {
///     partition: 0,
///     lsn: Lsn(1),
///     at: Timestamp(10),
///     key: b"acct",
///     facts: Vec::new(),
/// };
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Committed<'a> {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The routing key of the command that caused it.
    pub key: &'a [u8],
    /// The record's facts, each as the application encoded it.
    pub facts: Vec<&'a [u8]>,
}

impl<'a> Committed<'a> {
    /// Builds a committed record view for a sink.
    pub fn new(
        partition: PartitionId,
        lsn: Lsn,
        at: Timestamp,
        key: &'a [u8],
        facts: Vec<&'a [u8]>,
    ) -> Committed<'a> {
        Committed {
            partition,
            lsn,
            at,
            key,
            facts,
        }
    }
}

/// Which replicas of a replication group deliver records to a [`Sink`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SinkMode {
    /// Every replica delivers committed records to its own instance of the
    /// sink. The default.
    #[default]
    Every,
    /// Only the replica that currently leads a partition delivers records to
    /// the sink.
    ///
    /// A backup delivers nothing and polls [`Sink::position`] periodically so
    /// its log can be released as the shared output advances. On promotion to
    /// a new view, the follower forgets its cursor, reads [`Sink::position`]
    /// afresh, and delivers from the record after it. Delivery stays at least
    /// once across failover, with no gap.
    LeaderOnly,
}

/// An out-of-band lifecycle event raised by a sink follower.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SinkEvent {
    /// The log no longer retains the record after the sink's held position.
    ///
    /// A sink that handles this event returns `Ok(())`, rebuilds its output
    /// from a snapshot covering at least `first` less one (such as `snapshot`
    /// when non-zero), and advances [`Sink::position`] to that snapshot's
    /// position. The follower polls [`Sink::position`] until it reaches at
    /// least `first` less one, then resumes delivering from the record after
    /// it and holds the log again.
    ReseedRequired {
        /// The partition whose log moved past the sink.
        partition: PartitionId,
        /// The last position the sink reported before the gap.
        held: Lsn,
        /// The first position the partition's log still holds.
        first: Lsn,
        /// The newest durable snapshot position on this node, or [`Lsn::ZERO`]
        /// if none is available.
        snapshot: Lsn,
    },
}

/// Delivers committed facts to something outside: a file, a queue, a
/// database, a webhook.
///
/// A sink runs on a worker thread and may block. It is given records in order
/// for each partition and must remember how far it got: after `deliver`
/// returns `Ok`, `position` must report at least the last position of that
/// batch, also after a restart. Delivery is at least once, so a sink must
/// tolerate seeing a record again.
pub trait Sink: Send + 'static {
    /// A stable name, used in logs and metrics.
    fn name(&self) -> &str;

    /// The last position delivered for `partition`, or zero.
    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError>;

    /// Delivers a batch of records from one partition.
    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError>;

    /// Handles a lifecycle event such as [`SinkEvent::ReseedRequired`].
    ///
    /// The default refuses every event with an error, leaving a sink behind
    /// the start of the log reported failing and refused at the next start.
    /// A sink that wraps another must forward this method to the inner sink.
    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        match *event {
            SinkEvent::ReseedRequired {
                partition,
                held,
                first,
                snapshot,
            } => Err(SinkError(format!(
                "sink {} on partition {partition} requires reseed: held {held}, log starts at \
                 {first}, snapshot {snapshot}",
                self.name()
            ))),
        }
    }
}

/// A store of a partition's tables, as its standby keeps it: the kernel's
/// side, which the engine and the runtime use and an application does not.
///
/// **Not stable.** It is outside the surface the kernel keeps from one
/// release to the next, and it changes when the store on disk lands.
///
/// The standby is its only writer. It applies each committed record through
/// [`StateStore::record`], publishes versions for the engine, loaders and
/// readers ([`StateStore::publish`]), and saves its checkpoint with the
/// kernel's own part of the state. Nothing uncommitted ever enters it.
#[doc(hidden)]
pub trait StateStore: Send + 'static {
    /// The tables it was opened with.
    fn tables(&self) -> &[TableSpec];

    /// The tables its checkpoint recorded, if it was restored from one.
    fn recorded(&self) -> Option<&[TableSpec]>;

    /// The position of the last record it applied.
    fn position(&self) -> Lsn;

    /// The writer for the record at `lsn`, whose writes the store takes
    /// at once. `None` for a record at or below its position, which it has
    /// applied already and ignores, so a record is applied once across a
    /// restart at any point.
    fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite>;

    /// Opens a record at `lsn` whose writes will be committed durably via
    /// [`StateStore::commit_durable`] without relying on an external log.
    ///
    /// Defaults to [`StateStore::record`].
    fn record_durable(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        self.record(lsn)
    }

    /// Durably commits and publishes all writes performed through
    /// [`StateStore::record_durable`] so they survive an immediate power cut
    /// before the next periodic checkpoint boundary.
    ///
    /// Defaults to calling [`StateStore::publish`] and returning `Ok(())`.
    fn commit_durable(&mut self) -> Result<(), StoreError> {
        let _ = self.publish();
        Ok(())
    }

    /// Publishes a version at its position if anything changed since the
    /// last one, and returns it. When to call it is the caller's to say.
    fn publish(&mut self) -> Option<Arc<dyn StateVersion>>;

    /// The newest version published.
    fn version(&self) -> Arc<dyn StateVersion>;

    /// Whether a reader waits for a position the store holds and no
    /// published version shows yet, so a version should be published soon.
    fn wanted(&self) -> bool;

    /// The bytes its checkpoint takes now, for the bound on how fast
    /// checkpoints can be written. Zero when it cannot say.
    fn checkpoint_bytes(&self) -> u64 {
        0
    }

    /// One step of background work. Returns whether it did any.
    fn step(&mut self) -> Result<bool, StoreError>;

    /// Whether the standby must wait before its next boundary, so the
    /// engine should refuse new commands until it need not.
    fn must_wait(&self) -> bool;

    /// Writes the store's checkpoint at its position to `out`, to be saved
    /// with the kernel's part of the state, or sent to a peer.
    fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError>;

    /// Replaces what it holds with a checkpoint written by
    /// [`StateStore::checkpoint`] at `at`. Returns the bytes it took.
    fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError>;
}

/// A version of a partition's tables that its store published: what was
/// committed up to one position, which never changes.
///
/// **Not stable**, as [`StateStore`] is not.
#[doc(hidden)]
pub trait StateVersion: Send + Sync + 'static {
    /// The position it holds everything up to.
    fn position(&self) -> Lsn;

    /// What holding the version at position `older` costs beyond holding
    /// this one: the bytes that the versions from it up to this one, this
    /// one left out, keep alive and that neither this version nor a newer
    /// one holds. Zero when no version at or after `older` is older than
    /// this one. A memory budget of the readers counts it, from the newest
    /// version they were given. A store says in its own documentation how
    /// it counts, and when the figure moves; zero keeps no budget.
    fn kept(&self, older: Lsn) -> u64;

    /// The record under `key`, read from memory only: [`NotLoaded`] when
    /// the answer would need the disk. For the engine, on its own thread.
    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded>;

    /// The record under `key`, read from memory or from the disk, appended
    /// to `out`. Returns whether there is one. For loaders and readers.
    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError>;

    /// The records of `range` in its order, at most `limit` of them, read
    /// from memory or from the disk. Returns true when the range was read to
    /// its end. For loaders and readers.
    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError>;
}

/// The lanes of a counter as a store keeps them: each number as 16 bytes,
/// little end first.
///
/// Not stable, as [`StateStore`] is not.
#[doc(hidden)]
pub fn counter_lanes(bytes: &[u8], lanes: &mut [i128]) {
    lanes.fill(0);
    for (lane, chunk) in lanes.iter_mut().zip(bytes.as_chunks::<16>().0) {
        *lane = i128::from_le_bytes(*chunk);
    }
}

/// Adds `add` to the counter kept as `bytes` (16 bytes a lane, `lanes` of
/// them), wrapping. A counter of fewer bytes reads as zero where it ends.
///
/// Not stable, as [`StateStore`] is not.
#[doc(hidden)]
pub fn counter_add(bytes: &mut Vec<u8>, lanes: usize, add: &[i128]) {
    bytes.resize(lanes * 16, 0);
    for (chunk, a) in bytes.as_chunks_mut::<16>().0.iter_mut().zip(add) {
        *chunk = i128::from_le_bytes(*chunk).wrapping_add(*a).to_le_bytes();
    }
}

/// Why a scope's encryption key passed the erasure gate and became eligible for
/// destruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyDestroyReason {
    /// Every group member (or the single node) reported a replay low-water mark
    /// strictly past the erasure record `q`.
    LowWaterPassed,
    /// `erase_deadline` elapsed since the erasure record `q` became durable.
    DeadlineElapsed,
}

/// Key-store interface driven by the runtime across two-stage cryptographic
/// erasure (`tombstone_scope` once `q` is durable, `destroy_scope` once the
/// replay low-water mark passes `q` or `erase_deadline` elapses).
pub trait EraseKeyStore: Send + Sync {
    /// Stage 1 (`q <= durable_commit`): record permanent tombstone
    /// `(scope_key, at)` and refuse new sealing under `scope_key`. Must be
    /// idempotent for `(scope_key, at)`.
    fn tombstone_scope(&self, scope_key: &[u8], at: Position) -> Result<(), String>;

    /// Stage 2 (`replay_low_water > q` or `erase_deadline` elapsed): wipe and
    /// remove raw/AEAD key material for `scope_key` while retaining its
    /// permanent tombstone.
    fn destroy_scope(
        &self,
        scope_key: &[u8],
        at: Position,
        reason: KeyDestroyReason,
    ) -> Result<(), String>;

    /// Returns `true` if `scope_key`'s decryption material has already been
    /// wiped (so a live group member behind `at` must install a peer snapshot
    /// `>= at.lsn` rather than replaying across `at`).
    fn is_scope_destroyed(&self, scope_key: &[u8], _at: Position) -> bool {
        let _ = scope_key;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_ref_hex_round_trip() {
        let mut hash = [0u8; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        let r = BlobRef { hash, len: 12345 };
        let hex = r.hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(BlobRef::from_hex(&hex, 12345), Some(r));
        assert_eq!(BlobRef::from_hex("zz", 1), None);
        assert_eq!(BlobRef::from_hex(&hex[..62], 1), None);
    }
}
