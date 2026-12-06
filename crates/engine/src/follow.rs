//! Followers: everything that reads the log behind the partition core.
//!
//! A follower runs on another thread and only ever sees durable records,
//! because that is all a log reader gives out. There are three here: a
//! replica that rebuilds the partition's state to take snapshots, a view
//! follower that feeds a projection into a view store, and a sink follower
//! that delivers records downstream. The fourth, which pins the blobs facts
//! name, is in its own module.
//!
//! Each does a bounded amount of work per step and reports how far it has
//! got, so one thread can run several in turn and the log can be released up
//! to the slowest of them.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use zr_core::record::RecordView;
use zr_core::{
    App, Committed, LogError, LogReader, Lsn, PartitionId, Projection, Sink, SnapshotStore,
    StoreError, ViewBatch, ViewRead, ViewReader, ViewStore,
};

use crate::error::EngineError;
use crate::part::Core;

/// Something that follows the log.
pub trait Follower: Send {
    /// A name for logs and metrics.
    fn name(&self) -> &str;

    /// Does a bounded amount of work. Returns whether it did any.
    ///
    /// After an error the follower has kept its place and the step can be
    /// tried again.
    fn step(&mut self) -> Result<bool, EngineError>;

    /// The last position this follower will never need to read again. The
    /// log may be released up to here as far as this follower is concerned.
    fn settled(&self) -> Lsn;

    /// Whether work this follower handed over is still on its way, such as
    /// a write of its view in flight: a later step takes it in, whether or
    /// not the log grows. A step that only finds such work unfinished did
    /// nothing, and says so. The thread that runs the follower waits for it
    /// with [`Follower::wait`] when it has nothing else to do.
    ///
    /// The default is false.
    fn in_flight(&self) -> bool {
        false
    }

    /// Waits, for `timeout` at most, until the work in flight may have
    /// landed, and is woken sooner by whatever wakes the thread when it
    /// rests. It may return early, and says nothing of the outcome: the next
    /// step takes it in. Called only on the thread that steps the follower.
    ///
    /// The default returns at once: nothing is in flight.
    fn wait(&mut self, timeout: Duration) {
        let _ = timeout;
    }
}

/// Runs `visit` over up to `max` records from `from`, carrying an engine
/// error out through the log's visitor.
pub(crate) fn read_records(
    reader: &mut dyn LogReader,
    from: Lsn,
    max: usize,
    mut visit: impl FnMut(Lsn, &[u8]) -> Result<(), EngineError>,
) -> Result<Lsn, EngineError> {
    let mut failed = None;
    let read = reader.read(from, max, &mut |lsn, payload| {
        visit(lsn, payload).map_err(|e| {
            let detail = e.to_string();
            failed = Some(e);
            LogError::Corrupt { lsn, detail }
        })
    });
    if let Some(e) = failed {
        return Err(e);
    }
    Ok(read?)
}

/// The largest snapshot buffer a replica keeps for its next snapshot. A
/// larger one is released once its snapshot is saved: kept, it would hold
/// another copy of the partition's state, up to twice its size, for as long
/// as the follower runs, and allocating it again costs little beside
/// serialising and syncing that many bytes.
const KEEP_BUF: usize = 1 << 20;

/// A second copy of a partition's state, kept up to date from the log on a
/// follower thread and saved as a snapshot every so often.
///
/// The partition core never stops for a snapshot: this copy is the one that
/// is serialised.
pub struct Replica<A: App> {
    core: Core<A>,
    reader: Box<dyn LogReader>,
    store: Box<dyn SnapshotStore>,
    every: u64,
    max: usize,
    /// The position of the newest snapshot saved or restored from.
    newest: Lsn,
    /// The position the log is kept from: that of the last snapshot before
    /// the newest one that the store read back whole when it was asked
    /// ([`SnapshotStore::check`]).
    older: Lsn,
    /// What the store answered when it was asked whether the snapshot at
    /// `newest` reads back whole, once it has been asked. The next save
    /// moves `older` up to `newest` only if it does.
    whole: Option<bool>,
    /// Kept for the next snapshot while it holds at most [`KEEP_BUF`]
    /// bytes.
    buf: Vec<u8>,
    unsupported: bool,
}

impl<A: App> Replica<A> {
    /// A replica starting from `core`, which must hold what the partition
    /// was opened from: a restored snapshot, or an empty partition.
    ///
    /// A snapshot is saved once `every` records have been applied since the
    /// last one, and a replica that is behind does not read past that point
    /// before it has tried to save it. Zero means never, except through
    /// [`Replica::save`].
    pub fn new(
        core: Core<A>,
        reader: Box<dyn LogReader>,
        store: Box<dyn SnapshotStore>,
        every: u64,
    ) -> Replica<A> {
        let at = core.applied();
        Replica {
            core,
            reader,
            store,
            every,
            max: 1024,
            newest: at,
            // Where the snapshot before this one was taken is not known
            // here, so nothing is released until this replica has saved a
            // snapshot of its own.
            older: Lsn::ZERO,
            whole: None,
            buf: Vec::new(),
            unsupported: false,
        }
    }

    /// The copy of the partition.
    pub fn core(&self) -> &Core<A> {
        &self.core
    }

    /// The position of the newest snapshot.
    pub fn newest(&self) -> Lsn {
        self.newest
    }

    /// Whether the application turned out not to support snapshots. Such a
    /// replica does nothing useful and can be dropped.
    pub fn is_unsupported(&self) -> bool {
        self.unsupported
    }

    /// Whether the application panicked while it applied a record to the
    /// copy ([`Core::is_poisoned`]). Such a copy is not stepped, saved or
    /// copied from again: [`Replica::rebuild`] starts it afresh.
    pub fn is_poisoned(&self) -> bool {
        self.core.is_poisoned()
    }

    /// Starts the copy afresh from the newest snapshot in its store, or from
    /// an empty partition if the store has none, and lets it read the log on
    /// from there. For a copy that is poisoned: what a restart would do with
    /// it, without the restart (DX11211). On an error the copy is as it was.
    pub fn rebuild(&mut self) -> Result<(), EngineError> {
        let core = match self.store.latest()? {
            Some((lsn, bytes)) => self.core.restored(lsn, &bytes)?,
            None => self.core.emptied(),
        };
        self.core = core;
        self.newest = self.core.applied();
        self.whole = None;
        if self.older >= self.newest {
            // The snapshot it starts from is not the one it knew as its
            // newest, so where the one before it was taken is not known
            // either. Nothing is released until it has saved one itself.
            self.older = Lsn::ZERO;
        }
        Ok(())
    }

    /// Saves a snapshot of the copy as it stands. Returns false if there is
    /// nothing new to save or the application does not support snapshots.
    /// A poisoned copy ([`Replica::is_poisoned`]) is never saved.
    ///
    /// The snapshot that was the newest until now becomes the one the log
    /// is kept from, so the store reads it back first
    /// ([`SnapshotStore::check`]), once for each snapshot, on the thread
    /// that calls this. If it no longer reads back whole, the new snapshot
    /// is saved all the same, and the log stays kept from where it was: from
    /// the last snapshot that did read back. If the store cannot tell,
    /// nothing is saved and that error is returned; the next call asks
    /// again (DX11704).
    pub fn save(&mut self) -> Result<bool, EngineError> {
        if self.core.is_poisoned() {
            return Err(EngineError::Poisoned);
        }
        if self.unsupported || self.core.applied() == self.newest {
            return Ok(false);
        }
        let taken = self.core.snapshot(&mut self.buf);
        // The check comes before the save: a snapshot that fails it no
        // longer counts in its store, which would otherwise remove the one
        // before it to make room for the new one.
        let saved = if taken {
            self.newest_is_whole().and_then(|whole| {
                let saved = self.store.save(self.core.applied(), &self.buf);
                saved.map(|()| whole)
            })
        } else {
            Ok(false)
        };
        if self.buf.capacity() > KEEP_BUF {
            self.buf = Vec::new();
        }
        if !taken {
            self.unsupported = true;
            return Ok(false);
        }
        // Only now, with the new snapshot durable, does the log's start
        // move: until then the one at `older` is still the one to fall back
        // on.
        if saved? {
            self.older = self.newest;
        }
        self.newest = self.core.applied();
        self.whole = None;
        Ok(true)
    }

    /// Whether the snapshot at `newest` reads back whole. The store is asked
    /// once: a save that failed and is tried again does not read the
    /// snapshot a second time.
    fn newest_is_whole(&mut self) -> Result<bool, StoreError> {
        if let Some(whole) = self.whole {
            return Ok(whole);
        }
        // A copy that started from an empty partition has no snapshot yet,
        // and nothing is released up to the start of the log.
        let whole = self.newest == Lsn::ZERO || self.store.check(self.newest)?;
        self.whole = Some(whole);
        Ok(whole)
    }

    /// Tells the replica that the snapshot before the one it started from,
    /// taken at `older`, is kept too, so that the log up to it can be let go
    /// before this replica has saved a snapshot of its own.
    ///
    /// The store reads that snapshot back first ([`SnapshotStore::check`]).
    /// Returns whether the replica took it: false for one that no longer
    /// reads back whole, and for a position at or past the newest snapshot,
    /// which is ignored and not read. On an error nothing has changed.
    pub fn set_older(&mut self, older: Lsn) -> Result<bool, EngineError> {
        if older >= self.newest || !self.store.check(older)? {
            return Ok(false);
        }
        self.older = older;
        Ok(true)
    }

    /// Whether `every` records have been applied since the newest snapshot.
    fn due(&self) -> bool {
        self.every > 0 && !self.unsupported && self.core.applied().0 - self.newest.0 >= self.every
    }

    /// The most records one step reads: no further than the position where
    /// the next snapshot falls due. However far behind the log it is, the
    /// replica saves a snapshot every `every` records, so the log it keeps
    /// behind its newest two snapshots holds no more than two stretches of
    /// `every` records. A replica whose save failed there reads on: it
    /// follows the log whether or not its snapshots can be saved.
    fn limit(&self) -> usize {
        if self.every == 0 || self.unsupported {
            return self.max;
        }
        let left = self
            .newest
            .0
            .saturating_add(self.every)
            .saturating_sub(self.core.applied().0);
        match usize::try_from(left) {
            Ok(0) | Err(_) => self.max,
            Ok(left) => left.min(self.max),
        }
    }

    /// Lets the log drop what neither this replica nor a follower settled at
    /// `others` still needs.
    ///
    /// The log is kept from the snapshot before the newest one, so that if
    /// the newest turns out to be damaged the one before it can still be
    /// brought up to date. If that one did not read back whole when it was
    /// checked, the log is kept from the last one that did.
    pub fn release(&mut self, others: Lsn) -> Result<(), EngineError> {
        let upto = self.older.min(others);
        if upto > Lsn::ZERO {
            self.reader.release_before(upto.next())?;
        }
        Ok(())
    }
}

impl<A: App> Follower for Replica<A> {
    fn name(&self) -> &str {
        "snapshots"
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        let from = self.core.applied().next();
        let limit = self.limit();
        let core = &mut self.core;
        let next = read_records(self.reader.as_mut(), from, limit, |lsn, payload| {
            core.apply_record(lsn, payload)
        })?;
        let mut progress = next != from;
        if self.due() {
            progress |= self.save()?;
        }
        Ok(progress)
    }

    fn settled(&self) -> Lsn {
        self.older
    }
}

/// A view store shared between the follower that writes it and the callers
/// that read it.
///
/// The follower commits to the store under a lock. Reads go through the
/// store's [`ViewStore::reader`] when it has one, so they do not wait for
/// the follower's writes and syncs. A store without one is read under the
/// follower's lock.
#[derive(Clone)]
pub struct SharedView {
    store: Arc<Mutex<Box<dyn ViewStore>>>,
    reader: Option<Arc<dyn ViewReader>>,
}

impl SharedView {
    /// Shares `store` between its follower and its readers.
    pub fn new(store: Box<dyn ViewStore>) -> SharedView {
        let reader = store.reader();
        SharedView {
            store: Arc::new(Mutex::new(store)),
            reader,
        }
    }
}

fn lock(view: &SharedView) -> MutexGuard<'_, Box<dyn ViewStore>> {
    view.store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Feeds a projection from the log into a view store.
///
/// The view's checkpoint is written in the same write as the changes it
/// covers, so after a crash the follower resumes exactly where the view
/// left off: no fact's changes are committed twice, and none is skipped.
///
/// Each fact is projected once, unless something fails, something else
/// commits to the view, or the store does not count its commits. A step
/// that fails, by a read of the log or of the view, an error of the
/// projection or a commit, or that panics, keeps none of its changes, and
/// the next step projects again the records it was given; a follower made
/// anew, after a restart, projects every fact after the view's checkpoint.
/// What else commits to the view, the follower sees through the store's
/// count of commits ([`ViewStore::commit_count`]), as set out below. A
/// store that gives no count shows none of it, so it needs this follower
/// as its only writer; and over such a store a record the bound of a step
/// leaves out is projected again in the next step, since nothing shows
/// that the view is still as the step left it.
///
/// The changes of many facts go to the store in one batch. They count in
/// the order of the facts: a key that one fact removes and a later fact
/// puts back is kept.
///
/// The projection is given each fact through [`Projection::project_read`],
/// with the view as it stands after every fact before it: the changes of
/// the facts before it in its record and those the step has gathered from
/// the records before, over the store as committed. A read that fails
/// fails the step as an error of the log does, whether or not the
/// projection passed the error on: the step's changes are dropped, the
/// follower keeps its place, and the next step is given the same records.
///
/// A step reads the store's count of commits as it begins, and commits only
/// if the count is still that one ([`ViewStore::commit_if_count`]), which
/// the store compares under its commit's own lock. If something else
/// committed to the view in between, the step's changes may rest on what
/// the view no longer holds: the step writes nothing, drops the record it
/// left out at the bound, if any, and returns, and the next step begins
/// again from the store's checkpoint, over the view as it then is. What
/// else commits between two steps, the next step reads.
///
/// A step takes at most 1,024 records, whose changes come to at most
/// 4 MiB, and a record whose changes alone pass that goes in a step of its
/// own. A record that would take a step past 4 MiB is left to the next
/// step. That step takes the changes the record was projected to as they
/// are, since they were made against the view the step before committed,
/// if the count it begins with is the one the follower's last commit left:
/// the count that commit was made at, and one more for the commit itself.
/// If the count moved, something else committed to the view in between,
/// whatever its checkpoint says; and if the store gives no count, nothing
/// shows that nothing did. Either way the step projects the record again,
/// against the view as it then is. A step's checkpoint is the last record
/// it took.
pub struct ViewFollower<A: App> {
    app: Arc<A>,
    name: String,
    projection: Box<dyn Projection<A>>,
    store: SharedView,
    reader: Box<dyn LogReader>,
    /// How far the projection has read.
    at: Lsn,
    /// The checkpoint in the store.
    stored: Lsn,
    /// The store's count of commits as this follower's last commit left it,
    /// one more than the count that commit was made at, or as it was when
    /// the follower was made if it has not committed since: none if the
    /// store does not count them. After a step whose commit was not made it
    /// is left as it was, and no record is held.
    commits: Option<u64>,
    /// The changes of one fact.
    fact: ViewBatch,
    /// The changes of the record being projected, in the order the facts
    /// asked for them: a value to put, or none to remove the key. They join
    /// `changes` once the record is taken. Between steps they are those of
    /// the record in `held`, if any.
    record: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// The record the last step left out at the bound, and the bytes of its
    /// changes, which wait in `record`: the next step takes them as they
    /// are, without projecting the record again, if the store's count of
    /// commits is still `commits` as that step begins.
    held: Option<(Lsn, usize)>,
    /// The last change to each key in the records taken so far: a value to
    /// put, or none to remove the key.
    changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// The changes, as the store is given them.
    batch: ViewBatch,
    /// The most records a step takes.
    max: usize,
    /// The most bytes of changes a step takes. They are counted as the
    /// facts ask for them, as the map view counts a batch: 8 bytes and the
    /// key and the value for a put, 4 bytes and the key for a removal, and
    /// a key changed twice counts twice, so the batch the store is given is
    /// no larger. A record that would take a step past this is left to the
    /// next step, unless it is the step's first: a record whose changes
    /// alone pass this is committed all the same, in a step of its own.
    max_bytes: usize,
    /// The most records the next step takes, the record carried over from
    /// the last step among them: `max`, or, after a step that stopped at
    /// `max_bytes`, twice the records that step took, since a step passes
    /// over the records it reads past the bound and the next reads them
    /// again. It doubles after each step that does not stop at the bound,
    /// back up to `max`.
    limit: usize,
    /// How far the projection may run ahead of the stored checkpoint when
    /// the records it reads change nothing in the view.
    slack: u64,
}

impl<A: App> ViewFollower<A> {
    /// A follower that resumes from the store's checkpoint.
    pub fn new(
        app: Arc<A>,
        projection: Box<dyn Projection<A>>,
        store: SharedView,
        reader: Box<dyn LogReader>,
    ) -> ViewFollower<A> {
        let (at, commits) = {
            let store = lock(&store);
            (store.checkpoint(), store.commit_count())
        };
        let name = projection.name().to_string();
        ViewFollower {
            app,
            name,
            projection,
            store,
            reader,
            at,
            stored: at,
            commits,
            fact: ViewBatch::new(),
            record: Vec::new(),
            held: None,
            changes: BTreeMap::new(),
            batch: ViewBatch::new(),
            max: 1024,
            max_bytes: 4 << 20,
            limit: 1024,
            slack: 4096,
        }
    }

    /// The view store, for reading.
    pub fn view(&self) -> SharedView {
        self.store.clone()
    }
}

impl<A: App> Follower for ViewFollower<A> {
    fn name(&self) -> &str {
        &self.name
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        self.changes.clear();
        let mut gathered = 0usize;
        let mut taken = 0usize;
        let mut last_taken = self.at;
        // The store's count of commits as the step begins, before anything
        // is projected: the step's commit is made only if the count is still
        // this one, so the step never writes over a commit it did not see.
        let begun = lock(&self.store).commit_count();
        if let Some((lsn, asked)) = self.held.take() {
            // The record the last step left out was projected against the
            // view as that step left it: the store as committed, under the
            // changes of the records the step took, which it then
            // committed. Its changes still hold if nothing else has
            // committed to the view since. Only this follower commits
            // through its `SharedView`, but whoever holds the store itself,
            // or another handle on what it keeps, can commit to it too, at
            // any checkpoint, this follower's own included. Every commit
            // raises the store's count of commits by one, so if the count
            // is the one this follower's last commit left, nothing else
            // has committed. If it moved, or the store does not count its
            // commits, the record is projected again against the view as
            // it now is.
            if lsn == self.at.next() && begun.is_some() && begun == self.commits {
                for (key, change) in self.record.drain(..) {
                    self.changes.insert(key, change);
                }
                gathered = asked;
                taken = 1;
                last_taken = lsn;
            }
            self.record.clear();
        }
        let from = last_taken.next();
        let app = &self.app;
        let projection = &mut self.projection;
        let one = &mut self.fact;
        let record = &mut self.record;
        let changes = &mut self.changes;
        let store = &self.store;
        let max_bytes = self.max_bytes;
        let mut full = gathered >= max_bytes;
        let mut hold = None;
        // A record carried over counts among the records the step takes.
        let room = self.limit.saturating_sub(taken);
        let read = if full || room == 0 {
            Ok(from)
        } else {
            read_records(self.reader.as_mut(), from, room, |lsn, payload| {
                // Records read past the bound are passed over, and the next
                // step reads them again.
                if full {
                    return Ok(());
                }
                let view = RecordView::parse(payload)
                    .map_err(|error| EngineError::Record { lsn, error })?;
                // The record's changes are held apart until it is known to fit.
                record.clear();
                let mut asked = 0usize;
                for bytes in view.facts() {
                    let fact = app
                        .decode_fact(bytes)
                        .map_err(|error| EngineError::Record { lsn, error })?;
                    // A batch applies its removals after its puts, so each
                    // fact's changes are gathered on their own and laid over
                    // those of the facts before it.
                    one.clear();
                    let step = StepRead {
                        record: record.as_slice(),
                        changes: &*changes,
                        store,
                        failed: RefCell::new(None),
                    };
                    let done = projection.project_read(&step, lsn, view.at, view.key, &fact, one);
                    // A read that failed fails the step even when the
                    // projection let the error go: its changes may rest on a
                    // value it was never given.
                    if let Some(e) = step.failed.into_inner() {
                        return Err(e.into());
                    }
                    done?;
                    for (key, value) in one.puts.drain(..) {
                        asked = asked.saturating_add(8 + key.len() + value.len());
                        record.push((key, Some(value)));
                    }
                    for key in one.deletes.drain(..) {
                        asked = asked.saturating_add(4 + key.len());
                        record.push((key, None));
                    }
                }
                // A record that would take the step past the bound is left to
                // the next step, unless it is the first: then it goes alone.
                // Its changes wait in `record` for the next step.
                if taken > 0 && gathered.saturating_add(asked) > max_bytes {
                    hold = Some((lsn, asked));
                    full = true;
                    return Ok(());
                }
                gathered = gathered.saturating_add(asked);
                for (key, change) in record.drain(..) {
                    changes.insert(key, change);
                }
                taken += 1;
                last_taken = lsn;
                full = gathered >= max_bytes;
                Ok(())
            })
        };
        let next = match read {
            Ok(next) => next,
            Err(e) => {
                self.changes.clear();
                return Err(e);
            }
        };
        if taken == 0 && next == from {
            return Ok(false);
        }
        // A step that stopped at the bound read records it did not take.
        let last = if full { last_taken } else { Lsn(next.0 - 1) };
        // Records that change nothing in the view need no write of their
        // own, but the stored checkpoint must not fall far behind, or the
        // log could never be released.
        if !self.changes.is_empty() || last.0 - self.stored.0 >= self.slack {
            self.batch.clear();
            for (key, change) in std::mem::take(&mut self.changes) {
                match change {
                    Some(value) => self.batch.puts.push((key, value)),
                    None => self.batch.deletes.push(key),
                }
            }
            let mut store = lock(&self.store);
            let made = match begun {
                Some(count) => store.commit_if_count(&self.batch, last, count)?,
                None => {
                    store.commit(&self.batch, last)?;
                    true
                }
            };
            if !made {
                // Something else committed to the view while the step
                // worked, so its changes, and those of the record it left
                // out, may rest on what the view no longer holds. Nothing
                // was written. The next step does the work again from the
                // store's checkpoint, over the view as it then is; this one
                // returns, as a step does a bounded amount of work.
                let at = store.checkpoint();
                drop(store);
                self.batch.clear();
                self.record.clear();
                self.at = at;
                self.stored = at;
                return Ok(true);
            }
            drop(store);
            // The commit was made at the count the step began with, and
            // raised it by one. The count is not read again: a read now
            // could take in a commit made by something else since, and the
            // next step would take it for this one.
            self.commits = begun.and_then(|count| count.checked_add(1));
            self.stored = last;
            self.batch.clear();
        }
        self.at = last;
        // Only now, with the step's changes in the store, may the record it
        // left out be taken as it was projected.
        self.held = hold;
        let limit = if full { taken } else { self.limit };
        self.limit = limit.saturating_mul(2).min(self.max);
        Ok(true)
    }

    fn settled(&self) -> Lsn {
        self.stored
    }
}

/// The view as a projection reads it in a step of its follower: the changes
/// of the facts before in the same record, over those the step has taken
/// from the records before, over the store as committed. It is made on the
/// stack for each fact, and costs nothing until it is read.
struct StepRead<'a> {
    /// The changes of the record so far, in order: the last for a key wins.
    record: &'a [(Vec<u8>, Option<Vec<u8>>)],
    changes: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    store: &'a SharedView,
    /// The first error a read of the store met. It fails the step.
    failed: RefCell<Option<StoreError>>,
}

impl ViewRead for StepRead<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        // A change the step holds is newer than anything committed: a put
        // gives its value, and a removal says that the key is not there.
        // The record's own changes are searched from the newest.
        if let Some((_, change)) = self.record.iter().rev().find(|(k, _)| k.as_slice() == key) {
            return Ok(change.clone());
        }
        if let Some(change) = self.changes.get(key) {
            return Ok(change.clone());
        }
        view_get(self.store, key).map_err(|e| {
            let told = same_error(&e);
            self.failed.borrow_mut().get_or_insert(e);
            told
        })
    }
}

/// An error that says what `e` says, for a projection to be given while
/// its follower keeps `e` itself.
fn same_error(e: &StoreError) -> StoreError {
    match e {
        StoreError::Io(e) => StoreError::Io(std::io::Error::new(e.kind(), e.to_string())),
        StoreError::Corrupt(detail) => StoreError::Corrupt(detail.clone()),
        StoreError::NotFound => StoreError::NotFound,
        StoreError::Invalid(detail) => StoreError::Invalid(detail.clone()),
        StoreError::Full(detail) => StoreError::Full(detail.clone()),
    }
}

/// Delivers records from the log to a sink.
///
/// Delivery is at least once. The sink says where it had got to, records
/// after that are delivered in order, and a batch that fails is delivered
/// again. Every record is delivered, including one with no facts, so that
/// the sink's position keeps up with the log.
pub struct SinkFollower {
    partition: PartitionId,
    name: String,
    sink: Box<dyn Sink>,
    reader: Box<dyn LogReader>,
    at: Option<Lsn>,
    max: usize,
    max_bytes: usize,
    buf: Vec<u8>,
    ends: Vec<(Lsn, usize)>,
}

impl SinkFollower {
    /// A follower that resumes from the position the sink reports.
    pub fn new(
        partition: PartitionId,
        sink: Box<dyn Sink>,
        reader: Box<dyn LogReader>,
    ) -> SinkFollower {
        let name = sink.name().to_string();
        SinkFollower {
            partition,
            name,
            sink,
            reader,
            at: None,
            max: 512,
            max_bytes: 4 << 20,
            buf: Vec::new(),
            ends: Vec::new(),
        }
    }
}

impl Follower for SinkFollower {
    fn name(&self) -> &str {
        &self.name
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        let at = match self.at {
            Some(at) => at,
            None => {
                let at = self
                    .sink
                    .position(self.partition)
                    .map_err(|e| EngineError::Sink(e.to_string()))?;
                self.at = Some(at);
                at
            }
        };
        let from = at.next();
        self.buf.clear();
        self.ends.clear();
        let buf = &mut self.buf;
        let ends = &mut self.ends;
        let max_bytes = self.max_bytes;
        // The reader's slices are only good inside the visit, so a batch is
        // copied out before it is delivered.
        let mut full = false;
        let next = read_records(self.reader.as_mut(), from, self.max, |lsn, payload| {
            if full {
                return Ok(());
            }
            buf.extend_from_slice(payload);
            ends.push((lsn, buf.len()));
            full = buf.len() >= max_bytes;
            Ok(())
        })?;
        if next == from || self.ends.is_empty() {
            return Ok(false);
        }
        let mut batch = Vec::with_capacity(self.ends.len());
        let mut start = 0;
        for &(lsn, end) in &self.ends {
            let view = RecordView::parse(&self.buf[start..end])
                .map_err(|error| EngineError::Record { lsn, error })?;
            batch.push(Committed {
                partition: self.partition,
                lsn,
                at: view.at,
                key: view.key,
                facts: view.facts().collect(),
            });
            start = end;
        }
        let last = self.ends[self.ends.len() - 1].0;
        self.sink
            .deliver(&batch)
            .map_err(|e| EngineError::Sink(e.to_string()))?;
        self.at = Some(last);
        Ok(true)
    }

    fn settled(&self) -> Lsn {
        self.at.unwrap_or(Lsn::ZERO)
    }
}

/// Reads a value from a shared view.
pub fn view_get(view: &SharedView, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
    match &view.reader {
        Some(reader) => reader.get(key),
        None => lock(view).get(key),
    }
}

/// Visits the entries of a shared view whose keys start with `prefix`, in
/// key order, until `visit` returns false.
///
/// With a store that has a reader ([`ViewStore::reader`]), this is the
/// reader's scan ([`ViewReader::scan`]): with the stores of this
/// workspace, the follower does not wait for `visit`, and `visit` may read
/// the same view. With a store that has none, the scan runs under the
/// follower's lock of the store: the follower waits for `visit` to finish
/// before it can commit its next batch, so `visit` should be quick, and it
/// must not read the same view.
pub fn view_scan(
    view: &SharedView,
    prefix: &[u8],
    visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
) -> Result<(), StoreError> {
    match &view.reader {
        Some(reader) => reader.scan(prefix, visit),
        None => lock(view).scan(prefix, visit),
    }
}

/// The checkpoint of a shared view: the position up to which facts have been
/// projected into it.
pub fn view_checkpoint(view: &SharedView) -> Lsn {
    match &view.reader {
        Some(reader) => reader.checkpoint(),
        None => lock(view).checkpoint(),
    }
}
