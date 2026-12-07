//! The log an engine writes through when its partition is replicated.
//!
//! The engine appends to a [`ReplicatedLog`] as it would to its own log. The
//! thread that drives the replica takes each batch from the other end, the
//! [`Feed`], gives it to the replica, which writes it and sends it to the
//! peers at once, and reports the append done once the group has committed
//! it. When the replica leaves the view, the append in flight fails with
//! [`LogError::SteppedDown`], and so does every later one.
//!
//! The log has two points. [`Log::last`] is where the last append completed:
//! the point at which the replica's driver settled it ([`Feed::settle_at`]).
//! [`Log::durable`] is how far the group has committed this log, and moves
//! only on proof that the replica's log up to the settled point is still
//! the one this log wrote. Today every append settles at the commit point,
//! so the two meet at every completion.
//!
//! Everything that reads the log, the engine's replay and its followers,
//! reads the replica's own store through a [`Bounded`] reader, which stops at
//! the replica's [`ReadPoint`]: the log can hold batches past the commit
//! point that a view change truncates, and nothing may read those (D339).
//! A batch below the point that reads back damaged is being repaired, or is
//! about to be: the reader reads nothing from it until it is whole again,
//! and tells the replica's driver, which has the replica read it back
//! ([`Replica::suspect`]). A position before where the log now starts,
//! released behind a snapshot, is [`LogError::OutOfRange`], as it is in a
//! log of one's own: whatever needs it starts again from a snapshot.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Log, LogError, LogReader, Lsn, Promise, Records, RefusalCode};
use zr_wal::batch::BATCH_HEADER;

use crate::replica::{Output, Replica};

/// How far the log of one replica may be read, and where it starts: shared
/// between the thread that drives the replica and every reader of its log.
#[derive(Clone, Debug)]
pub struct ReadPoint(Arc<Points>);

#[derive(Debug)]
struct Points {
    readable: AtomicU64,
    first: AtomicU64,
    release: AtomicU64,
    /// A position a reader found damaged, 0 for none.
    suspect: AtomicU64,
}

impl Default for ReadPoint {
    fn default() -> ReadPoint {
        ReadPoint::new()
    }
}

impl ReadPoint {
    /// A log that can be read nowhere yet and starts at position 1.
    pub fn new() -> ReadPoint {
        ReadPoint(Arc::new(Points {
            readable: AtomicU64::new(0),
            first: AtomicU64::new(1),
            release: AtomicU64::new(0),
            suspect: AtomicU64::new(0),
        }))
    }

    /// Moves the point to `lsn`, the replica's [`Replica::readable`]. It
    /// never moves back.
    pub fn set(&self, lsn: Lsn) {
        self.0.readable.fetch_max(lsn.0, Ordering::Release);
    }

    /// The last position that may be read.
    pub fn get(&self) -> Lsn {
        Lsn(self.0.readable.load(Ordering::Acquire))
    }

    /// The first position the store still holds.
    pub fn first(&self) -> Lsn {
        Lsn(self.0.first.load(Ordering::Acquire))
    }

    /// Records that the store now starts at `lsn`, the position after the
    /// replica's [`Replica::base`]. It never moves back. Set it before the
    /// read point, which can pass positions released at once when a
    /// snapshot from a peer is installed.
    pub fn set_first(&self, lsn: Lsn) {
        self.0.first.fetch_max(lsn.0, Ordering::Release);
    }

    /// The position before which every reader has asked for the log to be
    /// released. Nothing is released by asking: the replica's driver decides.
    pub fn release_wanted(&self) -> Lsn {
        Lsn(self.0.release.load(Ordering::Acquire))
    }

    fn want_release(&self, lsn: Lsn) {
        self.0.release.fetch_max(lsn.0, Ordering::AcqRel);
    }

    /// Takes the position a reader last found damaged, if one did since the
    /// last call.
    pub fn take_suspect(&self) -> Option<Lsn> {
        match self.0.suspect.swap(0, Ordering::AcqRel) {
            0 => None,
            lsn => Some(Lsn(lsn)),
        }
    }

    fn suspect(&self, lsn: Lsn) {
        self.0.suspect.store(lsn.0.max(1), Ordering::Release);
    }
}

/// Opens a reader of a replica's own store, which reads whatever the store
/// holds, as far as it is written.
pub type OpenReader = Arc<dyn Fn() -> Result<Box<dyn LogReader>, LogError> + Send + Sync>;

/// A reader of a replica's store that stops at its [`ReadPoint`].
pub struct Bounded {
    inner: Box<dyn LogReader>,
    point: ReadPoint,
}

impl Bounded {
    /// Bounds `inner` by `point`.
    pub fn new(inner: Box<dyn LogReader>, point: ReadPoint) -> Bounded {
        Bounded { inner, point }
    }
}

impl LogReader for Bounded {
    fn last(&self) -> Lsn {
        self.inner.last().min(self.point.get())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let upto = self.last();
        if from < self.point.first() {
            // Released, or about to be: the store's file for it may hold
            // what a snapshot installed from a peer replaced.
            return Err(LogError::OutOfRange(from));
        }
        if from > upto || max == 0 {
            return Ok(from);
        }
        let room = usize::try_from(upto.0 - from.0 + 1).unwrap_or(usize::MAX);
        let mut next = from;
        let mut refused = false;
        let read = self.inner.read(from, max.min(room), &mut |lsn, payload| {
            if lsn > upto {
                return Ok(());
            }
            match visit(lsn, payload) {
                Ok(()) => {
                    next = lsn.next();
                    Ok(())
                }
                Err(e) => {
                    refused = true;
                    Err(e)
                }
            }
        });
        match read {
            Ok(after) => Ok(after.min(upto.next())),
            // The store found a batch damaged that the replica holds whole
            // and committed: a copy on its way to being repaired, or damage
            // the replica has yet to find. What was read before it stands.
            Err(LogError::Corrupt { lsn, .. }) if !refused => {
                self.point.suspect(lsn.max(next));
                Ok(next)
            }
            Err(e) => Err(e),
        }
    }

    /// Records the wish. The store keeps everything until the replica's
    /// driver releases it.
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.point.want_release(lsn);
        Ok(())
    }

    fn first(&self) -> Option<Lsn> {
        Some(self.point.first())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        if from > self.last() {
            return self.inner.held_bytes(Lsn(u64::MAX)).map(|_| 0);
        }
        self.inner.held_bytes(from)
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<zr_core::LogAnchor>, LogError> {
        let upto = self.last();
        if at == Lsn::ZERO || at < self.point.first() || at > upto {
            return Ok(None);
        }
        match self.inner.anchor(at) {
            Ok(Some(anchor)) => {
                if at < self.point.first() || !anchor.contains(at) {
                    return Ok(None);
                }
                let Some(last) = anchor.first.0.checked_add(u64::from(anchor.count - 1)) else {
                    return Ok(None);
                };
                if last > upto.0 {
                    return Ok(None);
                }
                Ok(Some(anchor))
            }
            Ok(None) | Err(LogError::OutOfRange(_)) => Ok(None),
            Err(LogError::Corrupt { .. }) if at < self.point.first() => Ok(None),
            Err(LogError::Corrupt { lsn, detail }) => {
                self.point.suspect(lsn);
                Err(LogError::Corrupt { lsn, detail })
            }
            Err(err) => Err(err),
        }
    }
}

/// Why a [`ReplicatedLog`] takes no more appends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum End {
    SteppedDown { view: u64, leader: Option<u16> },
    Stopped,
}

impl End {
    fn error(self) -> LogError {
        match self {
            End::SteppedDown { view, leader } => LogError::SteppedDown { view, leader },
            End::Stopped => LogError::Stopped,
        }
    }
}

struct Cell {
    end: Option<End>,
    /// The batch the engine asked to append, not yet given to the replica.
    pending: Records,
    has_pending: bool,
    /// Promise carried by `pending` (`Promise::Replicated` when any command in
    /// the batch asked for replicated-memory acknowledgement).
    pending_promise: Promise,
    /// A single group-change record asked via [`Log::begin_change`], kept
    /// separate from `pending` so it is never batched with other records.
    pending_change: Option<Vec<u8>>,
    /// The last position and chain hash of the batch the replica has.
    flying: Option<(Lsn, u64)>,
    /// Whether `flying` is a membership-change entry (which settles only once
    /// `replica.commit()` covers it, regardless of a speculative settle point).
    flying_change: bool,
    done: Option<Result<Lsn, LogError>>,
    /// The last position of the last append completed.
    settled: Lsn,
    /// The replica's chain hash at `settled` when it was completed; `None`
    /// while `settled` is where the log started, which is durable.
    settled_hash: Option<u64>,
}

fn lock(cell: &Mutex<Cell>) -> MutexGuard<'_, Cell> {
    cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The log of an engine that runs on the primary of a replication group, for
/// one view.
pub struct ReplicatedLog {
    cell: Arc<Mutex<Cell>>,
    /// The durable point, moved under the cell's lock and read without it.
    durable: Arc<AtomicU64>,
    point: ReadPoint,
    open: OpenReader,
    max_batch: usize,
}

/// The other end of a [`ReplicatedLog`], for the thread that drives the
/// replica.
pub struct Feed {
    cell: Arc<Mutex<Cell>>,
    durable: Arc<AtomicU64>,
}

/// A log for an engine on a primary whose group has committed up to
/// `durable`, which must be the end of its log: the engine starts there.
/// Batches are at most `max_batch_bytes` long, the replica's
/// [`Config::max_batch_bytes`](crate::Config::max_batch_bytes).
pub fn replicated(
    durable: Lsn,
    point: ReadPoint,
    open: OpenReader,
    max_batch_bytes: usize,
) -> (ReplicatedLog, Feed) {
    let cell = Arc::new(Mutex::new(Cell {
        end: None,
        pending: Records::new(),
        has_pending: false,
        pending_promise: Promise::Durable,
        pending_change: None,
        flying: None,
        flying_change: false,
        done: None,
        settled: durable,
        settled_hash: None,
    }));
    let durable = Arc::new(AtomicU64::new(durable.0));
    let log = ReplicatedLog {
        cell: cell.clone(),
        durable: durable.clone(),
        point,
        open,
        max_batch: max_batch_bytes.saturating_sub(BATCH_HEADER),
    };
    (log, Feed { cell, durable })
}

impl Log for ReplicatedLog {
    /// The last position of the last append completed.
    fn last(&self) -> Lsn {
        lock(&self.cell).settled
    }

    /// The last position the group has committed for this log, at or below
    /// [`Log::last`].
    fn durable(&self) -> Lsn {
        Lsn(self.durable.load(Ordering::Acquire))
    }

    fn first(&self) -> Lsn {
        self.point.first()
    }

    fn max_batch(&self) -> usize {
        self.max_batch
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.begin_append_with(records, Promise::Durable)
    }

    fn begin_append_with(&mut self, records: &Records, promise: Promise) -> Result<(), LogError> {
        let mut cell = lock(&self.cell);
        if let Some(end) = cell.end {
            return Err(end.error());
        }
        if cell.has_pending
            || cell.pending_change.is_some()
            || cell.flying.is_some()
            || cell.done.is_some()
        {
            return Err(LogError::Busy);
        }
        if records.is_empty() {
            cell.done = Some(Ok(cell.settled));
            return Ok(());
        }
        if records.framed_len() > self.max_batch {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the batch is larger than the log's batch limit",
            )));
        }
        cell.pending.clear();
        for record in records.iter() {
            cell.pending.push(record);
        }
        cell.has_pending = true;
        cell.pending_promise = promise;
        Ok(())
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        let mut cell = lock(&self.cell);
        if let Some(end) = cell.end {
            return Err(end.error());
        }
        if cell.has_pending
            || cell.pending_change.is_some()
            || cell.flying.is_some()
            || cell.done.is_some()
        {
            return Err(LogError::Busy);
        }
        if record.len().saturating_add(4) > self.max_batch {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the group record is larger than the log's batch limit",
            )));
        }
        cell.pending_change = Some(record.to_vec());
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut cell = lock(&self.cell);
        if let Some(done) = cell.done.take() {
            return Some(done);
        }
        let end = cell.end?;
        if cell.has_pending || cell.pending_change.is_some() || cell.flying.is_some() {
            cell.has_pending = false;
            cell.pending_change = None;
            cell.flying = None;
            cell.flying_change = false;
            return Some(Err(end.error()));
        }
        None
    }

    /// The wait is the default one, a park, which ends when the thread
    /// that drives the replica is woken: whoever rings its bell also
    /// unparks it, a peer's acknowledgement among them (D406).
    fn wait_ends_on_bell(&self) -> bool {
        true
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        // What only memory may hold is not read back.
        let last = self.durable();
        let mut reader = self.reader()?;
        let mut at = from;
        while at <= last {
            let next = reader.read(at, 1024, visit)?;
            if next == at {
                return Err(LogError::Corrupt {
                    lsn: at,
                    detail: "the batch is damaged on this replica until it is repaired".into(),
                });
            }
            at = next;
        }
        Ok(())
    }

    /// Records the wish, as its readers do. The replica's driver releases
    /// the log.
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.point.want_release(lsn);
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(Bounded::new((self.open)()?, self.point.clone())))
    }
}

impl Feed {
    /// Whether the engine has asked for an append that is not done yet.
    pub fn busy(&self) -> bool {
        let cell = lock(&self.cell);
        cell.has_pending || cell.pending_change.is_some() || cell.flying.is_some()
    }

    /// The end position of the plain (non-membership-change) append currently
    /// in flight on the replica, if any.
    pub fn flying_lsn(&self) -> Option<Lsn> {
        let cell = lock(&self.cell);
        if cell.flying_change {
            None
        } else {
            cell.flying.map(|(last, _)| last)
        }
    }

    /// Gives the replica the batch or standalone group-change record the engine
    /// asked to append, if there is one and the replica takes it now. `written`
    /// sees the batch first, with the position of its first record. Returns
    /// whether the replica took a batch.
    ///
    /// A group-change record from [`Log::begin_change`] is always handed to
    /// [`Replica::submit_change`] as a single-record marked entry of its own,
    /// never combined with ordinary records.
    ///
    /// A replica with no room for it now leaves it waiting for the next call:
    /// the engine has at most one append on its way, so that bounds what
    /// waits here. A replica that is no longer the primary ends the log.
    pub fn submit(
        &self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        written: &mut dyn FnMut(Lsn, &Records),
    ) -> bool {
        let mut cell = lock(&self.cell);
        if cell.end.is_some() {
            return false;
        }
        if cell.pending_change.is_some() {
            let first = replica.head().next();
            let result = {
                let Some(record) = cell.pending_change.as_deref() else {
                    return false;
                };
                replica.submit_change(record, out)
            };
            return match result {
                Ok(last) => {
                    if let Some(record) = cell.pending_change.take() {
                        let mut one = Records::new();
                        one.push(&record);
                        written(first, &one);
                    }
                    let hash = replica.hash_at(last).unwrap_or(0);
                    cell.flying = Some((last, hash));
                    cell.flying_change = true;
                    true
                }
                Err(refusal) => {
                    match refusal.code {
                        RefusalCode::Overloaded => {}
                        RefusalCode::NotLeader => {
                            cell.end = Some(End::SteppedDown {
                                view: replica.view(),
                                leader: refusal.leader,
                            });
                        }
                        RefusalCode::Stopped => cell.end = Some(End::Stopped),
                        _ => {
                            cell.pending_change = None;
                            cell.done = Some(Err(LogError::Io(std::io::Error::other(format!(
                                "the replica turned the group change down: {}",
                                refusal.detail
                            )))));
                        }
                    }
                    false
                }
            };
        }
        if !cell.has_pending {
            return false;
        }
        let first = replica.head().next();
        match replica.submit_with_promise(&cell.pending, cell.pending_promise, out) {
            Ok(last) => {
                written(first, &cell.pending);
                let hash = replica.hash_at(last).unwrap_or(0);
                cell.has_pending = false;
                cell.pending_promise = Promise::Durable;
                cell.flying = Some((last, hash));
                cell.flying_change = false;
                true
            }
            Err(refusal) => {
                match refusal.code {
                    RefusalCode::Overloaded => {}
                    RefusalCode::NotLeader => {
                        cell.end = Some(End::SteppedDown {
                            view: replica.view(),
                            leader: refusal.leader,
                        });
                    }
                    RefusalCode::Stopped => cell.end = Some(End::Stopped),
                    _ => {
                        cell.has_pending = false;
                        cell.done = Some(Err(LogError::Io(std::io::Error::other(format!(
                            "the replica turned the batch down: {}",
                            refusal.detail
                        )))));
                    }
                }
                false
            }
        }
    }

    /// Completes the append in flight once the replica has committed it with
    /// its own chain hash still in place. Returns whether it did, and the
    /// engine has a completion to collect. The same as
    /// [`Feed::settle_at`] at the replica's commit point.
    pub fn settle(&self, replica: &Replica) -> bool {
        self.settle_at(replica, replica.commit())
    }

    /// Completes the append in flight once `point` covers it with the
    /// replica's own chain hash still in place. Returns whether it did, and
    /// the engine has a completion to collect.
    ///
    /// Every call also moves the durable point as far as the replica's
    /// commit point and the last append completed, and the durable point is
    /// moved before a completion is published, so the engine sees it no
    /// later than the completion.
    pub fn settle_at(&self, replica: &Replica, point: Lsn) -> bool {
        let mut cell = lock(&self.cell);
        self.make_durable(&mut cell, replica);
        let Some((last, hash)) = cell.flying else {
            return false;
        };
        // A batch committed after the replica left the view, by the next
        // primary, is committed all the same. A membership-change entry never
        // settles ahead of the replica's durable commit point (even if a caller
        // passes a speculative point under relaxed durability).
        let effective = if cell.flying_change {
            point.min(replica.commit())
        } else {
            point
        };
        if effective < last {
            return false;
        }
        cell.flying = None;
        cell.flying_change = false;
        if replica.hash_at(last) == Some(hash) {
            cell.settled = last;
            cell.settled_hash = Some(hash);
            self.make_durable(&mut cell, replica);
            cell.done = Some(Ok(last));
        } else {
            // Another batch was committed where this one was: this replica
            // cannot be the primary that wrote it any more.
            cell.end = Some(End::SteppedDown {
                view: replica.view(),
                leader: replica.leader(),
            });
            cell.done = Some(Err(LogError::SteppedDown {
                view: replica.view(),
                leader: replica.leader(),
            }));
        }
        true
    }

    /// Moves the durable point to the replica's commit point, as far as the
    /// last append completed, while the replica's chain hash there is still
    /// the one it had when the append completed: proof that its log up to
    /// there is the one this log wrote. A different hash there means another
    /// primary's batches replaced it, and the log takes no more appends. A
    /// position whose hash the replica no longer knows proves nothing, and
    /// the point waits.
    fn make_durable(&self, cell: &mut Cell, replica: &Replica) {
        let to = replica.commit().min(cell.settled);
        if to.0 <= self.durable.load(Ordering::Relaxed) {
            return;
        }
        let Some(hash) = cell.settled_hash else {
            return;
        };
        match replica.hash_at(cell.settled) {
            Some(now) if now == hash => {
                self.durable.fetch_max(to.0, Ordering::Release);
            }
            Some(_) if cell.end.is_none() => {
                cell.end = Some(End::SteppedDown {
                    view: replica.view(),
                    leader: replica.leader(),
                });
            }
            Some(_) | None => {}
        }
    }

    /// The replica has left the view: what is in flight fails, and so does
    /// every later append. `leader` is the primary of `view`, if known.
    pub fn step_down(&self, view: u64, leader: Option<u16>) {
        let mut cell = lock(&self.cell);
        if cell.end.is_none() {
            cell.end = Some(End::SteppedDown { view, leader });
        }
    }

    /// The replica has stopped: what is in flight fails with
    /// [`LogError::Stopped`], and so does every later append.
    pub fn stop(&self) {
        let mut cell = lock(&self.cell);
        cell.end = Some(End::Stopped);
    }
}
