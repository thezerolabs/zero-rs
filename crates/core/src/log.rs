//! The log backend interface.

use crate::error::LogError;
use crate::ids::Lsn;
use crate::scrub::{OpenCut, OpenDamage, Scrub};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A batch of record payloads laid end to end in one buffer.
///
/// The engine fills one of these for each group commit, so a whole batch
/// reaches the log as a single write.
#[derive(Clone, Debug, Default)]
pub struct Records {
    bytes: Vec<u8>,
    ends: Vec<u32>,
}

impl Records {
    /// An empty batch.
    pub fn new() -> Records {
        Records::default()
    }

    /// Removes every record and keeps the buffers.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether there are no records.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The total size of all payloads in bytes.
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    /// The room the payloads' buffer holds, in bytes: what it takes before
    /// it must grow.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Gives back the room of the payloads' buffer above `bytes`, keeping at
    /// least what the records hold. A buffer with no more room than that is
    /// left as it is.
    pub fn shrink_to(&mut self, bytes: usize) {
        self.bytes.shrink_to(bytes);
    }

    /// The size of the batch once every record carries a four-byte length in
    /// front of it, which is how a log stores it. Logs state their limit in
    /// this measure; see [`Log::max_batch`].
    pub fn framed_len(&self) -> usize {
        self.bytes.len() + 4 * self.ends.len()
    }

    /// Appends one record whose payload is written by `fill`.
    pub fn push_with(&mut self, fill: impl FnOnce(&mut Vec<u8>)) {
        fill(&mut self.bytes);
        self.ends.push(self.bytes.len() as u32);
    }

    /// Appends one record with the given payload.
    pub fn push(&mut self, payload: &[u8]) {
        self.bytes.extend_from_slice(payload);
        self.ends.push(self.bytes.len() as u32);
    }

    /// Removes the last record. Used when a command is rejected after its
    /// record was started.
    pub fn pop(&mut self) {
        if self.ends.pop().is_some() {
            let end = self.ends.last().copied().unwrap_or(0) as usize;
            self.bytes.truncate(end);
        }
    }

    /// The contiguous byte slice of all record payloads currently in the batch.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The `[start..end)` byte range of record `i` within [`Records::as_bytes`].
    pub fn range(&self, i: usize) -> std::ops::Range<usize> {
        let start = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        start..self.ends[i] as usize
    }

    /// The payload of record `i`.
    pub fn get(&self, i: usize) -> &[u8] {
        let range = self.range(i);
        &self.bytes[range]
    }

    /// The payloads in order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map(move |i| self.get(i))
    }
}

/// What an answer promises about the record it names.
///
/// A log with one point makes every record durable before its append
/// completes, so everything it answers is `Durable`. The log of a replication
/// group whose appends complete once enough replicas hold a batch in memory
/// has two points: [`Log::last`], where its appends complete, and
/// [`Log::durable`], below which every record is on the disks of enough
/// replicas.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Promise {
    /// The record is durable: it survives a crash of every replica.
    #[default]
    Durable,
    /// The record is held in memory by enough replicas, and may not yet be
    /// on their disks. On a read, the answer may reflect such records.
    Replicated,
}

/// What an answer promised when it was released: the promise it reached, and
/// the durable point at that moment.
///
/// An answer that asked for [`Promise::Replicated`] is released at the
/// earlier of the two points that cover it, and reaches `Durable` when the
/// durable point came first.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Release {
    /// The stronger promise reached at release.
    pub promise: Promise,
    /// The log's durable point at release: every record at or below it is
    /// durable.
    pub durable_through: Lsn,
}

/// Thread-safe factory producing fresh [`LogReader`] handles for a partition
/// log from any thread without touching the writer thread.
pub type LogReaderFactory = Arc<dyn Fn() -> Result<Box<dyn LogReader>, LogError> + Send + Sync>;

/// An append-only log for one partition.
///
/// The contract every backend keeps:
///
/// * Records get consecutive positions starting at 1.
/// * `poll_append` returns `Ok` only when every record of the batch is
///   durable: it survives a crash or power loss.
/// * After a write or a sync fails, the log is stopped. Every later append
///   fails with [`LogError::Stopped`]. An unverified write is never
///   re-synced in place, because a retry can report success for data that
///   was lost. (On a single-node WAL segment roll, preparing a failed
///   unwritten spare file is removed and tried once more when the roll needs
///   it, D202; on a replica store, a single-batch directory-sync failure
///   rewrites a fresh `.part` file once under `doubt.mark`, D835.)
/// * A log that gives a [`LogHalt`] is stopped the same way when it is
///   halted, from any thread, except that what it had begun goes on to its
///   end.
/// * Opening a log cuts off a torn tail: a last batch that is incomplete or
///   fails its checksum. Damage anywhere else is an error.
pub trait Log: Send + 'static {
    /// The position of the last durable record, or zero for an empty log.
    ///
    /// A log with two points ([`Log::durable`]) gives here the position its
    /// last append completed at, which may be above the durable point.
    fn last(&self) -> Lsn;

    /// The position of the last record known durable, at or below
    /// [`Log::last`]. The default is `last()`, for a log with one point. A
    /// log whose appends complete before their records are durable, as a
    /// replicated one may, gives here how far they are, and never moves it
    /// back.
    fn durable(&self) -> Lsn {
        self.last()
    }

    /// The position of the first record still held, or `last() + 1` if none.
    fn first(&self) -> Lsn;

    /// The largest batch an append may hold, as [`Records::framed_len`]. A
    /// bigger batch is turned down without being written and without
    /// stopping the log.
    fn max_batch(&self) -> usize {
        1 << 30
    }

    /// How many appends this log may carry in flight at once, at least 1.
    ///
    /// One by default. When greater than 1, [`Log::begin_append`] accepts up
    /// to this many overlapping appends before returning [`LogError::Busy`],
    /// and [`Log::poll_append`] still returns their outcomes strictly in the
    /// order begun.
    fn appends_in_flight(&self) -> usize {
        1
    }

    /// Starts appending `records` after the current end and syncing them.
    /// They get consecutive positions following the last append begun. Up to
    /// [`Log::appends_in_flight`] appends may be in flight at once (one by
    /// default); a call that cannot start because the limit is reached or an
    /// append must run alone (such as a segment roll or the first append after
    /// open) returns [`LogError::Busy`].
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError>;

    /// Starts appending `records` with `promise` ([`Promise::Replicated`] when
    /// any command in the batch asked for replicated-memory acknowledgement,
    /// otherwise [`Promise::Durable`]).
    ///
    /// Logs with a single commit point ignore `promise` and delegate to
    /// [`Log::begin_append`]. A replicated log passes `promise` through so a
    /// batch containing a [`Promise::Replicated`] command can request early
    /// replicated-memory acknowledgements while purely durable batches do not.
    fn begin_append_with(&mut self, records: &Records, _promise: Promise) -> Result<(), LogError> {
        self.begin_append(records)
    }

    /// Starts appending one group record, as
    /// [`put_group_record`](crate::record::put_group_record) writes it, alone
    /// in a batch of its own, at the position `last() + 1`. It is an append as
    /// one that [`Log::begin_append`] starts: only one may be in flight, and
    /// [`Log::poll_append`] gives its outcome.
    ///
    /// Only the log of a member of a replication group takes one, and that
    /// log says when it is durable: when the group has committed the change
    /// of its members that the record carries. The default is for every
    /// other log, which never holds such a record: it writes nothing and
    /// refuses with an I/O error of the kind
    /// [`Unsupported`](std::io::ErrorKind::Unsupported). The log is not
    /// stopped by that.
    fn begin_change(&mut self, _record: &[u8]) -> Result<(), LogError> {
        Err(LogError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this log takes no change of a group's members",
        )))
    }

    /// The outcome of the append in flight: `None` while it is pending, then
    /// once `Some(Ok(last))` with the new last durable position, or the error.
    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>>;

    /// Waits until the append in flight may have completed, or until
    /// `timeout` has passed. It may return early, and says nothing of the
    /// outcome: [`Log::poll_append`] does. The default parks the thread for
    /// `timeout` or until it is unparked, which suits a log that unparks the
    /// thread that began the append when the append is done.
    fn wait_append(&mut self, timeout: Duration) {
        std::thread::park_timeout(timeout);
    }

    /// Whether [`Log::wait_append`], called now on this thread, ends when
    /// the thread's bell rings (`Doorbell` in `zr-io`), as well as when the
    /// append may have completed. Such a wait can last as long as the
    /// thread has nothing else to do: whoever has something for it rings
    /// the bell (D406). False by default.
    fn wait_ends_on_bell(&self) -> bool {
        false
    }

    /// Installs (or clears, with `None`) a Unix file descriptor that
    /// [`Log::wait_append`] watches alongside any append in flight, returning
    /// whether waits on this log will watch it.
    ///
    /// A log backed by an `io_uring` ring returns `true` and watches the
    /// descriptor so readiness ends the wait. False by default, where the
    /// caller waits on the descriptor directly instead of calling
    /// [`Log::wait_append`].
    fn watch_fd(&mut self, fd: Option<i32>) -> bool {
        let _ = fd;
        false
    }

    /// Installs (or clears, with `None`) a wake callback that any helper
    /// thread completing appends for this log invokes after unparking the
    /// owning thread. The default does nothing.
    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        let _ = wake;
    }

    /// Whether each append waits for a full flush of a device that other
    /// logs share, which takes about as long however much the append
    /// carries. Then a writer gains by holding its next append back a
    /// little, for the commands its last one's acknowledgements bring back
    /// (D419). False by default.
    fn shares_full_flushes(&self) -> bool {
        false
    }

    /// Calls `visit` with each durable record from `from` onwards, in order.
    #[allow(
        clippy::type_complexity,
        reason = "the visitor is spelled out for implementations to copy"
    )]
    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError>;

    /// Lets the log drop storage that only holds records before `lsn`. The
    /// log may keep more than asked.
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError>;

    /// A reader for another thread: outbox, sinks and projections follow the
    /// log with one of these.
    fn reader(&self) -> Result<Box<dyn LogReader>, LogError>;

    /// A thread-safe factory producing independent [`LogReader`] handles from
    /// any thread without asking the log's writer thread, if supported.
    ///
    /// `None` by default.
    fn reader_factory(&self) -> Option<LogReaderFactory> {
        None
    }

    /// Notifies the log that its writer has drained all in-flight appends and
    /// has no batch ready to begin before waiting.
    ///
    /// A log configured with more than one write in flight may use this idle
    /// transition to record its durable high-water position asynchronously
    /// without adding a sync to the active append path. The default does
    /// nothing.
    fn note_idle(&mut self) {}

    /// Closes the log in a shutdown in order, once its last append is
    /// durable: nothing more will be appended, and every later append fails
    /// with [`LogError::Stopped`]. A log may use it to open faster next
    /// time. Fails with [`LogError::Busy`] while an append is in flight.
    ///
    /// A log that is dropped without being closed has crashed, as far as
    /// its next open can tell. The default does nothing.
    fn close(&mut self) -> Result<(), LogError> {
        Ok(())
    }

    /// A scrubber of the log's sealed parts, for another thread to step: one
    /// that reads them back at a rate the caller sets and checks them as an
    /// open would, without touching the writer. `None`, the default, for a
    /// log that has none; then nothing is read back.
    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        None
    }

    /// A handle that halts this log from another thread, if it can be
    /// halted so. The default is `None`: a runtime that leaves the thread
    /// that writes the log running at shutdown can then only stop it
    /// between the calls it makes on the log.
    fn halt_handle(&self) -> Option<LogHalt> {
        None
    }

    /// The damage the open found and kept, and the position a snapshot
    /// must reach to cover it. Whoever opened the log goes on from a
    /// snapshot that covers it and reports it, or refuses with
    /// [`OpenDamage::error`], as an open that keeps nothing would have.
    /// `None`, the default, for a log whose open kept none. A log that
    /// wraps another gives what the other gives.
    fn damage_at_open(&self) -> Option<OpenDamage> {
        None
    }

    /// The sealed batches the open cut off after a batch it took for a torn
    /// write, with their positions. Whoever opened the log reports it: the
    /// open cannot tell a crash with several writes in flight from damage
    /// at rest to an acknowledged batch, after which acknowledged batches
    /// were cut off too. `None`, the default, for a log whose open cut off
    /// no sealed batch, as a log with one write in flight never does. A log
    /// that wraps another gives what the other gives.
    fn cut_at_open(&self) -> Option<OpenCut> {
        None
    }

    /// The chain hash of the last batch, or 0 if the log is empty. It is
    /// `None` if this log keeps no chain, which is the default.
    ///
    /// The engine takes it as it opens, before it appends, as the hash where
    /// its run begins. It must not read the log.
    fn last_chain_hash(&self) -> Option<u64> {
        None
    }
}

/// Halts a log from another thread than the one that writes it.
///
/// From the call on, the log begins nothing more on the disk: no write, no
/// sync, no file made, removed or cut. Every later append, and a close,
/// fails with [`LogError::Stopped`]. What it had begun already goes on to
/// its end. A log that is halted stays so until it is opened again.
///
/// A runtime halts the log of a partition whose thread a shutdown left
/// running: once the call the thread is held in returns, be it the disk's
/// or the application's, the thread makes no other of the disk.
#[derive(Clone, Debug)]
pub struct LogHalt(Arc<AtomicBool>);

impl LogHalt {
    /// A handle that sets `flag`. The log reads it before each thing it
    /// begins on the disk.
    pub fn new(flag: Arc<AtomicBool>) -> LogHalt {
        LogHalt(flag)
    }

    /// Halts the log.
    pub fn halt(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Reads durable records from another thread than the writer's.
pub trait LogReader: Send + 'static {
    /// The last durable position, as of now.
    fn last(&self) -> Lsn;

    /// Calls `visit` with up to `max` durable records starting at `from`.
    /// Returns the position after the last record visited, which is `from`
    /// if there was nothing to read.
    #[allow(
        clippy::type_complexity,
        reason = "the visitor is spelled out for implementations to copy"
    )]
    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError>;

    /// Lets the log drop storage that only holds records before `lsn`, the
    /// same as [`Log::release_before`], but from this reader's thread, so
    /// that removing files never holds up the writer.
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError>;

    /// The position of the first record the log still holds, as of now, as
    /// [`Log::first`] gives it, or `None` if this reader cannot tell. A
    /// reader that does not say gives `None`.
    fn first(&self) -> Option<Lsn> {
        None
    }

    /// The bytes of storage holding durable records at or after `from`, as
    /// of now, or `None` if this reader cannot tell.
    ///
    /// Returns `Some(0)` when `from` is past [`LogReader::last`], or when
    /// `from` is `Lsn(u64::MAX)`, since no durable record lies there. For a
    /// log released by whole files (segments or batch files), this is the
    /// sum of the lengths of the files that hold durable records at or after
    /// `from`.
    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        let _ = from;
        None
    }

    /// The chain hash of the batch that holds `lsn`. It is `Ok(None)` if this
    /// log keeps no chain (the default), no longer holds `lsn`, or wrote that
    /// batch without a chain.
    ///
    /// It may read up to a segment to find the batch, so it is called only off
    /// the engine's thread: at the open, and on a catch-up follower.
    fn chain_hash_at(&mut self, _lsn: Lsn) -> Result<Option<u64>, LogError> {
        Ok(None)
    }

    /// The batch of the log that holds `at` (`first`, `count`, and chain hash),
    /// recorded in a view backup so a receiver can confirm the backup came from
    /// the same committed history.
    ///
    /// Returns `Ok(None)` when `at` is [`Lsn::ZERO`], lies past the reader's
    /// visible durable end, has already been released, was written in format 1
    /// without a chain hash, or when this reader does not expose anchors (the
    /// default).
    fn anchor(&mut self, at: Lsn) -> Result<Option<LogAnchor>, LogError> {
        let _ = at;
        Ok(None)
    }
}

/// The batch of the log that holds a position: where a backup taken at that
/// position stands in the log's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogAnchor {
    /// The position of the batch's first record.
    pub first: Lsn,
    /// How many records the batch holds.
    pub count: u32,
    /// The batch's chain hash.
    pub chain_hash: u64,
}

impl LogAnchor {
    /// Returns `true` when this anchor describes a non-empty batch containing
    /// `position`.
    #[inline]
    pub fn contains(&self, position: Lsn) -> bool {
        position
            .0
            .checked_sub(self.first.0)
            .is_some_and(|delta| delta < u64::from(self.count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_push_get_pop() {
        let mut r = Records::new();
        r.push(b"one");
        r.push_with(|b| b.extend_from_slice(b"three"));
        r.push(b"");
        assert_eq!(r.len(), 3);
        assert_eq!(r.byte_len(), 8);
        assert_eq!(r.framed_len(), 20);
        assert_eq!(
            r.iter().collect::<Vec<_>>(),
            vec![&b"one"[..], b"three", b""]
        );
        r.pop();
        r.pop();
        assert_eq!(r.len(), 1);
        assert_eq!(r.get(0), b"one");
        assert_eq!(r.byte_len(), 3);
        r.pop();
        r.pop();
        assert!(r.is_empty());
        assert_eq!(r.byte_len(), 0);
    }

    #[test]
    fn records_give_back_room_above_a_bound_and_keep_their_bytes() {
        let mut r = Records::new();
        r.push(&[7; 100]);
        r.push(&[8; 4_000]);
        assert!(r.capacity() >= 4_100, "{}", r.capacity());
        r.pop();
        r.shrink_to(1_000);
        assert!((100..=1_000).contains(&r.capacity()), "{}", r.capacity());
        assert_eq!(r.get(0), &[7; 100][..]);

        // Less room than the bound is left as it is.
        let room = r.capacity();
        r.shrink_to(room + 1);
        assert_eq!(r.capacity(), room);

        // No bound takes the room the records hold.
        r.shrink_to(0);
        assert!(r.capacity() >= 100, "{}", r.capacity());
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![&[7; 100][..]]);
    }
}
