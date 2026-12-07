//! Readers of a partition's store at a committed position.
//!
//! The standby is the store's only writer. It publishes *versions*: the
//! store as it stood at a position it has applied, which the log has
//! committed. Threads other than the partition's read those versions here,
//! and never touch the command path: the partition thread takes no lock,
//! joins no queue and shares no counter with them.
//!
//! # Holds and views
//!
//! A *hold* is one version kept for the readers of a partition: the
//! version, its position, the time it may be kept until, and one atomic
//! word with the number of calls in flight, the number of [`View`]s that
//! name it, and a mark that says it has been revoked. A [`View`] is a handle
//! on a hold. It is `Send`, `Sync` and `Clone`, and every call on it, on
//! every clone, reads the same version: a query takes one view and gives a
//! clone to each of its streams, so that the whole query reads one
//! position.
//!
//! Taking a view while the newest version has not moved adds one to the
//! number of views of the hold that already keeps it: a count compared and
//! a reference copied. A new hold takes one of the reader's slots, a fixed
//! array made when the reader is made, so taking a view never allocates.
//!
//! # Calls
//!
//! A call enters its hold with one compare-and-swap that adds one to the
//! calls in flight and fails if the mark is set. A call that fails is
//! refused [`Expired`] and reads nothing. A call reads, and takes one away;
//! if that leaves no call in flight with the mark set, the call hands the
//! version back. No call waits for anything: the version sits in a
//! read-write lock only because this crate has no `unsafe`, and the word
//! orders every access to it, so that a read never meets a writer (the lock
//! is written only while the word shows no call in flight and none can
//! enter). No call runs the caller's code either: [`View::scan`] fills a
//! [`Page`] the caller gives and returns, so a call lasts one page at most.
//!
//! # Revoking
//!
//! The store revokes a hold that has been kept past its time, or the oldest
//! holds while together they keep more memory than their budget. Revoking
//! sets the mark and never waits: with no call in flight the revoker hands
//! the version back at once, and otherwise the last call to leave does. A
//! call in flight when the mark is set finishes with whole data, since the
//! version is given back only after it. The next call on any clone is told
//! [`Expired`], with the position it read, why, and for a scan the last key
//! its own stream was given, so that each stream of a query can go on from
//! where it stopped on a new view.
//!
//! # What the store does
//!
//! The store keeps one [`Readers`] for a partition and hands out
//! [`Reader`]s from it. It calls [`Readers::publish`] with each version it
//! publishes (a try that never waits: a busy slot gives the version back to
//! be published at the next step), and [`Readers::housekeep`] at each of its
//! turns, which looks at the slots only after a publish and at most once
//! every `view_check` otherwise. A version tells the readers what they need
//! through the trait [`Snapshot`]; [`TablesVersion`] is the one for the
//! kernel's versions.
//!
//! # Waiting for a position
//!
//! [`Reader::wait`] gives a view once the store has published the position
//! asked for, or tells the reader it is [`Behind`] when its time is up. A
//! reader that waits wakes the thread that publishes, named by
//! [`Readers::set_publisher`], and while [`Readers::waiting`] says so the
//! store publishes sooner. The wait blocks the reader's own thread: the
//! store looks at one atomic count when it publishes, and wakes the readers
//! only when there are some.

use std::fmt;
use std::ops::Bound;
use std::sync::PoisonError;
use std::sync::TryLockError;
use std::time::{Duration, Instant};

use zr_core::{
    KeyRange, Lsn, Nanos, NotLoaded, StateVersion, StoreError, TableId, TableKind, TableSpec,
    counter_lanes,
};
use zr_io::Clock;

use crate::format::FileId;
use crate::sync::{Arc, AtomicBool, AtomicU8, AtomicU64, Condvar, Mutex, Ordering, RwLock, fence};

#[cfg(not(all(test, loom)))]
mod disk_view;
#[cfg(not(all(test, loom)))]
mod pool;

#[cfg(not(all(test, loom)))]
pub use disk_view::{DiskSnapshot, ExportAwareDir};
#[cfg(not(all(test, loom)))]
pub use pool::{
    DEFAULT_EXPORT_HOLD, DEFAULT_SCAN_HOLD, DEFAULT_VIEW_HOLD, EXPORT_SUBDIR, EnforceOutcome,
    ExportLease, PartitionPoolStats, ViewPool, ViewPoolStats, cleanup_export_dir,
    default_export_bytes,
};

// ---- What a version tells its readers.

/// One version of the store, as its readers see it.
///
/// A version never changes once published: every read of it, from any
/// thread, sees the same records. The store implements this for its own
/// versions; the readers keep them in holds and give them back.
pub trait Snapshot: Send + Sync + 'static {
    /// The position of the log this version holds every record up to.
    fn position(&self) -> Lsn;

    /// What holding the version at position `older` costs beyond holding
    /// this one: the memory the versions from it up to this one, this one
    /// left out, keep alive that neither this version nor a newer one
    /// holds. The readers' memory budget asks it of the newest version they
    /// were given, for the position of each version they hold.
    fn kept(&self, older: Lsn) -> u64;

    /// Copies the value under `key` into `out`, after clearing it. Returns
    /// whether there was one.
    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError>;

    /// Fills `lanes` with the counter under `key`. Returns whether there was
    /// one; an absent counter reads as zero in every lane.
    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError>;

    /// Fills `page`, which the caller has cleared, with the records of
    /// `range` that come after `after` in the range's order (from its start
    /// when `after` is `None`), until the page is full. Returns whether the
    /// range was read to its end.
    fn scan(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError>;

    /// Puts into `out`, after clearing it, at most `parts - 1` keys in key
    /// order that cut `range` into `parts` runs of like size. Every key is
    /// inside the range and none is its first key.
    fn splits(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError>;

    /// About how many records `range` holds, and how many bytes.
    fn estimate(&self, table: TableId, range: KeyRange<'_>) -> Result<Estimate, ReadError>;

    /// Distinct on-disk run files `(id, byte_len)` referenced by this snapshot.
    ///
    /// In-memory snapshots hold no run files and return an empty slice.
    fn run_files(&self) -> &[(FileId, u64)] {
        &[]
    }
}

/// About how many records a range holds, and how many bytes of keys and
/// values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Estimate {
    /// Records.
    pub rows: u64,
    /// Bytes of keys and values.
    pub bytes: u64,
}

/// A page that a scan fills with records.
///
/// The caller makes a page once, with its limits, and gives it to every
/// call. Its buffers are kept between calls, so a scan allocates nothing
/// once the page has held its largest records.
#[derive(Clone, Debug)]
pub struct Page {
    bytes: Vec<u8>,
    /// For each record, where its key ends and where its value ends in
    /// `bytes`; the key starts where the record before it ends.
    ends: Vec<(usize, usize)>,
    max_records: usize,
    max_bytes: usize,
}

impl Page {
    /// A page of at most `max_records` records (at least one) and at most
    /// `max_bytes` bytes of keys and values. A record larger than
    /// `max_bytes` is taken alone, so that a scan always moves on.
    pub fn new(max_records: usize, max_bytes: usize) -> Page {
        let max_records = max_records.max(1);
        Page {
            bytes: Vec::with_capacity(max_bytes),
            ends: Vec::with_capacity(max_records),
            max_records,
            max_bytes,
        }
    }

    /// Empties the page, keeping its buffers.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    /// Adds a record. Returns false, and adds nothing, when the page is
    /// full.
    pub fn push(&mut self, key: &[u8], value: &[u8]) -> bool {
        if self.ends.len() >= self.max_records {
            return false;
        }
        let size = key.len() + value.len();
        if !self.ends.is_empty() && self.bytes.len() + size > self.max_bytes {
            return false;
        }
        self.bytes.extend_from_slice(key);
        let key_end = self.bytes.len();
        self.bytes.extend_from_slice(value);
        self.ends.push((key_end, self.bytes.len()));
        true
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether the page holds no record.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The record at `index`, as its key and its value.
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(key_end, value_end) = self.ends.get(index)?;
        let start = match index {
            0 => 0,
            _ => self.ends[index - 1].1,
        };
        Some((&self.bytes[start..key_end], &self.bytes[key_end..value_end]))
    }

    /// The records, in the order the scan gave them.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        (0..self.len()).filter_map(|index| self.get(index))
    }

    /// The key of the last record, which a stream passes as `after` to go
    /// on.
    pub fn last_key(&self) -> Option<&[u8]> {
        self.get(self.len().checked_sub(1)?).map(|(key, _)| key)
    }
}

// ---- What a reader is told.

/// Why a view was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpiredReason {
    /// It was kept past its time.
    Time,
    /// The views of the partition kept more memory than their budget, and
    /// it was among the oldest.
    Budget,
    /// The store closed: its partition stopped or left this node.
    Closed,
}

/// What a call on a revoked view is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expired {
    /// The position the view read.
    pub position: Lsn,
    /// Why it was revoked.
    pub reason: ExpiredReason,
    /// For a scan, the last key the stream that called was given: the
    /// `after` it called with. The stream may go on after it on a new view,
    /// knowing that it then reads two positions.
    pub last_key: Option<Vec<u8>>,
}

/// What a reader is told when the store has not reached the position it
/// asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Behind {
    /// The newest position the store has published.
    pub reached: Lsn,
}

/// Why a read was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadError {
    /// The view was revoked, and the call read nothing.
    Expired(Expired),
    /// The store has not reached the position asked for.
    Behind(Behind),
    /// Every slot of the reader keeps a version that a view still names, so
    /// no new version can be held. Views given back free their slots.
    Overloaded,
    /// An explicit export was refused at its start because the partition's
    /// `export_bytes` budget could not accommodate it.
    ExportFull,
    /// The store has no table of this id and kind.
    Table(TableId),
    /// The store could not read what was asked: its disk failed or its data
    /// is damaged. The text says why.
    Failed(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Expired(expired) => write!(
                f,
                "the view at {} was revoked ({:?})",
                expired.position, expired.reason
            ),
            ReadError::Behind(behind) => {
                write!(f, "the store has reached only {}", behind.reached)
            }
            ReadError::Overloaded => f.write_str("every slot of the reader holds a version"),
            ReadError::ExportFull => f.write_str("the partition export budget is full"),
            ReadError::Table(table) => write!(f, "no table {} of this kind", table.0),
            ReadError::Failed(why) => write!(f, "the store could not read: {why}"),
        }
    }
}

impl std::error::Error for ReadError {}

// ---- Settings.

/// How long views may be kept, and how much memory they may keep.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReaderSettings {
    /// How long a hold of the newest version lasts: 30 s. A view shares
    /// the hold it was taken on, which serves new views only in the first
    /// half of its time, so a view may be kept for between half of this and
    /// all of it; `View::deadline` tells which.
    pub view_hold: Duration,
    /// How long a hold of the newest checkpoint lasts: 10 minutes, kept as
    /// `view_hold` is.
    pub scan_hold: Duration,
    /// How long a hold for an export lasts: 1 hour, kept as `view_hold` is.
    pub export_hold: Duration,
    /// The memory that the views of a partition may keep beyond the newest
    /// version the readers were given: 256 MiB. Past it, the oldest are
    /// revoked first. The store in memory counts it exactly as of its last
    /// publish (see [`Version::kept`](crate::Version::kept)), so a view over
    /// rows written again and again keeps only the nodes it alone holds.
    pub view_bytes: u64,
    /// How often the store looks for views past their time when it
    /// publishes nothing: every 10 ms.
    pub view_check: Duration,
    /// The versions that may be held at once, each by any number of views:
    /// 64, at most 4,096.
    pub slots: usize,
}

impl Default for ReaderSettings {
    fn default() -> ReaderSettings {
        ReaderSettings {
            view_hold: Duration::from_secs(30),
            scan_hold: Duration::from_secs(600),
            export_hold: Duration::from_secs(3_600),
            view_bytes: 256 << 20,
            view_check: Duration::from_millis(10),
            slots: 64,
        }
    }
}

/// The most slots a reader may have.
const MAX_SLOTS: usize = 4_096;

fn nanos(duration: Duration) -> Nanos {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

// ---- The word of a hold.

/// One call in flight. The calls take the low 16 bits.
const CALL: u64 = 1;
const CALLS: u64 = (1 << 16) - 1;
/// One view that names the hold. The views take the next 32 bits.
const VIEW: u64 = 1 << 16;
const VIEWS: u64 = ((1 << 32) - 1) << 16;
/// The hold is revoked: no call may enter, and no view may be taken of it.
const MARK: u64 = 1 << 48;
/// The version has been handed back.
const GONE: u64 = 1 << 49;
/// The slot keeps a hold.
const LIVE: u64 = 1 << 50;
/// A reader is setting the slot up for a new hold.
const CLAIM: u64 = 1 << 51;
/// Why the hold was revoked, set with the mark in one step.
const REASON_SHIFT: u32 = 52;
const REASONS: u64 = 3 << REASON_SHIFT;
/// The hold is no longer the one for new views: the store has published
/// past its version, or it is past half its time. Its last view retires
/// it. A hold without the bit is kept when its last view goes, for the
/// next view of the same version.
const STALE: u64 = 1 << 54;
/// The hold's run files are backed by hard links under `export_bytes` rather
/// than counted against the device's `view_pool_bytes`.
const EXPORTED: u64 = 1 << 55;

fn calls(word: u64) -> u64 {
    word & CALLS
}

fn views(word: u64) -> u64 {
    (word & VIEWS) >> 16
}

/// The bits of `current` that name a slot; the rest name a generation.
const SLOT_BITS: u32 = 12;
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;

/// What a hold keeps a version for, which sets how long it may be kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Fresh = 0,
    Checkpoint = 1,
    Export = 2,
}

const REASON_TIME: u64 = 0;
const REASON_BUDGET: u64 = 1;
const REASON_CLOSED: u64 = 2;

fn reason(word: u64) -> ExpiredReason {
    match (word & REASONS) >> REASON_SHIFT {
        REASON_TIME => ExpiredReason::Time,
        REASON_BUDGET => ExpiredReason::Budget,
        _ => ExpiredReason::Closed,
    }
}

/// A version, as the store shares it.
type Version = std::sync::Arc<dyn Snapshot>;

/// One slot of a reader, and the hold it keeps.
///
/// Every field but the word and the version is written only while the slot
/// is claimed, before the word says it is live, and read only by a thread
/// that has seen it live, so plain loads of them see what was written.
struct Hold {
    word: AtomicU64,
    version: RwLock<Option<Version>>,
    /// The publish this hold keeps the version of.
    generation: AtomicU64,
    kind: AtomicU8,
    position: AtomicU64,
    opened: AtomicU64,
    deadline: AtomicU64,
    /// The versions this slot has handed back, over all its holds.
    handed: AtomicU64,
    /// Times the lock under the version was found taken when the word said
    /// it was free: never, which the models prove.
    stalls: AtomicU64,
    #[cfg(not(all(test, loom)))]
    has_export: std::sync::atomic::AtomicBool,
    #[cfg(not(all(test, loom)))]
    export_lease: std::sync::Mutex<Option<ExportLease>>,
    has_pins: AtomicBool,
    pinned_files: Mutex<Option<Version>>,
}

impl Hold {
    fn new() -> Hold {
        Hold {
            word: AtomicU64::new(0),
            version: RwLock::new(None),
            generation: AtomicU64::new(0),
            kind: AtomicU8::new(0),
            position: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            deadline: AtomicU64::new(0),
            handed: AtomicU64::new(0),
            stalls: AtomicU64::new(0),
            #[cfg(not(all(test, loom)))]
            has_export: std::sync::atomic::AtomicBool::new(false),
            #[cfg(not(all(test, loom)))]
            export_lease: std::sync::Mutex::new(None),
            has_pins: AtomicBool::new(false),
            pinned_files: Mutex::new(None),
        }
    }

    /// Sets a claimed slot up to keep `published` for a view, which the
    /// caller is given.
    fn set_up(
        &self,
        published: &Published,
        kind: Kind,
        opened: Nanos,
        deadline: Nanos,
        extra: u64,
    ) {
        self.generation
            .store(published.generation, Ordering::Relaxed);
        self.kind.store(kind as u8, Ordering::Relaxed);
        self.position.store(published.position.0, Ordering::Relaxed);
        self.opened.store(opened, Ordering::Relaxed);
        self.deadline.store(deadline, Ordering::Relaxed);
        if extra & EXPORTED == 0 && !published.version.run_files().is_empty() {
            *self
                .pinned_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(published.version.clone());
            self.has_pins.store(true, Ordering::Release);
        }
        self.write_version(Some(published.version.clone()));
        self.word.store(LIVE | VIEW | extra, Ordering::Release);
    }

    /// Writes the version. The word has shown that no call is in flight and
    /// that none can enter, so the lock is free; were it ever not, this
    /// waits for it rather than fail, and counts a stall.
    fn write_version(&self, version: Option<Version>) -> Option<Version> {
        let mut slot = match self.version.try_write() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.stalls.fetch_add(1, Ordering::Relaxed);
                self.version.write().unwrap_or_else(PoisonError::into_inner)
            }
        };
        std::mem::replace(&mut *slot, version)
    }

    /// Adds a view to a live hold that is not revoked, for a reader that
    /// holds no view of it yet.
    fn add_view(&self) -> bool {
        let mut word = self.word.load(Ordering::Relaxed);
        loop {
            if word & LIVE == 0 || word & MARK != 0 {
                return false;
            }
            match self.word.compare_exchange_weak(
                word,
                word + VIEW,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => word = now,
            }
        }
    }

    /// Adds a view for a clone of a view the caller holds.
    fn clone_view(&self) {
        let before = self.word.fetch_add(VIEW, Ordering::Relaxed);
        if views(before) >= VIEWS >> 16 {
            // Four billion views of one hold: the count would run into the
            // mark. As `Arc` does on the same overflow, stop.
            std::process::abort();
        }
    }

    /// Takes one view away. The last view of a stale hold that is not
    /// revoked retires it; the last view of a hold that is neither keeps it,
    /// idle, for the next view of its version; and the last view of a
    /// revoked hold frees the slot once its version is back.
    fn drop_view(&self) {
        let mut word = self.word.load(Ordering::Relaxed);
        let before = loop {
            let mut next = word - VIEW;
            if views(word) == 1 && word & MARK == 0 && word & STALE != 0 {
                next |= MARK;
            }
            match self
                .word
                .compare_exchange_weak(word, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break word,
                Err(now) => word = now,
            }
        };
        if views(before) != 1 {
            return;
        }
        if before & MARK == 0 {
            if before & STALE == 0 {
                // Kept, idle: the store marks it stale when it publishes
                // past its version, and the reader that then pins it to
                // look retires it as it lets go.
                return;
            }
            // This view set the mark, and was the last. No call is in
            // flight, since a call is made through a view; were one, it
            // would hand the version back as it left.
            if calls(before) == 0 {
                self.hand_back();
            }
        } else if before & GONE != 0 {
            self.free();
        }
        // Otherwise the version is being handed back, by a call that is
        // leaving or by the revoker, and whoever hands it back frees the
        // slot.
    }

    /// Enters a call: one more in flight, unless the mark is set.
    fn enter(&self) -> Entry {
        let mut word = self.word.load(Ordering::Relaxed);
        loop {
            if word & MARK != 0 {
                return Entry::Revoked;
            }
            if calls(word) == CALLS {
                return Entry::Full;
            }
            match self.word.compare_exchange_weak(
                word,
                word + CALL,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Entry::In,
                Err(now) => word = now,
            }
        }
    }

    /// Leaves a call; the last call to leave a revoked hold hands its
    /// version back.
    fn exit(&self) {
        let before = self.word.fetch_sub(CALL, Ordering::AcqRel);
        if before & MARK != 0 && calls(before) == 1 {
            self.hand_back();
        }
    }

    /// Sets the mark, and why, on a live hold that is not revoked yet, failing
    /// if any bit in `forbid` is already set on `word`. With no call in flight
    /// the revoker hands the version back itself; otherwise the last call to
    /// leave does. Never waits.
    fn revoke_masked(&self, why: u64, forbid: u64) -> bool {
        let mut word = self.word.load(Ordering::Relaxed);
        loop {
            if word & LIVE == 0 || word & MARK != 0 || word & forbid != 0 {
                return false;
            }
            match self.word.compare_exchange_weak(
                word,
                word | MARK | (why << REASON_SHIFT),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(now) => word = now,
            }
        }
        if calls(word) == 0 {
            self.hand_back();
        }
        true
    }

    /// Hands the version back, once for each hold: the slot's reference is
    /// let go, so the version's memory goes back to the store unless the
    /// store or another hold still keeps it.
    ///
    /// When the hold carries an export lease, dropping the last lease on a
    /// file unlinks and syncs `exports/` synchronously; keep export expiry
    /// housekeeping off the partition command thread.
    fn hand_back(&self) {
        let version = self.write_version(None);
        self.handed.fetch_add(1, Ordering::Relaxed);
        drop(version);
        if self.has_pins.swap(false, Ordering::AcqRel) {
            let pinned = self
                .pinned_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(pinned);
        }
        #[cfg(not(all(test, loom)))]
        if self
            .has_export
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            let lease = self
                .export_lease
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(lease);
        }
        let before = self.word.fetch_or(GONE, Ordering::AcqRel);
        if views(before) == 0 {
            self.free();
        }
    }

    /// Frees the slot for a new hold: no view names it and its version is
    /// back.
    fn free(&self) {
        self.word.store(0, Ordering::Release);
    }
}

/// What a call meets at the word of its hold.
enum Entry {
    /// It is in flight.
    In,
    /// The hold is revoked: the call reads nothing.
    Revoked,
    /// As many calls as the word can count are in flight.
    Full,
}

/// A view of `hold`, for a caller that has just added one to it.
fn view_of(hold: &Arc<Hold>) -> View {
    View {
        hold: hold.clone(),
        position: Lsn(hold.position.load(Ordering::Relaxed)),
        deadline: hold.deadline.load(Ordering::Relaxed),
    }
}

/// A version the store has published, and what the readers note of it.
#[derive(Clone)]
struct Published {
    generation: u64,
    version: Version,
    position: Lsn,
}

/// What the store and its readers share.
struct Shared {
    clock: std::sync::Arc<dyn Clock>,
    view_hold: Nanos,
    scan_hold: Nanos,
    export_hold: Nanos,
    view_bytes: u64,
    view_check: Nanos,
    holds: Box<[Arc<Hold>]>,
    /// The newest version and the newest checkpoint's, which the standby
    /// sets with a try and a reader copies out when it needs a new hold.
    newest: Mutex<Option<Published>>,
    checkpoint: Mutex<Option<Published>>,
    /// The generation in `newest` and in `checkpoint`, 0 before the first.
    newest_generation: AtomicU64,
    checkpoint_generation: AtomicU64,
    /// Generations are counted across both, from 1.
    generations: AtomicU64,
    /// What the oldest hold kept beyond the newest version, as the last look
    /// at the slots found it.
    held: AtomicU64,
    /// For each kind, the generation and the slot of the hold that keeps
    /// the newest version of that kind for views.
    current: [AtomicU64; 3],
    /// Held while a new hold is made, so that one is made for a version.
    making: Mutex<()>,
    /// Where the search for a free slot starts.
    hint: AtomicU64,
    /// Set while one thread looks at the slots; another does not wait.
    scanning: AtomicBool,
    /// Set by a publish, cleared by the scan that follows it.
    dirty: AtomicBool,
    last_scan: AtomicU64,
    closed: AtomicBool,
    /// The position of the newest version, 0 before the first.
    newest_position: AtomicU64,
    /// The readers waiting for a position, the room they wait in, and the
    /// thread that publishes, which a reader that starts to wait wakes. In
    /// the models the room and its condition are loom's, so that a wake
    /// that is lost shows as a reader that waits for good.
    waiting: AtomicU64,
    room: Mutex<()>,
    moved: Condvar,
    publisher: std::sync::OnceLock<std::thread::Thread>,
    scans: AtomicU64,
    revoked_time: AtomicU64,
    revoked_budget: AtomicU64,
    views_made_exports: AtomicU64,
    refused_full: AtomicU64,
    made: AtomicU64,
    #[cfg(not(all(test, loom)))]
    export_gate: std::sync::Mutex<Option<std::sync::Arc<dyn pool::ExportGate>>>,
}

impl Shared {
    fn hold_time(&self, kind: Kind) -> Nanos {
        match kind {
            Kind::Fresh => self.view_hold,
            Kind::Checkpoint => self.scan_hold,
            Kind::Export => self.export_hold,
        }
    }

    fn generation(&self, kind: Kind) -> &AtomicU64 {
        match kind {
            Kind::Fresh => &self.newest_generation,
            Kind::Checkpoint | Kind::Export => &self.checkpoint_generation,
        }
    }

    fn cell(&self, kind: Kind) -> &Mutex<Option<Published>> {
        match kind {
            Kind::Fresh => &self.newest,
            Kind::Checkpoint | Kind::Export => &self.checkpoint,
        }
    }

    /// Wakes every reader waiting for a position.
    fn wake(&self) {
        let _room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
        self.moved.notify_all();
    }

    /// Waits until the newest version's position is `at` or later, the
    /// store closes, or `timeout` has passed.
    fn wait_for(&self, at: Lsn, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        let deadline = Instant::now().checked_add(timeout);
        let mut room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
        // Counted before the position is looked at, and the store looks at
        // the count after it moves the position, each across a fence of one
        // total order: either this sees the position, or the store sees the
        // count and takes the room, which this holds until it waits. The
        // fences, not accesses marked sequentially consistent, are what
        // loom checks the order of.
        self.waiting.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        if let Some(publisher) = self.publisher.get() {
            publisher.unpark();
        }
        while self.newest_position.load(Ordering::Acquire) < at.0
            && !self.closed.load(Ordering::SeqCst)
        {
            let left = deadline.map_or(Duration::from_secs(3_600), |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                break;
            }
            room = self
                .moved
                .wait_timeout(room, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        self.waiting.fetch_sub(1, Ordering::Relaxed);
    }

    /// Revokes `hold` if `due` says so, asked once of the hold as it looks,
    /// and once more after a view added to it keeps its slot from being
    /// freed and taken again. Only a hold that looks due is touched, so the
    /// scan writes nothing to the holds it passes. Returns whether this
    /// revoked it.
    fn revoke_if(&self, hold: &Arc<Hold>, why: u64, due: impl Fn(&Hold) -> bool) -> bool {
        self.revoke_if_masked(hold, why, 0, due)
    }

    fn revoke_if_masked(
        &self,
        hold: &Arc<Hold>,
        why: u64,
        forbid: u64,
        due: impl Fn(&Hold) -> bool,
    ) -> bool {
        let word = hold.word.load(Ordering::Acquire);
        if word & LIVE == 0 || word & MARK != 0 || word & forbid != 0 || !due(hold) {
            return false;
        }
        if !hold.add_view() {
            return false;
        }
        let pinned = view_of(hold);
        let revoked = due(hold) && hold.revoke_masked(why, forbid);
        drop(pinned);
        revoked
    }

    /// Pins the hold `current` names for `kind` with a view, and marks it
    /// stale if it keeps a version older than generation `newest`. The
    /// caller lets the pin go with [`Hold::drop_view`] once it holds no
    /// lock: if no other view names the hold, that retires it.
    fn pin_stale(&self, kind: Kind, newest: u64) -> Option<&Hold> {
        let named = self.current[kind as usize].load(Ordering::Acquire);
        if named == 0 {
            return None;
        }
        let hold = &self.holds[(named & SLOT_MASK) as usize];
        if !hold.add_view() {
            return None;
        }
        // The slot may have been freed and taken again since `current` was
        // read; the view keeps it now, and only a hold of this kind, of an
        // older version, is marked.
        if hold.generation.load(Ordering::Relaxed) < newest
            && hold.kind.load(Ordering::Relaxed) == kind as u8
        {
            hold.word.fetch_or(STALE, Ordering::Relaxed);
        }
        Some(&**hold)
    }

    /// Retires every hold that no view names, for a reader that found every
    /// slot taken. Returns whether there was one.
    fn retire_idle(&self) -> bool {
        let mut any = false;
        for hold in self.holds.iter() {
            let word = hold.word.load(Ordering::Relaxed);
            if word & LIVE == 0 || word & MARK != 0 || views(word) != 0 {
                continue;
            }
            if hold.add_view() {
                hold.word.fetch_or(STALE, Ordering::Relaxed);
                hold.drop_view();
                any = true;
            }
        }
        any
    }
}

#[cfg(not(all(test, loom)))]
pub(crate) struct LivePooledHold {
    pub(crate) slot: usize,
    pub(crate) generation: u64,
    pub(crate) opened: Nanos,
    pub(crate) position: u64,
    pub(crate) files: Vec<(FileId, u64)>,
}

#[cfg(not(all(test, loom)))]
impl Shared {
    fn has_export_gate(&self) -> bool {
        self.export_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn export_gate(&self) -> Option<std::sync::Arc<dyn pool::ExportGate>> {
        self.export_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn live_pooled_holds(&self) -> Vec<LivePooledHold> {
        let mut out = Vec::new();
        for (slot, hold) in self.holds.iter().enumerate() {
            let word = hold.word.load(Ordering::Acquire);
            if word & LIVE == 0 || word & MARK != 0 || word & EXPORTED != 0 {
                continue;
            }
            if !hold.add_view() {
                continue;
            }
            let _pin = view_of(hold);
            if !matches!(hold.enter(), Entry::In) {
                continue;
            }
            let _leave = Leave(hold);
            if hold.word.load(Ordering::Acquire) & EXPORTED != 0 {
                continue;
            }
            let files = {
                let guard = hold.version.read().unwrap_or_else(PoisonError::into_inner);
                let Some(version) = guard.as_deref() else {
                    continue;
                };
                version.run_files().to_vec()
            };
            out.push(LivePooledHold {
                slot,
                generation: hold.generation.load(Ordering::Relaxed),
                opened: hold.opened.load(Ordering::Relaxed),
                position: hold.position.load(Ordering::Relaxed),
                files,
            });
        }
        out
    }

    pub(crate) fn force_housekeep_time(&self, now: Nanos) {
        for hold in self.holds.iter() {
            if self.revoke_if(hold, REASON_TIME, |h| {
                now >= h.deadline.load(Ordering::Relaxed)
            }) {
                self.revoked_time.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn promote_slot_to_export(
        &self,
        slot: usize,
        generation: u64,
        lease: ExportLease,
    ) -> Result<(), Option<ExportLease>> {
        let Some(hold) = self.holds.get(slot) else {
            return Err(Some(lease));
        };
        if !hold.add_view() {
            return Err(Some(lease));
        }
        let mut slot_lease = hold
            .export_lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let word = hold.word.load(Ordering::Acquire);
        if hold.generation.load(Ordering::Relaxed) != generation
            || word & LIVE == 0
            || word & MARK != 0
            || word & EXPORTED != 0
        {
            drop(slot_lease);
            hold.drop_view();
            return Err(Some(lease));
        }
        *slot_lease = Some(lease);
        hold.has_export
            .store(true, std::sync::atomic::Ordering::Release);
        let mut cur = word;
        let promoted = loop {
            if cur & LIVE == 0 || cur & MARK != 0 || cur & EXPORTED != 0 {
                break false;
            }
            match hold.word.compare_exchange_weak(
                cur,
                cur | EXPORTED | STALE,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break true,
                Err(now) => cur = now,
            }
        };
        if !promoted {
            let back = slot_lease.take();
            hold.has_export
                .store(false, std::sync::atomic::Ordering::Release);
            drop(slot_lease);
            hold.drop_view();
            return Err(back);
        }
        let kind_idx = hold.kind.load(Ordering::Relaxed) as usize;
        drop(slot_lease);
        if hold.has_pins.swap(false, Ordering::AcqRel) {
            let pinned = hold
                .pinned_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(pinned);
        }
        if let Some(current) = self.current.get(kind_idx) {
            let named = (generation << SLOT_BITS) | slot as u64;
            let _ = current.compare_exchange(named, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
        self.views_made_exports.fetch_add(1, Ordering::Relaxed);
        hold.drop_view();
        Ok(())
    }

    pub(crate) fn revoke_slot_for_budget(&self, slot: usize, generation: u64) -> bool {
        let Some(hold) = self.holds.get(slot) else {
            return false;
        };
        let revoked = self.revoke_if_masked(hold, REASON_BUDGET, EXPORTED, |h| {
            h.generation.load(Ordering::Relaxed) == generation
        });
        if revoked {
            self.revoked_budget.fetch_add(1, Ordering::Relaxed);
        }
        revoked
    }

    pub(crate) fn revoked_budget_count(&self) -> u64 {
        self.revoked_budget.load(Ordering::Relaxed)
    }
}

impl Shared {
    /// Collects every [`FileId`] referenced by a non-exported hold whose
    /// version has not yet been handed back (`LIVE != 0 && GONE == 0`),
    /// including revoked holds (`MARK != 0`) that still have reader calls in
    /// flight. Never touches `hold.version`, preserving `stalls == 0`.
    pub(crate) fn pinned_pooled_files(&self, out: &mut std::collections::BTreeSet<FileId>) {
        for hold in self.holds.iter() {
            let word = hold.word.load(Ordering::Acquire);
            if word & LIVE == 0 || word & GONE != 0 || word & EXPORTED != 0 {
                continue;
            }
            if !hold.has_pins.load(Ordering::Acquire) {
                continue;
            }
            let guard = hold
                .pinned_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(version) = guard.as_deref() {
                for &(id, _) in version.run_files() {
                    out.insert(id);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn pinned_pooled_bytes(&self) -> u64 {
        let mut seen = std::collections::BTreeMap::new();
        for hold in self.holds.iter() {
            let word = hold.word.load(Ordering::Acquire);
            if word & LIVE == 0 || word & GONE != 0 || word & EXPORTED != 0 {
                continue;
            }
            if !hold.has_pins.load(Ordering::Acquire) {
                continue;
            }
            let guard = hold
                .pinned_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(version) = guard.as_deref() {
                for &(id, bytes) in version.run_files() {
                    seen.entry(id).or_insert(bytes);
                }
            }
        }
        seen.values().copied().fold(0u64, u64::saturating_add)
    }
}

// ---- The store's side.

/// The readers of one partition's store, as the store sees them.
///
/// The store makes one when it starts, publishes each version into it, and
/// calls [`Readers::housekeep`] at each of its turns. Dropping it revokes
/// every view, which are then told [`ExpiredReason::Closed`].
pub struct Readers {
    shared: Arc<Shared>,
}

impl Readers {
    /// Readers with these settings, reading time from `clock` when they
    /// take a new hold.
    pub fn new(settings: ReaderSettings, clock: std::sync::Arc<dyn Clock>) -> Readers {
        let slots = settings.slots.clamp(1, MAX_SLOTS);
        Readers {
            shared: Arc::new(Shared {
                clock,
                view_hold: nanos(settings.view_hold),
                scan_hold: nanos(settings.scan_hold),
                export_hold: nanos(settings.export_hold),
                view_bytes: settings.view_bytes,
                view_check: nanos(settings.view_check),
                holds: (0..slots).map(|_| Arc::new(Hold::new())).collect(),
                newest: Mutex::new(None),
                checkpoint: Mutex::new(None),
                newest_generation: AtomicU64::new(0),
                checkpoint_generation: AtomicU64::new(0),
                generations: AtomicU64::new(0),
                held: AtomicU64::new(0),
                current: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
                making: Mutex::new(()),
                hint: AtomicU64::new(0),
                scanning: AtomicBool::new(false),
                dirty: AtomicBool::new(false),
                last_scan: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                newest_position: AtomicU64::new(0),
                waiting: AtomicU64::new(0),
                room: Mutex::new(()),
                moved: Condvar::new(),
                publisher: std::sync::OnceLock::new(),
                scans: AtomicU64::new(0),
                revoked_time: AtomicU64::new(0),
                revoked_budget: AtomicU64::new(0),
                views_made_exports: AtomicU64::new(0),
                refused_full: AtomicU64::new(0),
                made: AtomicU64::new(0),
                #[cfg(not(all(test, loom)))]
                export_gate: std::sync::Mutex::new(None),
            }),
        }
    }

    /// A reader, for any number of threads.
    pub fn reader(&self) -> Reader {
        Reader {
            shared: self.shared.clone(),
        }
    }

    /// Publishes the newest version, then looks at the slots. Never waits:
    /// while a reader copies the version out, the version is given back,
    /// to be published at the store's next step.
    pub fn publish(&self, version: Version, now: Nanos) -> Result<(), Version> {
        self.put(Kind::Fresh, version, now)
    }

    /// Publishes the version of the newest checkpoint, which checkpoint
    /// views and exports read. As [`Readers::publish`], it never waits.
    pub fn publish_checkpoint(&self, version: Version, now: Nanos) -> Result<(), Version> {
        self.put(Kind::Checkpoint, version, now)
    }

    fn put(&self, kind: Kind, version: Version, now: Nanos) -> Result<(), Version> {
        let s = &*self.shared;
        let mut cell = match s.cell(kind).try_lock() {
            Ok(cell) => cell,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(version),
        };
        let generation = s.generations.fetch_add(1, Ordering::Relaxed) + 1;
        let position = version.position();
        let published = Published {
            generation,
            position,
            version,
        };
        let old = cell.replace(published);
        s.generation(kind).store(generation, Ordering::Release);
        if kind == Kind::Fresh {
            s.newest_position.store(position.0, Ordering::Release);
        }
        // The holds new views were given are stale now. Each is pinned and
        // marked under the lock, so that a reader making a hold of the old
        // version either named it before, and it is marked here, or looks
        // at the cell after, and marks its own; each is let go after the
        // lock, and a hold no view names is retired then.
        let pinned = match kind {
            Kind::Fresh => [s.pin_stale(Kind::Fresh, generation), None],
            Kind::Checkpoint | Kind::Export => [
                s.pin_stale(Kind::Checkpoint, generation),
                s.pin_stale(Kind::Export, generation),
            ],
        };
        drop(cell);
        drop(old);
        for hold in pinned.into_iter().flatten() {
            hold.drop_view();
        }
        if kind == Kind::Fresh {
            // Pairs with the waiting reader's fence (see `wait_for`). A store
            // marked sequentially consistent cost the same full barrier.
            fence(Ordering::SeqCst);
            if s.waiting.load(Ordering::Relaxed) > 0 {
                s.wake();
            }
        }
        s.dirty.store(true, Ordering::Relaxed);
        self.housekeep(now);
        Ok(())
    }

    /// The store's housekeeping step, at each of its turns. It looks at the
    /// slots only after a publish, and otherwise at most once every
    /// `view_check`. It revokes the holds kept past their time, then the
    /// oldest while together they keep more than `view_bytes` beyond the
    /// newest version, as that version counts it. It never waits for a
    /// reader: another thread that is already looking makes it return at
    /// once, and a reader copying the newest version out puts the budget
    /// off to the next turn. Returns the holds it revoked.
    pub fn housekeep(&self, now: Nanos) -> usize {
        let s = &*self.shared;
        if !s.dirty.load(Ordering::Relaxed)
            && now
                < s.last_scan
                    .load(Ordering::Relaxed)
                    .saturating_add(s.view_check)
        {
            return 0;
        }
        if s.scanning.swap(true, Ordering::Acquire) {
            return 0;
        }
        s.dirty.store(false, Ordering::Relaxed);
        s.last_scan.store(now, Ordering::Relaxed);
        s.scans.fetch_add(1, Ordering::Relaxed);
        // A hold past half its time is no longer given to new views, which
        // get a hold of their own: a view taken late in a hold's time would
        // otherwise be revoked soon after it was taken.
        for kind in [Kind::Fresh, Kind::Checkpoint, Kind::Export] {
            let current = &s.current[kind as usize];
            let named = current.load(Ordering::Acquire);
            if named == 0 {
                continue;
            }
            let hold = &s.holds[(named & SLOT_MASK) as usize];
            let left = hold.deadline.load(Ordering::Relaxed).saturating_sub(now);
            if left < s.hold_time(kind) / 2 {
                // Clearing only sends the next view to the slow path; if
                // another hold is named by now, it stays. The hold, pinned
                // first, is marked stale if it is still the one named, and
                // retired as the pin goes if no view names it.
                let pinned = hold.add_view();
                if current
                    .compare_exchange(named, 0, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                    && pinned
                    && hold.generation.load(Ordering::Relaxed) == named >> SLOT_BITS
                    && hold.kind.load(Ordering::Relaxed) == kind as u8
                {
                    hold.word.fetch_or(STALE, Ordering::Relaxed);
                }
                if pinned {
                    hold.drop_view();
                }
            }
        }
        let mut revoked = 0;
        for hold in s.holds.iter() {
            if s.revoke_if(hold, REASON_TIME, |hold| {
                now >= hold.deadline.load(Ordering::Relaxed)
            }) {
                s.revoked_time.fetch_add(1, Ordering::Relaxed);
                revoked += 1;
            }
        }
        revoked += self.over_budget();
        s.scanning.store(false, Ordering::Release);
        revoked
    }

    /// Revokes the oldest holds while what the oldest keeps beyond the
    /// newest version, as that version counts it, is more than the budget.
    /// Returns how many it revoked.
    fn over_budget(&self) -> usize {
        let s = &*self.shared;
        // The newest version, or the newest checkpoint's before any, copied
        // out under its lock if no reader is copying it: if one is, the next
        // turn looks again.
        let mut newest = None;
        for kind in [Kind::Fresh, Kind::Checkpoint] {
            let cell = match s.cell(kind).try_lock() {
                Ok(cell) => cell,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    s.dirty.store(true, Ordering::Relaxed);
                    return 0;
                }
            };
            newest = cell.as_ref().map(|published| published.version.clone());
            if newest.is_some() {
                break;
            }
        }
        let Some(newest) = newest else {
            return 0;
        };
        let kept = |hold: &Hold| newest.kept(Lsn(hold.position.load(Ordering::Relaxed)));
        let over = |hold: &Hold| kept(hold) > s.view_bytes;
        let mut revoked = 0;
        let mut held = 0;
        while let Some(oldest) = s
            .holds
            .iter()
            .filter(|hold| {
                let word = hold.word.load(Ordering::Acquire);
                word & LIVE != 0 && word & MARK == 0 && word & EXPORTED == 0
            })
            .min_by_key(|hold| hold.position.load(Ordering::Relaxed))
        {
            held = kept(oldest);
            if held <= s.view_bytes {
                break;
            }
            if s.revoke_if_masked(oldest, REASON_BUDGET, EXPORTED, over) {
                s.revoked_budget.fetch_add(1, Ordering::Relaxed);
                revoked += 1;
            }
            held = 0;
        }
        s.held.store(held, Ordering::Relaxed);
        revoked
    }

    /// Whether a reader waits for a position the store has not published:
    /// the store publishes sooner while one does.
    pub fn waiting(&self) -> bool {
        self.shared.waiting.load(Ordering::Relaxed) > 0
    }

    /// Names the thread that publishes. A reader that starts to wait for a
    /// position wakes it, so that it publishes sooner. Only the first thread
    /// named is kept.
    pub fn set_publisher(&self, thread: std::thread::Thread) {
        let _ = self.shared.publisher.set(thread);
    }

    /// How long until the housekeeping step should look at the slots again
    /// though nothing is published: what is left of `view_check` since it
    /// last looked, while a view names a hold that is not revoked; else,
    /// while a hold no view names lives, until the first passes half its
    /// time, when it is let go. `None` while no hold lives: the store may
    /// then sleep until it next publishes. It looks at every slot, so the
    /// store asks it before it sleeps, not at each turn.
    ///
    /// A view taken of a hold no view named, while the store sleeps, has
    /// its deadline past that hold's half time, so the store wakes before
    /// the view's time is up.
    pub fn next_check(&self) -> Option<Duration> {
        let s = &*self.shared;
        let checked = s
            .last_scan
            .load(Ordering::Relaxed)
            .saturating_add(s.view_check);
        let mut due: Option<Nanos> = None;
        for hold in s.holds.iter() {
            let word = hold.word.load(Ordering::Acquire);
            if word & LIVE == 0 || word & MARK != 0 {
                continue;
            }
            let at = if views(word) == 0 {
                let kind = match hold.kind.load(Ordering::Relaxed) {
                    0 => Kind::Fresh,
                    1 => Kind::Checkpoint,
                    _ => Kind::Export,
                };
                let half = s.hold_time(kind) / 2;
                hold.deadline
                    .load(Ordering::Relaxed)
                    .saturating_sub(half)
                    .max(checked)
            } else {
                checked
            };
            due = Some(due.map_or(at, |due| due.min(at)));
        }
        due.map(|due| Duration::from_nanos(due.saturating_sub(s.clock.now())))
    }

    /// Revokes every view and lets go of the store's versions. Every later
    /// call and every later view is told [`ExpiredReason::Closed`], and a
    /// reader waiting for a position is woken.
    pub fn close(&self) {
        let s = &*self.shared;
        s.closed.store(true, Ordering::SeqCst);
        // A reader making a hold finishes first, so that none is made
        // after the slots have been looked at.
        let making = s.making.lock().unwrap_or_else(PoisonError::into_inner);
        for hold in s.holds.iter() {
            s.revoke_if(hold, REASON_CLOSED, |_| true);
        }
        drop(making);
        let newest = s
            .newest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let checkpoint = s
            .checkpoint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(newest);
        drop(checkpoint);
        s.wake();
    }

    /// The readers' counters, read at once.
    pub fn stats(&self) -> ReaderStats {
        self.reader().stats()
    }

    /// Collects every [`FileId`] currently pinned by a live non-exported hold.
    #[cfg(test)]
    pub(crate) fn pinned_file_ids(&self, out: &mut std::collections::BTreeSet<FileId>) {
        self.shared.pinned_pooled_files(out);
    }

    /// Total distinct run-file bytes pinned by live non-exported holds.
    #[cfg(test)]
    pub(crate) fn pin_bytes(&self) -> u64 {
        self.shared.pinned_pooled_bytes()
    }

    #[cfg(not(all(test, loom)))]
    fn attach_export_gate(&self, gate: std::sync::Arc<dyn pool::ExportGate>) {
        *self
            .shared
            .export_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    #[cfg(not(all(test, loom)))]
    fn shared_handle(&self) -> Arc<Shared> {
        self.shared.clone()
    }

    #[cfg(not(all(test, loom)))]
    fn view_hold_ns(&self) -> Nanos {
        self.shared.view_hold
    }
}

impl Drop for Readers {
    fn drop(&mut self) {
        self.close();
    }
}

impl fmt::Debug for Readers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Readers")
            .field("stats", &self.stats())
            .finish()
    }
}

/// The readers' counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReaderStats {
    /// Times the store looked at the slots.
    pub scans: u64,
    /// Holds revoked past their time.
    pub revoked_time: u64,
    /// Holds revoked because the views kept too much memory or exceeded the
    /// device view pool budget.
    pub revoked_budget: u64,
    /// Views converted into hard-linked exports when the device view pool
    /// reached its limit.
    pub views_made_exports: u64,
    /// Holds revoked for memory or device view pool budget (matches
    /// `revoked_budget`).
    pub views_revoked_for_budget: u64,
    /// Views refused because every slot held a version.
    pub refused_full: u64,
    /// Holds made. A view of a version a hold keeps, even one that no view
    /// names, is given that hold: holds are made as the version moves, or a
    /// hold passes half its time, not at each view.
    pub made: u64,
    /// Versions handed back.
    pub handed_back: u64,
    /// Holds live now.
    pub holds: u64,
    /// The memory the oldest hold kept beyond the newest version, as the
    /// store counts it, when the store last looked at the slots: at most
    /// `view_bytes` then.
    pub held_bytes: u64,
    /// Times a version's lock was found taken when the word said it was
    /// free. Always zero.
    pub stalls: u64,
}

// ---- The readers' side.

/// A reader of one partition's store, for any number of threads.
///
/// Each view it gives reads one version, at a position the log has
/// committed. For one reader, the positions of the views it gives of the
/// newest version never go back, nor those of the views it gives of the
/// newest checkpoint.
#[derive(Clone)]
pub struct Reader {
    shared: Arc<Shared>,
}

impl Reader {
    /// A view of the newest version. It may be kept until its deadline,
    /// between half of `view_hold` and all of it from now.
    ///
    /// Taking a view while the newest version has not moved copies a
    /// reference to the hold that keeps it; otherwise a new hold takes a
    /// free slot. A hold is kept when its last view goes, until the store
    /// publishes past its version or it passes half its time, so a reader
    /// that takes a view at each step and lets it go makes a hold for each
    /// version, not for each view. It never allocates.
    pub fn view(&self) -> Result<View, ReadError> {
        self.take(Kind::Fresh)
    }

    /// A view of the newest checkpoint, for a long scan: it may be kept until
    /// its deadline, between half of `scan_hold` and all of it from now, or
    /// of `export_hold` as an export.
    pub fn checkpoint_view(&self, export: bool) -> Result<View, ReadError> {
        self.take(if export {
            Kind::Export
        } else {
            Kind::Checkpoint
        })
    }

    /// A view of the newest version once its position is `at` or later: at
    /// once if it is, else as soon as the store publishes one, waiting up to
    /// `timeout` (250 ms is the usual). A screen that follows its own write
    /// waits for the position its command's `Accepted` carried. Past the
    /// timeout it is told [`ReadError::Behind`], with the newest position
    /// published.
    ///
    /// While a reader waits the store publishes sooner. The wait blocks the
    /// calling thread, which is never the partition's.
    pub fn wait(&self, at: Lsn, timeout: Duration) -> Result<View, ReadError> {
        let s = &*self.shared;
        if s.newest_position.load(Ordering::Acquire) < at.0 {
            s.wait_for(at, timeout);
        }
        let view = self.view()?;
        if view.position() < at {
            return Err(ReadError::Behind(Behind {
                reached: view.position(),
            }));
        }
        Ok(view)
    }

    fn take(&self, kind: Kind) -> Result<View, ReadError> {
        let s = &*self.shared;
        #[cfg(not(all(test, loom)))]
        let gated_export = kind == Kind::Export && s.has_export_gate();
        #[cfg(all(test, loom))]
        let gated_export = false;
        if !gated_export {
            let newest = s.generation(kind).load(Ordering::Acquire);
            let current = s.current[kind as usize].load(Ordering::Acquire);
            if newest != 0 && current >> SLOT_BITS == newest {
                let hold = &s.holds[(current & SLOT_MASK) as usize];
                if hold.add_view() {
                    let view = view_of(hold);
                    // The slot may have been freed and kept since `current` was
                    // read, or promoted to an export; the view added keeps it,
                    // so this is checked once.
                    if hold.generation.load(Ordering::Relaxed) == newest
                        && hold.kind.load(Ordering::Relaxed) == kind as u8
                        && hold.word.load(Ordering::Acquire) & EXPORTED == 0
                    {
                        return Ok(view);
                    }
                }
            }
        }
        self.make(kind)
    }

    /// Makes a new hold of the newest version of `kind`, or adds a view to
    /// the one another thread has just made.
    fn make(&self, kind: Kind) -> Result<View, ReadError> {
        let s = &*self.shared;
        let _making = s.making.lock().unwrap_or_else(PoisonError::into_inner);
        let published = s
            .cell(kind)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if s.closed.load(Ordering::SeqCst) {
            return Err(ReadError::Expired(Expired {
                position: published.map_or(Lsn::ZERO, |p| p.position),
                reason: ExpiredReason::Closed,
                last_key: None,
            }));
        }
        let Some(published) = published else {
            return Err(ReadError::Behind(Behind { reached: Lsn::ZERO }));
        };
        #[cfg(not(all(test, loom)))]
        let export_gate = if kind == Kind::Export {
            s.export_gate()
        } else {
            None
        };
        #[cfg(not(all(test, loom)))]
        let gated_export = export_gate.is_some();
        #[cfg(all(test, loom))]
        let gated_export = false;
        let current = &s.current[kind as usize];
        if !gated_export {
            let now_current = current.load(Ordering::Relaxed);
            if now_current >> SLOT_BITS == published.generation {
                let hold = &s.holds[(now_current & SLOT_MASK) as usize];
                if hold.add_view() {
                    let view = view_of(hold);
                    if hold.generation.load(Ordering::Relaxed) == published.generation
                        && hold.kind.load(Ordering::Relaxed) == kind as u8
                        && hold.word.load(Ordering::Acquire) & EXPORTED == 0
                    {
                        return Ok(view);
                    }
                }
            }
        }
        let slots = s.holds.len();
        // Twice at most: the second time after the holds no view names gave
        // their slots up.
        for round in 0..2 {
            let start = s.hint.load(Ordering::Relaxed) as usize % slots;
            for step in 0..slots {
                let index = (start + step) % slots;
                let hold = &s.holds[index];
                if hold
                    .word
                    .compare_exchange(0, CLAIM, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    let opened = s.clock.now();
                    let deadline = opened.saturating_add(s.hold_time(kind));
                    #[cfg(not(all(test, loom)))]
                    if let Some(gate) = &export_gate {
                        let lease = match gate.acquire_explicit(published.version.run_files()) {
                            Ok(lease) => lease,
                            Err(err) => {
                                hold.free();
                                return Err(err);
                            }
                        };
                        *hold
                            .export_lease
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(lease);
                        hold.has_export
                            .store(true, std::sync::atomic::Ordering::Release);
                        hold.set_up(&published, kind, opened, deadline, EXPORTED | STALE);
                        s.hint.store((index + 1) as u64, Ordering::Relaxed);
                        s.made.fetch_add(1, Ordering::Relaxed);
                        return Ok(view_of(hold));
                    }
                    hold.set_up(&published, kind, opened, deadline, 0);
                    s.hint.store((index + 1) as u64, Ordering::Relaxed);
                    current.store(
                        (published.generation << SLOT_BITS) | index as u64,
                        Ordering::Release,
                    );
                    s.made.fetch_add(1, Ordering::Relaxed);
                    // The store may have published past this version since
                    // it was copied out, and looked at `current` before the
                    // hold was named there; under the cell's lock, either it
                    // saw the hold and marked it, or this sees its version.
                    let moved = s
                        .cell(kind)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .as_ref()
                        .is_none_or(|newest| newest.generation != published.generation);
                    if moved {
                        hold.word.fetch_or(STALE, Ordering::Relaxed);
                    }
                    return Ok(view_of(hold));
                }
            }
            if round == 1 || !s.retire_idle() {
                break;
            }
        }
        s.refused_full.fetch_add(1, Ordering::Relaxed);
        Err(ReadError::Overloaded)
    }

    /// The position of the newest version published, or zero before the
    /// first.
    pub fn newest(&self) -> Lsn {
        Lsn(self.shared.newest_position.load(Ordering::Acquire))
    }

    /// The readers' counters, read at once.
    pub fn stats(&self) -> ReaderStats {
        let s = &*self.shared;
        let revoked_budget = s.revoked_budget.load(Ordering::Relaxed);
        let mut stats = ReaderStats {
            scans: s.scans.load(Ordering::Relaxed),
            revoked_time: s.revoked_time.load(Ordering::Relaxed),
            revoked_budget,
            views_made_exports: s.views_made_exports.load(Ordering::Relaxed),
            views_revoked_for_budget: revoked_budget,
            refused_full: s.refused_full.load(Ordering::Relaxed),
            made: s.made.load(Ordering::Relaxed),
            held_bytes: s.held.load(Ordering::Relaxed),
            ..ReaderStats::default()
        };
        for hold in s.holds.iter() {
            stats.handed_back += hold.handed.load(Ordering::Relaxed);
            stats.stalls += hold.stalls.load(Ordering::Relaxed);
            let word = hold.word.load(Ordering::Acquire);
            if word & LIVE != 0 && word & GONE == 0 {
                stats.holds += 1;
            }
        }
        stats
    }
}

impl fmt::Debug for Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("newest", &self.newest())
            .finish()
    }
}

/// One version of the store, held for reading. `Send`, `Sync` and `Clone`:
/// every call, on every clone, reads the same position.
///
/// A view is revoked when it is kept past [`View::deadline`], or earlier,
/// oldest first, when the views of the partition keep more memory than
/// their budget. A call in flight then finishes with whole data, and the
/// next call on any clone is told [`ReadError::Expired`].
pub struct View {
    hold: Arc<Hold>,
    position: Lsn,
    deadline: Nanos,
}

impl View {
    /// The position this view reads: every record up to it, and none
    /// after.
    pub fn position(&self) -> Lsn {
        self.position
    }

    /// The time, on the store's clock, by which the view will have been
    /// revoked at the latest.
    pub fn deadline(&self) -> Nanos {
        self.deadline
    }

    /// Whether this view's run files are backed by hard links under the
    /// partition's `export_bytes` budget (either opened as an explicit export
    /// or converted when the device view pool filled).
    pub fn is_exported(&self) -> bool {
        self.hold.word.load(Ordering::Acquire) & EXPORTED != 0
    }

    /// Copies the value under `key` into `out`. Returns whether there was
    /// one.
    pub fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        self.call(None, |version| version.get(table, key, out))
    }

    /// Fills `lanes` with the counter under `key`. Returns whether there
    /// was one.
    pub fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        self.call(None, |version| version.count(table, key, lanes))
    }

    /// Fills `page` with the records of `range` after `after` (from the
    /// range's start when `None`), until it is full. Returns whether the
    /// range was read to its end; to go on, call again with the page's
    /// [`Page::last_key`] as `after`.
    ///
    /// When the view has been revoked, the error carries `after` as the
    /// stream's last key.
    pub fn scan(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        page.clear();
        self.call(after, |version| version.scan(table, range, after, page))
    }

    /// Keys that cut `range` into `parts` runs of like size, for a query
    /// that reads it in streams.
    pub fn splits(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        self.call(None, |version| version.splits(table, range, parts, out))
    }

    /// About how many records `range` holds, and how many bytes.
    pub fn estimate(&self, table: TableId, range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        self.call(None, |version| version.estimate(table, range))
    }

    /// Enters the hold, reads, and leaves.
    fn call<R>(
        &self,
        after: Option<&[u8]>,
        read: impl FnOnce(&dyn Snapshot) -> Result<R, ReadError>,
    ) -> Result<R, ReadError> {
        match self.hold.enter() {
            Entry::In => {}
            Entry::Revoked => return Err(self.expired(after)),
            Entry::Full => return Err(ReadError::Overloaded),
        }
        // Leaves the call however the read ends, after the lock below is
        // let go.
        let _leave = Leave(&self.hold);
        let version = self
            .hold
            .version
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match version.as_deref() {
            Some(version) => read(version),
            None => Err(self.expired(after)),
        }
    }

    fn expired(&self, after: Option<&[u8]>) -> ReadError {
        ReadError::Expired(Expired {
            position: self.position,
            reason: reason(self.hold.word.load(Ordering::Relaxed)),
            last_key: after.map(<[u8]>::to_vec),
        })
    }
}

/// Leaves a call when dropped.
struct Leave<'a>(&'a Hold);

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        self.0.exit();
    }
}

impl Clone for View {
    fn clone(&self) -> View {
        self.hold.clone_view();
        View {
            hold: self.hold.clone(),
            position: self.position,
            deadline: self.deadline,
        }
    }
}

impl Drop for View {
    fn drop(&mut self) {
        self.hold.drop_view();
    }
}

impl fmt::Debug for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("View")
            .field("position", &self.position)
            .field("deadline", &self.deadline)
            .finish()
    }
}

// ---- The kernel's versions.

/// A version of a partition's tables that the kernel's store published, as
/// its readers read it: what the runtime and the simulator publish to their
/// [`Readers`].
///
/// Reads come from the version as it stands in memory: a record is copied
/// once into the caller's buffer, a counter not at all, and a scan reads
/// the range once a page. `splits` and `estimate` walk the range, since the
/// kernel's versions keep no counts by key. `kept` is the store's own
/// count of what holding an older version costs beyond this one, which the
/// readers' memory budget reads (see the store's own documentation).
pub struct TablesVersion {
    version: std::sync::Arc<dyn StateVersion>,
    kinds: std::sync::Arc<[(TableId, TableKind)]>,
}

impl TablesVersion {
    /// The kinds of the tables an application declares, made once and given
    /// to each of its versions.
    pub fn kinds(tables: &[TableSpec]) -> std::sync::Arc<[(TableId, TableKind)]> {
        tables.iter().map(|spec| (spec.id, spec.kind)).collect()
    }

    /// `version`, whose tables are of `kinds`.
    pub fn new(
        version: std::sync::Arc<dyn StateVersion>,
        kinds: std::sync::Arc<[(TableId, TableKind)]>,
    ) -> TablesVersion {
        TablesVersion { version, kinds }
    }

    /// The kind of `table`, if the application declared it.
    fn kind(&self, table: TableId) -> Result<TableKind, ReadError> {
        self.kinds
            .iter()
            .find(|(id, _)| *id == table)
            .map(|(_, kind)| *kind)
            .ok_or(ReadError::Table(table))
    }

    /// Visits every entry of `range` in key order.
    fn walk(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<(), ReadError> {
        let forward = KeyRange::new(range.start(), range.end());
        if is_empty(&forward) {
            return Ok(());
        }
        self.version
            .range(table, forward, usize::MAX, visit)
            .map(drop)
            .map_err(failed)
    }
}

impl fmt::Debug for TablesVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TablesVersion")
            .field("position", &self.version.position())
            .finish()
    }
}

/// What a reader is told of a read the store could not make.
fn failed(error: StoreError) -> ReadError {
    ReadError::Failed(error.to_string())
}

/// Whether the bounds of `range` leave no key between them.
fn is_empty(range: &KeyRange<'_>) -> bool {
    match (range.start(), range.end()) {
        (Bound::Included(from), Bound::Included(to)) => from > to,
        (
            Bound::Included(from) | Bound::Excluded(from),
            Bound::Included(to) | Bound::Excluded(to),
        ) => from >= to,
        _ => false,
    }
}

/// `range` without the keys up to `after` and `after` itself, in the
/// range's order. A key before the range leaves it whole.
fn past<'a>(range: KeyRange<'a>, after: &'a [u8]) -> KeyRange<'a> {
    let (mut start, mut end) = (range.start(), range.end());
    if range.is_reverse() {
        if let Bound::Unbounded = end {
            end = Bound::Excluded(after);
        } else if let Bound::Included(to) | Bound::Excluded(to) = end
            && after <= to
        {
            end = Bound::Excluded(after);
        }
        KeyRange::new(start, end).rev()
    } else {
        if let Bound::Unbounded = start {
            start = Bound::Excluded(after);
        } else if let Bound::Included(from) | Bound::Excluded(from) = start
            && after >= from
        {
            start = Bound::Excluded(after);
        }
        KeyRange::new(start, end)
    }
}

impl Snapshot for TablesVersion {
    fn position(&self) -> Lsn {
        self.version.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.version.kept(older)
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        if self.kind(table)? != TableKind::Records {
            return Err(ReadError::Table(table));
        }
        out.clear();
        match self.version.get_in_memory(table, key) {
            Ok(Some(value)) => {
                out.extend_from_slice(value);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(NotLoaded) => self.version.get(table, key, out).map_err(failed),
        }
    }

    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        let TableKind::Counters { .. } = self.kind(table)? else {
            return Err(ReadError::Table(table));
        };
        match self.version.get_in_memory(table, key) {
            Ok(Some(bytes)) => {
                counter_lanes(bytes, lanes);
                Ok(true)
            }
            Ok(None) => {
                lanes.fill(0);
                Ok(false)
            }
            Err(NotLoaded) => {
                let mut bytes = Vec::new();
                let found = self.version.get(table, key, &mut bytes).map_err(failed)?;
                counter_lanes(&bytes, lanes);
                Ok(found)
            }
        }
    }

    fn scan(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        self.kind(table)?;
        let range = match after {
            Some(after) => past(range, after),
            None => range,
        };
        if is_empty(&range) {
            return Ok(true);
        }
        // The version's range cannot be stopped once it runs, so it is asked
        // for no more records than the page has room for; past the page's
        // bytes the rest are passed over, and the range is not at its end.
        let room = page.max_records.saturating_sub(page.len());
        let mut full = false;
        let done = self
            .version
            .range(table, range, room, &mut |key, value| {
                if !full && !page.push(key, value) {
                    full = true;
                }
            })
            .map_err(failed)?;
        Ok(done && !full)
    }

    fn splits(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        self.kind(table)?;
        out.clear();
        let parts = parts.max(1) as u128;
        let mut rows: u128 = 0;
        self.walk(table, range, &mut |_, _| rows += 1)?;
        // The first key of each part after the first: the key at index
        // `part * rows / parts`, once for each index.
        let mut part: u128 = 1;
        let mut index: u128 = 0;
        self.walk(table, range, &mut |key, _| {
            if part < parts && part * rows / parts == index {
                if index > 0 {
                    out.push(key.to_vec());
                }
                while part < parts && part * rows / parts <= index {
                    part += 1;
                }
            }
            index += 1;
        })
    }

    fn estimate(&self, table: TableId, range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        self.kind(table)?;
        let mut estimate = Estimate::default();
        self.walk(table, range, &mut |key, value| {
            estimate.rows += 1;
            estimate.bytes += (key.len() + value.len()) as u64;
        })?;
        Ok(estimate)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn a_page_keeps_records_in_order_within_its_limits() {
        let mut page = Page::new(3, 10);
        assert!(page.is_empty());
        assert_eq!(page.last_key(), None);
        assert!(page.push(b"a", b"1"));
        assert!(page.push(b"bb", b"22"));
        assert!(!page.push(b"ccc", b"333"), "past its bytes");
        assert!(page.push(b"c", b"3"));
        assert!(!page.push(b"d", b"4"), "past its records");
        assert_eq!(page.len(), 3);
        let records: Vec<_> = page.iter().collect();
        assert_eq!(
            records,
            [
                (&b"a"[..], &b"1"[..]),
                (&b"bb"[..], &b"22"[..]),
                (&b"c"[..], &b"3"[..])
            ]
        );
        assert_eq!(page.last_key(), Some(&b"c"[..]));
        assert_eq!(page.get(3), None);
    }

    #[test]
    fn an_empty_page_takes_one_record_larger_than_its_bytes() {
        let mut page = Page::new(4, 2);
        assert!(page.push(b"key", b"value"));
        assert!(!page.push(b"k", b""));
        page.clear();
        assert!(page.is_empty());
        assert!(page.push(b"k", b""));
    }

    #[test]
    fn the_word_keeps_calls_views_and_marks_apart() {
        let word = LIVE
            | MARK
            | STALE
            | EXPORTED
            | (REASON_BUDGET << REASON_SHIFT)
            | (3 * VIEW)
            | (2 * CALL);
        assert_eq!(calls(word), 2);
        assert_eq!(views(word), 3);
        assert_eq!(reason(word), ExpiredReason::Budget);
        assert_ne!(word & EXPORTED, 0);
        assert_eq!(
            EXPORTED & (LIVE | MARK | GONE | CLAIM | STALE | REASONS | VIEWS | CALLS),
            0
        );
        assert_eq!(
            reason(LIVE | MARK | (REASON_CLOSED << REASON_SHIFT)),
            ExpiredReason::Closed
        );
        assert_eq!(reason(LIVE | MARK), ExpiredReason::Time);
        assert_eq!(CALLS & VIEWS, 0);
        assert_eq!(VIEWS & (MARK | GONE | LIVE | CLAIM | REASONS), 0);
        assert!(MAX_SLOTS as u64 <= SLOT_MASK + 1);
    }

    #[test]
    fn settings_are_clamped_to_the_slots_a_reader_can_name() {
        let mut settings = ReaderSettings {
            slots: 0,
            ..ReaderSettings::default()
        };
        let readers = Readers::new(
            settings.clone(),
            std::sync::Arc::new(zr_io::SimClock::new(0)),
        );
        assert_eq!(readers.shared.holds.len(), 1);
        settings.slots = 1 << 20;
        let readers = Readers::new(settings, std::sync::Arc::new(zr_io::SimClock::new(0)));
        assert_eq!(readers.shared.holds.len(), MAX_SLOTS);
    }

    #[test]
    fn a_view_is_send_sync_and_clone() {
        fn shared<T: Send + Sync + Clone>() {}
        shared::<View>();
        shared::<Reader>();
        fn sync<T: Send + Sync>() {}
        sync::<Readers>();
    }

    #[test]
    fn before_the_first_publish_a_reader_is_told_it_is_behind() {
        let readers = Readers::new(
            ReaderSettings::default(),
            std::sync::Arc::new(zr_io::SimClock::new(0)),
        );
        let reader = readers.reader();
        assert_eq!(
            reader.view().unwrap_err(),
            ReadError::Behind(Behind { reached: Lsn::ZERO })
        );
        assert_eq!(
            reader.checkpoint_view(false).unwrap_err(),
            ReadError::Behind(Behind { reached: Lsn::ZERO })
        );
        assert_eq!(reader.newest(), Lsn::ZERO);
        let mut pinned = std::collections::BTreeSet::new();
        readers.pinned_file_ids(&mut pinned);
        assert!(pinned.is_empty());
        assert_eq!(readers.pin_bytes(), 0);
        let text = ReadError::Overloaded.to_string();
        assert!(!text.is_empty());
    }
}
