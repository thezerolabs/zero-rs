//! The writer, and opening a log after a crash.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Log, LogError, LogHalt, LogReader, Lsn, OpenCut, OpenDamage, Records, ScrubDamage};
use zr_io::{Dir, File, IoBuf, MAX_WRITES_IN_FLIGHT, Pending};

use crate::archive_hook::{SealedWalSegment, WalArchiveCallback};
use crate::format::{
    ARCHIVED_LEN, ARCHIVED_NAME, ARCHIVED_TMP_NAME, ArchivedMark, Batch, CLOSED_LEN, CLOSED_NAME,
    COPY_NAME, Closed, Discarded, FRAME_HEADER, Format, IDLE_NAME, IDLE_SLOT_MIN, IdleMark,
    LogSecret, MAX_PAD, Peek, Rewrite, SECTOR, SEG_HEADER, Scan, Seal, SegHeader, SegKind,
    SegReader, Torn, batch_after, check_body, encode_frame_with_flight, formats_read, frame_len,
    hole_is_damage, noise, parse_pool_name, parse_segment_name, peek_frame, pool_name,
    seal_frame_header, sealed_after, sector_split_zero, segment_magic_stem, segment_name,
    segment_noise, segment_noise_for, unknown_format,
};
use crate::reader::WalReader;

/// The smallest segment size accepted.
const MIN_SEGMENT: u64 = 4096;
/// The largest segment size accepted.
pub(crate) const MAX_SEGMENT: u64 = 1 << 40;

/// Settings for a [`Wal`].
#[derive(Clone, Debug)]
pub struct WalConfig {
    /// The size of each segment file in bytes. A batch has to fit in one
    /// segment, so this bounds the size of a batch as well. Changing it
    /// affects segments created from then on.
    pub segment_size: u64,
    /// Maximum number of released format-5 segments kept under
    /// `NNNNNNNNNN.pool` names to be renamed into future segments without
    /// zero-filling them.
    ///
    /// Defaults to `0` (off): every new segment is zero-filled (kind 0), every
    /// released segment is emptied, synced and removed, and every damage-at-rest
    /// verdict matches zero-filled logs.
    ///
    /// When set above `0` (`2` is suggested), released format-5 segments of
    /// `segment_size` on write units of at least 512 bytes are durably renamed
    /// into the pool and asynchronously renamed into the next segment (kind 1),
    /// roughly halving device bytes written and removing the zero-fill burst at
    /// each roll. Trade-off in reused (kind-1) segments after a crash until the
    /// next open: damage to the last batch's keyed magic (`bytes 44..48`)
    /// together with either a header field (`bytes 0..44`) or a body byte (such
    /// as a two-byte burst across bytes `43..45` or `47..49`) cannot be told
    /// apart from a torn append and is cut quietly; non-zero bytes after a torn
    /// last batch are not refused until the open wipes them; and earlier-life
    /// bytes at `44..48` have a `2^-32` chance per crash open of matching the
    /// keyed magic and refusing the open until cleared. Single-region damage (a
    /// field alone, the magic alone, or another live segment's header of either
    /// kind) and all damage after a close in order stay refused.
    ///
    /// The runtime's single-node partition log (`zero-rs-runtime`'s
    /// `DirStorage`) leaves this at `0`: no runtime setting turns it on, so a
    /// runtime's `p<NNNN>/log` directory holds no `.pool` spares. Only a
    /// program that opens a [`Wal`] itself can enable it. Replica logs pool
    /// their segments separately (`GroupConfig::with_reuse_segments`, `.rpool`).
    pub reuse_segments: usize,
    /// Maximum number of asynchronous write-and-syncs kept in flight at once,
    /// from `1` to [`MAX_WRITES_IN_FLIGHT`] (`16`). Defaults to `1`.
    ///
    /// At `1`, batch headers carry zero in-flight flag bits and behavior is
    /// unchanged. Values above `1` are capped at the underlying file's
    /// [`File::writes_in_flight`] (and at `1` when the write unit is `1`).
    /// Recovery reads the recorded in-flight counts from each format-5 batch
    /// header rather than from this setting, so any valid setting opens any
    /// log.
    ///
    /// Trade-off above `1`, after a crash until the next open: a batch torn
    /// by the crash may be followed by batches begun while it was in flight
    /// and written whole, which were never acknowledged, and the open cuts
    /// them off with it. Damage at rest to one of the last batches, when the
    /// j-th batch after it in the segment began with at least j batches in
    /// flight, cannot be told from that, so it is cut off too, with the
    /// acknowledged batches after it; at `1` only damage to the very last
    /// batch's body is (the crate documentation). Under a steady load that is
    /// any of the last `K` batches. The open reports what it cut beyond the
    /// first batch, with the positions ([`Log::cut_at_open`]). After a close
    /// in order all such damage stays refused.
    pub writes_in_flight: usize,
}

impl Default for WalConfig {
    fn default() -> WalConfig {
        WalConfig {
            segment_size: 64 << 20,
            reuse_segments: 0,
            writes_in_flight: 1,
        }
    }
}

/// What is known about a segment without opening it.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SegInfo {
    pub seq: u64,
    pub first: Lsn,
    pub size: u64,
    pub format: Format,
    pub kind: SegKind,
    /// What its header names as the chain hash of the last batch before
    /// it: the anchor of its chain.
    pub prev_chain_hash: u64,
}

/// What the writer and its readers share.
pub(crate) struct Shared {
    pub dir: Arc<dyn Dir>,
    /// The log's secret, which the batch headers of its keyed segments are
    /// sealed with.
    pub secret: LogSecret,
    /// The last durable position.
    pub durable: AtomicU64,
    /// The highest sequence number of a segment whose header is durable.
    pub headed: AtomicU64,
    /// The sequence number of the oldest live segment; advanced before a
    /// released segment's file is touched or renamed into the pool.
    pub first_seq: AtomicU64,
    /// Highest segment sequence number sealed for archival via
    /// [`Wal::archive_active_segment`]. Any active segment at or below this
    /// number takes no further appends and rolls on the next write.
    pub archived_seq: AtomicU64,
    /// Highest closed (or explicitly cut) segment sequence number successfully
    /// shipped to the registered [`WalArchiveCallback`] (or confirmed empty).
    pub shipped_seq: AtomicU64,
    /// Whether an archive callback is currently active and unshipped segments
    /// must be retained by [`Shared::release_before`].
    pub archive_enabled: AtomicBool,
    /// Target size of segments eligible to enter the reuse pool.
    segment_size: u64,
    /// Maximum number of durable `.pool` files held for reuse.
    reuse_segments: usize,
    /// Whether the directory's write unit is at least one 512-byte sector,
    /// required before segments are pooled.
    pool_unit_ok: bool,
    /// Durable `NNNNNNNNNN.pool` files available for reuse, oldest first.
    pool: Mutex<VecDeque<u64>>,
    /// Whether the writer has stopped, after a write or a sync of the log
    /// failed, or was halted from another thread through a [`LogHalt`].
    /// Nothing of a log that has stopped is written or synced before it is
    /// opened again, by a release either (DX11323).
    pub halted: Arc<AtomicBool>,
    /// The segments in use, oldest first. The last one is being written.
    segments: Mutex<Vec<SegInfo>>,
    /// Held by a release from its start to its end, so that there is one at
    /// a time. What it guards: whether this log releases nothing more, after
    /// a sync failed while a segment was released (DX11322).
    release_stopped: Mutex<bool>,
    /// Incremented whenever a `dir.sync()` on `dir` fails while the log is
    /// open, invalidating any concurrent background segment preparation whose
    /// directory entry may have been dropped by that failed sync.
    dir_sync_fail_gen: AtomicU64,
}

impl Shared {
    pub(crate) fn segments(&self) -> MutexGuard<'_, Vec<SegInfo>> {
        self.segments.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn pool(&self) -> MutexGuard<'_, VecDeque<u64>> {
        self.pool.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether segment `seq` is below the log's oldest live segment.
    /// Lock-free and sequentially consistent with releases updating
    /// `first_seq` before touching or renaming a segment file.
    pub(crate) fn is_released(&self, seq: u64) -> bool {
        seq < self.first_seq.load(Ordering::SeqCst)
    }

    /// Removes whole segments that hold only records before `lsn`.
    ///
    /// A segment goes only when the one after it has a durable header.
    /// Otherwise a crash could leave no segment that says where the log had
    /// got to.
    ///
    /// Each segment is emptied, and its file synced, before it is removed
    /// and before the next one is touched. Whether a removal is on disk is
    /// known only once the directory was synced, and when that sync fails it
    /// is never known: each removal it covered is kept or forgotten on its
    /// own, no later sync says which, and a process that starts afterwards
    /// sees none of it. So a crash at any later time may bring a removed
    /// segment back, below others that are gone for good. It comes back
    /// empty, which the open takes for a released segment; it never comes
    /// back whole with a hole after it (DX11322).
    ///
    /// A log halted meanwhile, from another thread too, is left as it is
    /// from then on: the halt is read before each segment is touched and
    /// again before its file is removed, so that a release held in a sync
    /// by a disk that stalls removes nothing once it returns, and syncs no
    /// directory. The segment it emptied stays, empty, which the next open
    /// puts right.
    pub(crate) fn release_before(&self, lsn: Lsn) -> Result<(), LogError> {
        let mut stopped = self
            .release_stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *stopped {
            return Err(LogError::Io(io::Error::other(
                "a sync failed while a segment was released: \
                 the log releases nothing more until it is opened again",
            )));
        }
        let mut removed = false;
        let mut failed = None;
        loop {
            if self.halted.load(Ordering::Acquire) {
                // A release writes and syncs files of the log, and a log
                // that has stopped is left as it is.
                failed = Some(halted_error());
                break;
            }
            // Out of the list before its file is touched: a reader that
            // meets the end of the file where records were then finds the
            // segment gone as well, and reports the position as released,
            // not the segment as damaged.
            let info = {
                let mut segs = self.segments();
                if segs.len() < 2 {
                    break;
                }
                let next = segs[1];
                if next.first > lsn || next.seq > self.headed.load(Ordering::Acquire) {
                    break;
                }
                if self.archive_enabled.load(Ordering::Acquire)
                    && segs[0].seq > self.shipped_seq.load(Ordering::Acquire)
                {
                    break;
                }
                let info = segs.remove(0);
                self.first_seq.store(next.seq, Ordering::SeqCst);
                info
            };
            let name = segment_name(info.seq);
            let may_pool = info.format == Format::V5
                && info.size == self.segment_size
                && self.pool_unit_ok
                && self.reuse_segments > 0
                && {
                    let pool = self.pool();
                    pool.len() < self.reuse_segments && !pool.contains(&info.seq)
                };
            if may_pool {
                match self.dir.rename(&name, &pool_name(info.seq)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        let mut segs = self.segments();
                        segs.insert(0, info);
                        self.first_seq.store(info.seq, Ordering::SeqCst);
                        failed = Some(e);
                        break;
                    }
                }
                if self.halted.load(Ordering::Acquire) {
                    failed = Some(halted_error());
                    break;
                }
                if let Err(e) = self.dir.sync() {
                    // The rename is not known to be durable: stop further
                    // releases until the next open and do not offer the file
                    // for reuse.
                    self.dir_sync_fail_gen.fetch_add(1, Ordering::SeqCst);
                    *stopped = true;
                    failed = Some(e);
                    break;
                }
                removed = false;
                self.pool().push_back(info.seq);
                continue;
            }
            let emptied = self.dir.open(&name).and_then(|mut file| {
                file.set_len(0)?;
                Ok(file)
            });
            let mut file = match emptied {
                Ok(file) => file,
                // Removed already.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    // Nothing was changed: the segment is whole, and still
                    // part of the log.
                    let mut segs = self.segments();
                    segs.insert(0, info);
                    self.first_seq.store(info.seq, Ordering::SeqCst);
                    failed = Some(e);
                    break;
                }
            };
            if let Err(e) = file.sync() {
                // Whether the segment is empty on disk is not known, and a
                // second sync would not make it so. The segment is out of
                // the log and its file stays. Nothing after it is released
                // before an open has emptied it again: were the next
                // segment to go, a crash could leave this one whole below
                // the hole.
                *stopped = true;
                failed = Some(e);
                break;
            }
            if self.halted.load(Ordering::Acquire) {
                // Halted while the file was synced: out of the log, empty,
                // and still there.
                failed = Some(halted_error());
                break;
            }
            match self.dir.remove(&name) {
                Ok(()) => removed = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    // Empty on disk and still there, which the next open
                    // puts right.
                    failed = Some(e);
                    break;
                }
            }
        }
        if removed && !self.halted.load(Ordering::Acquire) {
            // When this fails the removals are in doubt and nothing else
            // is: a segment that comes back is empty.
            if let Err(e) = self.dir.sync() {
                self.dir_sync_fail_gen.fetch_add(1, Ordering::SeqCst);
                *stopped = true;
                failed.get_or_insert(e);
            }
        }
        match failed {
            Some(e) => Err(LogError::Io(e)),
            None => Ok(()),
        }
    }
}

/// What a release of a log that has stopped fails with.
fn halted_error() -> io::Error {
    io::Error::other("the log has stopped: it releases nothing until it is opened again")
}

/// The segment being written.
struct Active {
    file: Box<dyn File>,
    seq: u64,
    size: u64,
    first: Lsn,
    /// Where the next batch goes.
    offset: u64,
    /// Whether the segment's header is on disk as it is to stay. Until it
    /// is, it goes out with the first batch, in the same write.
    headed: bool,
    /// The format of the segment once it is headed. A segment of an
    /// earlier format than the one that is written takes no more batches
    /// (D294, DX11316).
    format: Format,
    /// How the segment was prepared (fresh zero-filled or reused from pool).
    kind: SegKind,
    /// The chain hash its header names for the batch before its first.
    prev_chain_hash: u64,
    /// Its file's write unit, which its batches are padded to, so that no
    /// append goes into a unit that holds a batch written before (D401,
    /// D501). 1, which only a simulated disk reports, for no padding.
    align: u64,
}

// A batch header says up to `MAX_PAD` bytes of padding, which is enough for
// any unit `checked_write_unit` lets through.
const _: () = assert!(zr_io::MAX_WRITE_UNIT as u64 - 1 <= MAX_PAD);

/// What to pad the batches of `file` to: its write unit, on every path
/// (D501). A unit a batch header cannot say the padding of fails, with the
/// error `zr_io::checked_write_unit` names it by: the log never goes on
/// without padding.
pub(crate) fn unit_of(file: &dyn File) -> io::Result<u64> {
    Ok(zr_io::checked_write_unit(file)? as u64)
}

/// The zero bytes that take a batch ending at `end` to the next multiple of
/// `align`, but not past `size`, the end of its segment.
pub(crate) fn padding(end: u64, align: u64, size: u64) -> u64 {
    if align <= 1 {
        return 0;
    }
    end.next_multiple_of(align).min(size).saturating_sub(end)
}

/// Empties `buf` for what one write takes, at most `len` bytes, and says
/// where in it that is to start: at 0, or, where the file writes past the
/// page cache from memory on `mem_align` (more than 1), at the first byte
/// on it, with room behind it for all `len`, so that nothing moves while it
/// is built and the file writes it from where it is. The bytes before it
/// are zeros, which are not written.
fn lead(buf: &mut IoBuf, mem_align: usize, len: usize) -> usize {
    buf.clear();
    if mem_align <= 1 {
        return 0;
    }
    buf.reserve(len + mem_align);
    let addr = buf.as_ptr().addr();
    let from = (mem_align - addr % mem_align) % mem_align;
    buf.resize(from, 0);
    from
}

struct InFlight {
    /// The last position once this append is durable.
    last: Lsn,
    /// Where the batch after this one goes.
    end: u64,
    /// An append of no records: nothing was written.
    empty: bool,
    /// Whether this append carries a segment header or is the first non-empty
    /// append since open and must therefore run alone.
    header_or_first: bool,
    /// A batch that opens the next segment and waits until it is prepared.
    /// Present only while this entry is the sole item in `Wal::in_flight`.
    rolling: Option<Rolling>,
    /// The chain hash of the last batch once this append is durable.
    chain: u64,
}

/// A batch waiting for the next segment (D202).
struct Rolling {
    /// The next segment's header and the batch, written together, from
    /// `from` on.
    buf: IoBuf,
    from: usize,
    /// The padding at the end of `buf`.
    pad: usize,
    /// The segment kind encoded into the headers in `buf`; rewritten in
    /// `roll_on` if a retry yields a spare of the other kind.
    kind: SegKind,
    /// Whether a failed preparation of the segment has been tried again.
    retried: bool,
}

/// The segment after the active one.
enum Spare {
    None,
    Preparing {
        pending: Box<dyn Pending>,
        from_pool: bool,
        dir_gen: u64,
    },
    Ready {
        kind: SegKind,
    },
    /// Tried again when the segment is needed, and reported if that fails
    /// too.
    Failed {
        error: io::Error,
    },
}

impl Spare {
    fn expected_kind(&self) -> SegKind {
        match self {
            Spare::Ready { kind } => *kind,
            Spare::Preparing {
                from_pool: true, ..
            } => SegKind::Reused,
            _ => SegKind::Fresh,
        }
    }
}

/// A write-ahead log in a directory of segment files.
///
/// See the [crate documentation](crate) for what it promises and for the
/// format on disk.
pub struct Wal {
    shared: Arc<Shared>,
    cfg: WalConfig,
    active: Active,
    last: Lsn,
    /// Recycled write buffers (up to `cfg.writes_in_flight`).
    bufs: Vec<IoBuf>,
    /// Appends begun and awaiting ordered completion (at most `K`).
    in_flight: VecDeque<InFlight>,
    /// Next write offset after the last append begun (equals `active.offset`
    /// when `in_flight` is empty).
    head_offset: u64,
    /// Last record position across appends begun (equals `last` when
    /// `in_flight` is empty).
    head_last: Lsn,
    /// Chain hash of the last append begun (equals `chain` when `in_flight`
    /// is empty).
    head_chain: u64,
    /// True until the first non-empty append since `Wal::open` completes, so
    /// that batch always runs alone and anchors `max_in_flight` for this life.
    first_pending: bool,
    spare: Spare,
    stopped: bool,
    /// Closed in order: nothing more is appended.
    closed: bool,
    /// The chain hash of the last batch, which the next batch names as its
    /// parent. Zero when there is none: in an empty log, and after a batch
    /// of format 1 (D293).
    chain: u64,
    /// The cluster the log belongs to, written into the header of each new
    /// segment: what its segments that name one carry, or 0 (D297).
    cluster_id: u64,
    /// The log's secret, written into the header of each new segment: what
    /// its keyed segments carry, or, if it has none yet, what the open was
    /// given (DX11312).
    secret: LogSecret,
    /// Whether a segment of the log holds the secret durably. Until one
    /// does, the next segment's header is written and synced on its own
    /// before the batch that opens it (DX11314).
    keyed: bool,
    /// Whether the record of a close in order is still on disk: the open
    /// wrote nothing and left it. The first append removes it before its
    /// batch, and a close keeps it if it says what the close would write.
    marked: bool,
    /// The damage the open kept rather than refuse to open, with the
    /// number of the segment it is in ([`Wal::open_deferring`]).
    open_damage: Option<(u64, OpenDamage)>,
    /// The sealed batches the open cut off after a batch it took for a torn
    /// write ([`Log::cut_at_open`]).
    open_cut: Option<OpenCut>,
    /// External descriptor watched by the active segment file's waits
    /// ([`Log::watch_fd`]), carried forward across segment rolls.
    watch_fd: Option<i32>,
    /// Wake callback installed on the active segment file ([`Log::set_wake`]),
    /// carried forward across segment rolls.
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Optional callback notified asynchronously with an immutable
    /// [`SealedWalSegment`] after the successor segment's first write is
    /// durable.
    archive_callback: Option<Arc<dyn WalArchiveCallback>>,
    /// Background thread shipping closed unshipped segments off the append path.
    archive_shipper: Option<ArchiveShipper>,
    /// Most recent archival delivery error (retained across shipper shutdowns).
    last_archive_error: Arc<Mutex<Option<String>>>,
    /// Asynchronous two-slot ping-pong high-water mark written when an
    /// overlapping (`c > 0`) append burst drains to idle.
    idle: IdleState,
}

const ARCHIVE_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
const ARCHIVE_BACKOFF_MAX: Duration = Duration::from_millis(250);

struct FlushDone {
    generation: u64,
    result: Result<(), String>,
}

struct ArchiveShipperState {
    shared: Arc<Shared>,
    callback: Arc<dyn WalArchiveCallback>,
    delivery_lock: Mutex<()>,
    stopping: AtomicBool,
    wake_gen: AtomicU64,
    flush_gen: AtomicU64,
    last_error: Arc<Mutex<Option<String>>>,
    flush_done: Mutex<FlushDone>,
    flush_cv: Condvar,
}

struct ArchiveShipper {
    state: Arc<ArchiveShipperState>,
    thread: Option<thread::JoinHandle<()>>,
}

impl ArchiveShipper {
    fn spawn(
        shared: Arc<Shared>,
        callback: Arc<dyn WalArchiveCallback>,
        last_error: Arc<Mutex<Option<String>>>,
    ) -> Self {
        let state = Arc::new(ArchiveShipperState {
            shared,
            callback,
            delivery_lock: Mutex::new(()),
            stopping: AtomicBool::new(false),
            wake_gen: AtomicU64::new(0),
            flush_gen: AtomicU64::new(0),
            last_error,
            flush_done: Mutex::new(FlushDone {
                generation: 0,
                result: Ok(()),
            }),
            flush_cv: Condvar::new(),
        });
        let worker_state = Arc::clone(&state);
        let thread = thread::Builder::new()
            .name("wal-archive-shipper".to_string())
            .spawn(move || run_archive_shipper(worker_state))
            .expect("spawn wal-archive-shipper thread");
        ArchiveShipper {
            state,
            thread: Some(thread),
        }
    }

    #[inline]
    fn wake(&self) {
        self.state.wake_gen.fetch_add(1, Ordering::Release);
        if let Some(handle) = &self.thread {
            handle.thread().unpark();
        }
    }

    fn stop(&mut self) {
        self.state.stopping.store(true, Ordering::Release);
        self.wake();
        self.state.flush_cv.notify_all();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn next_unshipped_closed(shared: &Shared) -> Option<(SegInfo, Lsn)> {
    let shipped = shared.shipped_seq.load(Ordering::Acquire);
    let headed = shared.headed.load(Ordering::Acquire);
    let segs = shared.segments();
    for pair in segs.windows(2) {
        let info = pair[0];
        let next_info = pair[1];
        if info.seq > shipped && info.seq < headed {
            return Some((info, next_info.first));
        }
    }
    None
}

fn record_flush_done(state: &ArchiveShipperState, generation: u64, result: Result<(), String>) {
    let mut done = state.flush_done.lock().unwrap_or_else(|e| e.into_inner());
    if generation >= done.generation {
        done.generation = generation;
        done.result = result;
        state.flush_cv.notify_all();
    }
}

fn run_archive_shipper(state: Arc<ArchiveShipperState>) {
    let mut backoff = ARCHIVE_BACKOFF_INITIAL;
    let mut seen_flush_gen = 0u64;
    let mut done_flush_gen = 0u64;
    loop {
        if state.stopping.load(Ordering::Acquire) {
            break;
        }
        let wake_seen = state.wake_gen.load(Ordering::Acquire);
        let cur_flush_gen = state.flush_gen.load(Ordering::Acquire);
        if cur_flush_gen > seen_flush_gen {
            seen_flush_gen = cur_flush_gen;
        }
        let Some((info, next_first)) = next_unshipped_closed(&state.shared) else {
            backoff = ARCHIVE_BACKOFF_INITIAL;
            if seen_flush_gen > done_flush_gen {
                done_flush_gen = seen_flush_gen;
                record_flush_done(&state, done_flush_gen, Ok(()));
            }
            if state.wake_gen.load(Ordering::Acquire) == wake_seen
                && !state.stopping.load(Ordering::Acquire)
            {
                thread::park();
            }
            continue;
        };
        let ship_result = {
            let _delivery = state
                .delivery_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if info.seq <= state.shared.shipped_seq.load(Ordering::Acquire) {
                Ok(None)
            } else {
                build_sealed_closed(&*state.shared.dir, state.shared.secret, info, next_first)
                    .and_then(|opt| match opt {
                        None => Ok(None),
                        Some(sealed) => state
                            .callback
                            .on_segment_sealed(sealed)
                            .map(|()| Some(info.seq))
                            .map_err(|err| LogError::Io(io::Error::other(err))),
                    })
            }
        };
        match ship_result {
            Ok(_) => {
                state
                    .shared
                    .shipped_seq
                    .fetch_max(info.seq, Ordering::Release);
                *state.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                backoff = ARCHIVE_BACKOFF_INITIAL;
            }
            Err(err) => {
                let msg = err.to_string();
                *state.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                if seen_flush_gen > done_flush_gen {
                    done_flush_gen = seen_flush_gen;
                    record_flush_done(&state, done_flush_gen, Err(msg));
                }
                let sleep_until = Instant::now() + backoff;
                while !state.stopping.load(Ordering::Acquire)
                    && state.flush_gen.load(Ordering::Acquire) == seen_flush_gen
                {
                    let Some(rem) = sleep_until.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if rem.is_zero() {
                        break;
                    }
                    thread::park_timeout(rem);
                }
                backoff = (backoff * 2).min(ARCHIVE_BACKOFF_MAX);
            }
        }
    }
    let final_gen = state.flush_gen.load(Ordering::Acquire);
    let final_err = state
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(msg) = final_err {
        record_flush_done(&state, final_gen, Err(msg));
    } else {
        record_flush_done(&state, final_gen, Ok(()));
    }
}

enum ArchiveCutError {
    Sink(LogError),
    Disk(LogError),
}

struct IdleState {
    file: Option<Box<dyn File>>,
    slot_bytes: usize,
    generation: u64,
    written_lsn: Lsn,
    in_flight: Option<Lsn>,
    buf: Option<IoBuf>,
    unmarked_overlap: bool,
    disabled: bool,
}

impl Drop for Wal {
    /// Waits for the segment that is being prepared, if one is.
    ///
    /// The preparation goes on away from this thread whether or not anyone
    /// waits for it, and it creates, writes and syncs a file in the log's
    /// directory, which whoever opened the log may hold on to. A log that
    /// has been dropped has left its directory: the log can be opened
    /// again, or the directory removed, at once, with no file appearing in
    /// it afterwards. The wait is as long as what is left of preparing one
    /// segment (DX11325).
    fn drop(&mut self) {
        self.active.file.watch_fd(None);
        self.active.file.set_wake(None);
        self.stop_archive_shipper();
        self.finish_idle();
        if let Spare::Preparing {
            pending, dir_gen, ..
        } = std::mem::replace(&mut self.spare, Spare::None)
            && wait(pending).is_ok()
            && self.shared.dir_sync_fail_gen.load(Ordering::SeqCst) != dir_gen
        {
            let _ = self.shared.dir.remove(&segment_name(self.active.seq + 1));
        }
    }
}

fn corrupt(lsn: Lsn, detail: impl Into<String>) -> LogError {
    LogError::Corrupt {
        lsn,
        detail: detail.into(),
    }
}

fn build_sealed_closed(
    dir: &dyn Dir,
    secret: LogSecret,
    info: SegInfo,
    until: Lsn,
) -> Result<Option<SealedWalSegment>, LogError> {
    if until <= info.first {
        return Ok(None);
    }
    let name = segment_name(info.seq);
    let seal = Seal::of_segment(info.format, info.kind, secret, info.seq);
    let mut reader = SegReader::new(dir.open(&name)?, seal);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    while next < until {
        let batch = reader
            .skim(offset, info.size)?
            .map_err(|why| LogError::Corrupt {
                lsn: next,
                detail: format!("{why}, in segment {} before position {until}", info.seq),
            })?;
        if let Some(why) = batch.out_of_place(info.format, next, chain) {
            return Err(LogError::Corrupt {
                lsn: next,
                detail: why,
            });
        }
        offset = batch.end;
        next = Lsn(next.0 + batch.count as u64);
        chain = batch.hash;
    }
    if next != until {
        return Err(corrupt(
            until,
            format!(
                "segment {} runs past position {until}, where segment {} starts",
                info.seq,
                info.seq + 1
            ),
        ));
    }
    if offset <= SEG_HEADER as u64 {
        return Ok(None);
    }
    let len = usize::try_from(offset).map_err(|_| {
        LogError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "closed segment length exceeds addressable memory",
        ))
    })?;
    let file = dir.open(&name)?;
    let mut raw = vec![0u8; len];
    let got = read_full(&*file, 0, &mut raw)?;
    if got < len {
        return Err(LogError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
    }
    let sealed =
        SealedWalSegment::seal(info.seq, info.first.0, until.0 - 1, &raw).map_err(|err| {
            LogError::Corrupt {
                lsn: info.first,
                detail: err.to_string(),
            }
        })?;
    Ok(Some(sealed))
}

/// Waits for work on another thread. The simulated disk answers at once; a
/// real one takes as long as writing a segment of zeros.
pub(crate) fn wait(mut pending: Box<dyn Pending>) -> io::Result<()> {
    loop {
        if let Some(result) = pending.poll() {
            return result;
        }
        pending.wait(Duration::from_millis(10));
    }
}

/// The offset just after the last non-zero byte between `from` and `size`,
/// or `None` if there is nothing but zeros.
fn last_data(file: &dyn File, from: u64, size: u64) -> io::Result<Option<u64>> {
    const CHUNK: usize = 1 << 20;
    if from >= size {
        return Ok(None);
    }
    let mut buf = vec![0u8; CHUNK.min((size - from) as usize)];
    let mut at = from;
    let mut end = None;
    while at < size {
        let want = buf.len().min((size - at) as usize);
        let n = file.read_at(at, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        if let Some(p) = buf[..n].iter().rposition(|b| *b != 0) {
            end = Some(at + p as u64 + 1);
        }
        at += n as u64;
    }
    Ok(end)
}

/// Fails if segment `seq`, whose header is zeros as far as `from`, holds
/// batches: then it was written, and its first sector was lost (D132).
///
/// `secret` is the log's, if a segment before this one holds it. Then this
/// one, if it was written, is a keyed one too, since the formats of a log
/// never go back, and only a batch sealed with the secret is one of its
/// batches: what a record of the torn first write holds is not. If no
/// segment holds the secret, the format went with the header: batches of
/// the formats without one are looked for, and of the keyed format by
/// everything but their seal. No crash leaves that last case behind, because
/// the first keyed segment of a log gets its header before any batch
/// (DX11314, DX11315).
fn check_headless(
    file: &dyn File,
    seq: u64,
    from: u64,
    secret: Option<LogSecret>,
    bound: Lsn,
    check_reused: bool,
) -> Result<(), LogError> {
    let len = file.len()?;
    let seals = match secret {
        Some(secret) if check_reused => {
            vec![Seal::new(Format::V5, secret), Seal::reused(secret, seq)]
        }
        Some(secret) => vec![Seal::new(Format::V5, secret)],
        None => vec![
            Seal::without_secret(Format::V1),
            Seal::without_secret(Format::V2),
            Seal::without_secret(Format::V5),
        ],
    };
    let check_bound = if secret.is_some() && check_reused {
        bound
    } else {
        Lsn(1)
    };
    if last_data(file, from, len)?.is_some()
        && batch_after(file, SEG_HEADER as u64, len, check_bound, &seals)?
    {
        return Err(corrupt(
            Lsn::ZERO,
            format!("segment {seq} has lost its header but holds batches"),
        ));
    }
    Ok(())
}

/// Whether segment `info` holds no batches of its own after its header.
fn holds_only_its_header(
    dir: &dyn Dir,
    info: SegInfo,
    secret: LogSecret,
) -> Result<bool, LogError> {
    let file = dir.open(&segment_name(info.seq))?;
    if info.kind == SegKind::Reused {
        let seal = Seal::of_segment(info.format, info.kind, secret, info.seq);
        return Ok(!batch_after(
            &*file,
            SEG_HEADER as u64,
            info.size,
            info.first,
            &[seal],
        )?);
    }
    Ok(last_data(&*file, SEG_HEADER as u64, info.size)?.is_none())
}

/// The chain hash of the last batch of segment `info`, whose records end
/// where `until`, the first position of the segment after it, starts.
///
/// The batch headers are read from the anchor in the segment's header on,
/// each checked against the one before. The bodies are not read: damage to
/// them is found when they are read, as in any segment before the last
/// (D296).
fn last_chain_of(
    dir: &dyn Dir,
    info: SegInfo,
    until: Lsn,
    secret: LogSecret,
) -> Result<Result<u64, Inside>, LogError> {
    let seal = Seal::of_segment(info.format, info.kind, secret, info.seq);
    let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?, seal);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    while next < until {
        let batch = match reader.skim(offset, info.size)? {
            Ok(batch) => batch,
            Err(why) => {
                return Ok(Err(Inside {
                    damage: ScrubDamage {
                        unit: segment_name(info.seq),
                        offset,
                        why: why.to_string(),
                        expected: String::new(),
                        found: String::new(),
                    },
                    lsn: next,
                    detail: format!(
                        "{why}, in segment {} before position {until}, where segment {} starts",
                        info.seq,
                        info.seq + 1
                    ),
                }));
            }
        };
        if let Some(why) = batch.out_of_place(info.format, next, chain) {
            // As the scrub reports it: the position, or else the chain.
            let (expected, found) = if batch.first != next {
                (
                    format!("{:016x}", next.0),
                    format!("{:016x}", batch.first.0),
                )
            } else {
                (format!("{chain:016x}"), format!("{:016x}", batch.parent))
            };
            return Ok(Err(Inside {
                damage: ScrubDamage {
                    unit: segment_name(info.seq),
                    offset,
                    why: why.clone(),
                    expected,
                    found,
                },
                lsn: next,
                detail: why,
            }));
        }
        offset = batch.end;
        next = Lsn(next.0 + batch.count as u64);
        chain = batch.hash;
    }
    if next != until {
        return Err(corrupt(
            until,
            format!(
                "segment {} runs past position {until}, where segment {} starts",
                info.seq,
                info.seq + 1
            ),
        ));
    }
    Ok(Ok(chain))
}

/// Damage inside a segment before the last, found reading its batch headers
/// up to where the last starts: as the scrub reports it, and as the error
/// of an open that refuses it.
struct Inside {
    damage: ScrubDamage,
    lsn: Lsn,
    detail: String,
}

/// Removes the record of a close in order, durably, before anything is
/// written to the log it describes: a batch torn later at the same place
/// must not find it and be left unwiped (D201). It is emptied and synced
/// first. A directory sync that fails can leave the removal off the disk
/// while this machine's cache shows the name gone, and a power failure after
/// the next process appended would bring the record back; emptied, it comes
/// back as no record, and its name has the next open remove it again
/// (DX20308).
fn unmark(dir: &dyn Dir) -> io::Result<()> {
    let mut file = dir.open(CLOSED_NAME)?;
    file.set_len(0)?;
    file.sync()?;
    drop(file);
    dir.remove(CLOSED_NAME)?;
    dir.sync()
}

/// Reads `buf.len()` bytes of `file` from `at`; fewer if the file ends.
fn read_full(file: &dyn File, at: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        let n = file.read_at(at + got as u64, &mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

/// What the file of the copy an open left of what it was writing again at
/// the end of the log holds (D511).
fn read_copy(dir: &dyn Dir) -> io::Result<Vec<u8>> {
    let file = dir.open(COPY_NAME)?;
    let mut b = vec![0u8; file.len()? as usize];
    let got = read_full(&*file, 0, &mut b)?;
    b.truncate(got);
    Ok(b)
}

/// Keeps a copy of the bytes from `start` to `stop` of segment `seq`, and
/// of its header, in a file of its own, durable under its name, before an
/// open writes them again in place (D511).
fn keep_copy(dir: &dyn Dir, file: &dyn File, seq: u64, start: u64, stop: u64) -> io::Result<()> {
    let mut record = Rewrite::buffer((stop - start) as usize);
    let header = Rewrite::header_mut(&mut record);
    let short = read_full(file, 0, header)? < header.len();
    let bytes = Rewrite::bytes_mut(&mut record);
    if short || read_full(file, start, bytes)? < bytes.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Rewrite::seal(&mut record, seq, start);
    write_copy(dir, &record)
}

/// The name a copy is written under, before it is renamed to [`COPY_NAME`]
/// once it is durable.
const COPY_NEW: &str = "settle.new";

/// Makes `record` the copy of what an open writes again at the end of the
/// log, durable under [`COPY_NAME`] (D511). It is written as a file of its
/// own and synced, then renamed over the name, and the directory synced. A
/// copy is never written over in place: one whose sync failed there reads
/// back whole from the cache while the disk may not hold it, and the next
/// open in the same life of the machine would put it back over the only
/// durable home of what it holds.
fn write_copy(dir: &dyn Dir, record: &[u8]) -> io::Result<()> {
    // Left by an open that stopped before the rename.
    match dir.remove(COPY_NEW) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = dir.create(COPY_NEW)?;
    file.write_at(0, record)?;
    file.sync()?;
    drop(file);
    dir.rename(COPY_NEW, COPY_NAME)?;
    dir.sync()
}

/// Puts back the copy an open kept of what it was writing again at the end
/// of the log, and syncs it (D511). That open stopped before its writes
/// were durable, and nothing was appended after it, so the segment still
/// holds what was copied, but for blocks a crash left as noise. A segment
/// whose header is neither the one copied nor noise is not the one copied:
/// segment files were put back beside the copy, and the open refuses, and
/// writes nothing.
///
/// `record` is what the copy's file holds, which may be whole in the cache
/// alone, if the sync of the file or of the directory failed and the
/// machine did not restart. It is made durable anew, as [`write_copy`]
/// makes it, before anything is written over the segment.
fn put_back(
    dir: &dyn Dir,
    names: &[String],
    record: &[u8],
    copy: &Rewrite<'_>,
) -> Result<(), LogError> {
    let name = segment_name(copy.seq);
    let refuse = || {
        corrupt(
            Lsn::ZERO,
            format!(
                "the copy `{COPY_NAME}` that an open made of the end of segment {} does not \
                 belong to the segment of that name: segment files were put back beside it",
                copy.seq
            ),
        )
    };
    if !names.contains(&name) {
        return Err(refuse());
    }
    let mut file = dir.open(&name)?;
    let mut head = vec![0u8; SEG_HEADER];
    let fits = file.len()? >= copy.offset + copy.bytes.len() as u64
        && read_full(&*file, 0, &mut head)? == SEG_HEADER;
    if !fits || (head != copy.header && !segment_noise(&head)) {
        return Err(refuse());
    }
    write_copy(dir, record)?;
    file.write_at(copy.offset, copy.bytes)?;
    file.sync()?;
    Ok(())
}

/// Drops the copy [`keep_copy`] kept, once what it holds is durable in
/// place: emptied and synced first, so that a removal a failed directory
/// sync loses brings back no copy, as with the close record (DX20308).
fn drop_copy(dir: &dyn Dir) -> io::Result<()> {
    let mut file = dir.open(COPY_NAME)?;
    file.set_len(0)?;
    file.sync()?;
    drop(file);
    dir.remove(COPY_NAME)?;
    dir.sync()
}

/// Reads the highest-generation valid ping-pong [`IdleMark`] from [`IDLE_NAME`],
/// ignoring any torn or unauthenticated slot.
fn read_idle_mark(dir: &dyn Dir, secret: Option<LogSecret>) -> io::Result<(u64, Lsn)> {
    let file = match dir.open(IDLE_NAME) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, Lsn::ZERO)),
        Err(e) => return Err(e),
    };
    let len = file.len()?;
    let max_idle = (2 * crate::format::MAX_UNIT as u64).max(128 * 1024);
    if len < IDLE_SLOT_MIN as u64 || len > max_idle || len % 2 != 0 {
        return Ok((0, Lsn::ZERO));
    }
    let total = len as usize;
    let slot_len = total / 2;
    if slot_len < IDLE_SLOT_MIN {
        return Ok((0, Lsn::ZERO));
    }
    let mut raw = vec![0u8; total];
    if read_full(&*file, 0, &mut raw)? < total {
        return Ok((0, Lsn::ZERO));
    }
    let mut best: Option<IdleMark> = None;
    for chunk in [&raw[..slot_len], &raw[slot_len..]] {
        if let Some(mark) = IdleMark::decode(chunk, secret)
            && best.is_none_or(|b| mark.generation > b.generation)
        {
            best = Some(mark);
        }
    }
    Ok(best.map_or((0, Lsn::ZERO), |m| (m.generation, m.last)))
}

/// What a close in order recorded, if the file holds a whole record.
fn read_closed(dir: &dyn Dir) -> io::Result<Option<Closed>> {
    let file = dir.open(CLOSED_NAME)?;
    // One byte more than a record, to see a file that is too long.
    let mut b = [0u8; CLOSED_LEN + 1];
    let mut got = 0;
    while got < b.len() {
        let n = file.read_at(got as u64, &mut b[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(Closed::decode(&b[..got]))
}

/// Reads and validates the durable [`ArchivedMark`] recorded by
/// [`Wal::archive_active_segment`].
fn read_archived_mark(dir: &dyn Dir) -> Result<ArchivedMark, LogError> {
    let file = dir.open(ARCHIVED_NAME)?;
    let mut b = [0u8; ARCHIVED_LEN + 1];
    let mut got = 0;
    while got < b.len() {
        let n = file.read_at(got as u64, &mut b[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let Some(mark) = ArchivedMark::decode(&b[..got]) else {
        return Err(corrupt(
            Lsn::ZERO,
            "the archive seal mark is damaged".to_string(),
        ));
    };
    if mark.seq == 0 || mark.last == Lsn::ZERO || mark.last.0 == u64::MAX {
        return Err(corrupt(
            Lsn::ZERO,
            "the archive seal mark names an invalid segment or position".to_string(),
        ));
    }
    Ok(mark)
}

/// Persists `mark` atomically via `archived.tmp` -> `sync` -> `rename` ->
/// `dir.sync()` so an interrupted write never leaves a torn `archived` file.
pub(crate) fn write_archived_mark(dir: &dyn Dir, mark: ArchivedMark) -> io::Result<()> {
    if dir.exists(ARCHIVED_TMP_NAME)? {
        dir.remove(ARCHIVED_TMP_NAME)?;
    }
    let mut file = dir.create(ARCHIVED_TMP_NAME)?;
    let outcome = file.write_at(0, &mark.encode()).and_then(|()| file.sync());
    drop(file);
    if let Err(e) = outcome {
        let _ = dir.remove(ARCHIVED_TMP_NAME);
        return Err(e);
    }
    if let Err(e) = dir.rename(ARCHIVED_TMP_NAME, ARCHIVED_NAME) {
        let _ = dir.remove(ARCHIVED_TMP_NAME);
        return Err(e);
    }
    dir.sync()
}

/// Makes the end of the last segment trustworthy before anything is built
/// on it.
///
/// The last batch, from `from` to `tail`, is written again. If the process
/// before this one stopped on a failed sync and the machine did not restart,
/// that batch is in the cache and reads back whole, while the disk may not
/// have it; a sync alone would not write it, because the kernel no longer
/// counts it as unwritten. Writing it again makes the sync below cover it.
///
/// Everything after `tail` is then written with zeros, to the end of the
/// segment, whatever reading it shows, so that what an unfinished batch left
/// behind can never be read as part of the log later. Reading is not enough:
/// if an earlier open's sync failed, its zeros may be in the cache and not on
/// the disk, where the rest of an unfinished batch still is. Only writing
/// them again makes the sync below cover them (D133).
///
/// No write of this starts inside a unit, `align`, the file's write unit
/// (D501). A write may rewrite the whole unit it covers in part, and,
/// torn by a crash, leave all of it as neither what it was nor what it was
/// to be. In a segment that holds a header and nothing more, the batch is
/// the header and `tail` is inside the header's unit: a wipe that started
/// there, torn so, left the header as noise, in a log that had lost
/// nothing. So where `tail` is not at the start of a unit, the batch and
/// the first zeros go out as one write, from the start of the unit `from`
/// is in, and the zeros after them megabyte by megabyte. Everywhere else
/// the batch is one write and the zeros are others, as they always were
/// (DX11324).
///
/// A write that fails can leave any first part of itself, to the byte. Had
/// the zeros gone over what an unfinished batch left where the next batch
/// header goes, a part of them could leave that header zeros up to some
/// byte and the batch's bytes after it: neither zeros nor anything a
/// crash leaves, which the next open reads as damage. So the bytes where a
/// header would go are kept by the first step and become zeros in two
/// more, after it: first the last of them, then all, each write synced
/// before the next. Whatever part of any of these writes reaches the disk,
/// the end of the log reads as it did. A write that fails is followed by a
/// sync, so that what it left is not a write on its way when a crash comes,
/// which could leave the sector it stopped in as noise (D509).
///
/// While those bytes hold a header, whole or one a write stopped inside of,
/// the end of the log is there only if zeros follow what its batch left,
/// from `zeros_from` (D132). A crash in the middle of a write of zeros over
/// zeros can still leave a block of it as noise on a disk that writes in
/// blocks, and the next open would refuse a log that lost nothing. So the
/// first step reaches no further than the units that hold where the header
/// goes and what its batch left, up to `zeros_from`, and is synced. The
/// zeros after that go out last, once the header is zeros and durable so,
/// whatever reading it showed: after a sync that failed, the cache can show
/// zeros where the disk still holds a header.
///
/// What these writes put again where it was holds acknowledged records, and
/// a crash in the middle of a write can leave the units it covers as noise
/// on a disk that writes in blocks, whatever the bytes written. So the
/// caller first keeps a copy of everything from the start of the unit
/// `from` is in to `tail`, and drops it once these writes are durable
/// (D511).
///
/// Where the last batch's padding is not zero, from `padding` to `tail`, the
/// first write puts zeros there: the batch is whole, and its padding is what
/// the log's readers check (D512).
#[allow(clippy::too_many_arguments)]
fn settle_tail(
    file: &mut dyn File,
    from: u64,
    tail: u64,
    paddings: &[(u64, u64)],
    zeros_from: Option<u64>,
    size: u64,
    align: u64,
    header: usize,
    kind: SegKind,
) -> io::Result<()> {
    let settled = if kind == SegKind::Reused {
        settle_in_steps_reused(file, from, tail, paddings, size, align)
    } else {
        settle_in_steps(file, from, tail, paddings, zeros_from, size, align, header)
    };
    if settled.is_err() {
        // What the failure is reported for, not this.
        let _ = file.sync();
    }
    settled
}

/// Settles the tail of a reused (kind-1) format-5 segment in three synced
/// phases: clear the keyed magic (`bytes 44..48`) at `tail`, clear all 48
/// bytes of the slot while leaving bytes past the slot untouched so a torn
/// all-zero body cannot pass its checksum as a damaged magic, and finally wipe
/// from `tail` to `size` with zeros.
fn settle_in_steps_reused(
    file: &mut dyn File,
    from: u64,
    tail: u64,
    paddings: &[(u64, u64)],
    size: u64,
    align: u64,
) -> io::Result<()> {
    let slot_end = size.min(tail + FRAME_HEADER as u64);
    let has_slot = (slot_end - tail) as usize == FRAME_HEADER;
    let unit_start = if align > 1 { tail - tail % align } else { tail };
    let unit_end = if align > 1 {
        size.min(slot_end.next_multiple_of(align))
    } else {
        slot_end
    };
    let rewrite_start = if align > 1 { from - from % align } else { from };
    let mut last_bytes = vec![0u8; (tail - rewrite_start) as usize];
    if read_full(file, rewrite_start, &mut last_bytes)? < last_bytes.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    for &(pad_start, pad_end) in paddings {
        last_bytes[(pad_start - rewrite_start) as usize..(pad_end - rewrite_start) as usize]
            .fill(0);
    }
    if unit_start > rewrite_start {
        file.write_at(
            rewrite_start,
            &last_bytes[..(unit_start - rewrite_start) as usize],
        )?;
        file.sync()?;
    }
    if has_slot {
        let mut unit = vec![0u8; (unit_end - unit_start) as usize];
        if read_full(file, unit_start, &mut unit)? < (slot_end - unit_start) as usize {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let before = (tail - unit_start) as usize;
        if before > 0 {
            unit[..before].copy_from_slice(&last_bytes[(unit_start - rewrite_start) as usize..]);
        }
        if unit[before..before + FRAME_HEADER].iter().any(|b| *b != 0) {
            unit[before + FRAME_HEADER - 4..before + FRAME_HEADER].fill(0);
            file.write_at(unit_start, &unit)?;
            file.sync()?;
        }
        // Always write and sync the zeroed slot even if the page cache already
        // displays zeros after an earlier failed sync.
        unit[before..before + FRAME_HEADER].fill(0);
        file.write_at(unit_start, &unit)?;
        file.sync()?;
        unit[before..].fill(0);
        file.write_at(unit_start, &unit)?;
        if unit_end < size {
            write_zeros(file, unit_end, size, &[], tail)?;
        }
        file.sync()?;
    } else {
        let wipe_len = (size - unit_start) as usize;
        let mut unit = vec![0u8; wipe_len];
        let before = (tail - unit_start) as usize;
        if before > 0 {
            unit[..before].copy_from_slice(&last_bytes[(unit_start - rewrite_start) as usize..]);
        }
        if !unit.is_empty() {
            file.write_at(unit_start, &unit)?;
            file.sync()?;
        }
    }
    Ok(())
}

/// The writes of [`settle_tail`].
#[allow(clippy::too_many_arguments)]
fn settle_in_steps(
    file: &mut dyn File,
    from: u64,
    tail: u64,
    paddings: &[(u64, u64)],
    zeros_from: Option<u64>,
    size: u64,
    align: u64,
    header: usize,
) -> io::Result<()> {
    const STEP: u64 = 1 << 20;
    let to_unit = |at: u64| {
        if align > 1 {
            at.next_multiple_of(align)
        } else {
            at
        }
    };
    // What lies where the next batch header would be. Where there is room
    // for one and it is not zeros, the first step keeps it.
    let torn_end = size.min(tail + header as u64);
    let mut torn = vec![0u8; (torn_end - tail) as usize];
    let mut got = 0;
    while got < torn.len() {
        let n = file.read_at(tail + got as u64, &mut torn[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if torn.len() < header {
        torn.fill(0);
    }
    // How far the first step reaches: the units that hold where the next
    // header goes, and what a torn batch whose header is there left, up to
    // where the zeros after it had to start.
    let kept_end = size.min(to_unit(torn_end).max(zeros_from.map_or(0, to_unit)));
    // Where the first write starts, and where it ends and the zeros that
    // are writes of their own start.
    let rewrite_start = if align > 1 { from - from % align } else { from };
    let (start, first_end) = if align > 1 && !tail.is_multiple_of(align) {
        (rewrite_start, kept_end.min((tail / STEP + 1) * STEP))
    } else {
        (rewrite_start, tail)
    };
    let held = (tail - start) as usize;
    let mut first = vec![0u8; (first_end - start) as usize];
    let mut got = 0;
    while got < held {
        let n = file.read_at(start + got as u64, &mut first[got..held])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n;
    }
    for &(pad_start, pad_end) in paddings {
        first[(pad_start - start) as usize..(pad_end - start) as usize].fill(0);
    }
    overlay(&mut first, start, &torn, tail);
    file.write_at(start, &first)?;
    write_zeros(file, first_end, kept_end, &torn, tail)?;
    file.sync()?;
    if torn.iter().any(|b| *b != 0) {
        // The unit or units that hold where the header would be, written
        // from the start of the first of them with what the first step
        // left before `tail`.
        let (unit_start, unit_end) = if align > 1 {
            (
                tail - tail % align,
                size.min(torn_end.next_multiple_of(align)),
            )
        } else {
            (tail, torn_end)
        };
        let mut unit = vec![0u8; (unit_end - unit_start) as usize];
        let before = (tail - unit_start) as usize;
        unit[..before].copy_from_slice(&first[(unit_start - start) as usize..held]);
        // A header whose last byte is zero is one a write stopped inside
        // of, whatever came before that byte, and the zeros after it are
        // the end of the log.
        if torn[header - 1] != 0 {
            unit[before..before + header - 1].copy_from_slice(&torn[..header - 1]);
            file.write_at(unit_start, &unit)?;
            file.sync()?;
            unit[before..before + header - 1].fill(0);
        }
        file.write_at(unit_start, &unit)?;
        file.sync()?;
    }
    // Where the next header would be is zeros now, and durable so: noise
    // after it is no longer read as damage.
    if kept_end < size {
        write_zeros(file, kept_end, size, &[], tail)?;
        file.sync()?;
    }
    Ok(())
}

/// Writes zeros from `from` to `to`, megabyte by megabyte, but for the
/// bytes of `kept`, which stand for those from `kept_at` on: those go out
/// as they are.
fn write_zeros(
    file: &mut dyn File,
    from: u64,
    to: u64,
    kept: &[u8],
    kept_at: u64,
) -> io::Result<()> {
    const STEP: u64 = 1 << 20;
    let mut zeros = vec![0u8; STEP.min(to.saturating_sub(from)) as usize];
    let mut at = from;
    while at < to {
        let n = zeros.len().min((to - at) as usize);
        let chunk = &mut zeros[..n];
        let overlaid = overlay(chunk, at, kept, kept_at);
        file.write_at(at, chunk)?;
        if overlaid {
            chunk.fill(0);
        }
        at += n as u64;
    }
    Ok(())
}

/// Copies into `buf`, which stands for the bytes of a file from `at` on,
/// those of `bytes`, which stand for the bytes from `bytes_at` on, where the
/// two overlap, and says whether they do.
fn overlay(buf: &mut [u8], at: u64, bytes: &[u8], bytes_at: u64) -> bool {
    let from = at.max(bytes_at);
    let to = (at + buf.len() as u64).min(bytes_at + bytes.len() as u64);
    if from >= to {
        return false;
    }
    let (b, s, n) = (
        (from - at) as usize,
        (from - bytes_at) as usize,
        (to - from) as usize,
    );
    buf[b..b + n].copy_from_slice(&bytes[s..s + n]);
    true
}

/// Whether the bytes where a batch header of `seal`'s format goes at
/// `offset` in `file` are noise (D510).
fn noise_at(file: &dyn File, offset: u64, seal: Seal) -> io::Result<bool> {
    let mut h = vec![0u8; seal.format.frame_header()];
    let mut got = 0;
    while got < h.len() {
        let n = file.read_at(offset + got as u64, &mut h[got..])?;
        if n == 0 {
            return Ok(false);
        }
        got += n;
    }
    Ok(noise(&h, seal))
}

/// The blocks a disk writes whole, or leaves as noise whole when a crash
/// cuts a write short: 4 KiB, the least write unit of any file. A larger
/// unit is several of them.
const BLOCK: u64 = zr_io::MIN_WRITE_UNIT as u64;

/// Whether what a torn batch whose header is at `offset` left is the end of
/// the log, on a write unit `unit` of several blocks, where zeros had to
/// start at `at` inside the unit of the header: zeros from `at` to the end
/// of its block and from the end of the unit to `size`, whatever the other
/// blocks of the unit hold, and no batch at `next` or after from `at` on.
fn zeros_around_the_unit(
    file: &dyn File,
    at: u64,
    offset: u64,
    unit: u64,
    size: u64,
    next: Lsn,
    seal: Seal,
) -> io::Result<bool> {
    let unit_end = size.min((offset / unit + 1) * unit);
    if at >= unit_end {
        return Ok(false);
    }
    let block_end = unit_end.min((at / BLOCK + 1) * BLOCK);
    Ok(last_data(file, at, block_end)?.is_none()
        && last_data(file, unit_end, size)?.is_none()
        && !hole_is_damage(file, at, size, next, &[seal])?)
}

/// Start offset of the tail rewrite window `[L - c_L ..= L]` derived from the
/// recorded start offsets of the last whole batches in the segment and `c_L`
/// (`last_in_flight`) of the final whole batch `L`.
fn window_start(starts: &VecDeque<u64>, last_in_flight: u8) -> u64 {
    if starts.is_empty() {
        return 0;
    }
    let idx = starts.len().saturating_sub(1 + usize::from(last_in_flight));
    starts[idx]
}

/// Rejects any earlier whole batch with non-zero padding once a later whole
/// batch proves it was already durable when that later batch began (or after a
/// close in order, when nothing remained in flight).
fn check_window_paddings(
    format: Format,
    closed: bool,
    batch_index: u64,
    batch_in_flight: u8,
    paddings: &[(u64, u64, u64, Lsn)],
) -> Result<(), LogError> {
    for &(p_idx, _, _, p_first) in paddings {
        let dist = batch_index.saturating_sub(p_idx);
        if closed || format != Format::V5 || u64::from(batch_in_flight) < dist {
            return Err(corrupt(p_first, "batch padding is not zero"));
        }
    }
    Ok(())
}

/// Where the last segment ends.
struct End {
    file: Box<dyn File>,
    /// Just after the last whole batch: where the next one goes.
    offset: u64,
    /// Where the tail rewrite window starts (`L - c_L`), the segment's header
    /// counting as part of its first batch. At `K = 1`, `c_L = 0` so this is
    /// the start of the last whole batch `L`.
    last_start: u64,
    /// The position after the last record.
    next: Lsn,
    /// The chain hash of the last whole batch, or the anchor the header
    /// names if the segment holds none. Zero in format 1.
    chain: u64,
    /// Whether a close in order left the log ending exactly here, so that
    /// everything up to here is durable and everything after it is the
    /// durable zeros of a preparation or of an earlier open (D201).
    trusted: bool,
    /// Byte ranges `(pad_start, pad_end)` inside the rewrite window whose
    /// padding is not zero: the open rewrites them as zeros (D512 extended to
    /// the in-flight window).
    paddings: Vec<(u64, u64)>,
    /// Where zeros had to start, after what a torn batch left at `offset`,
    /// for it to be the end of the log (D132), when that was the test.
    zeros_from: Option<u64>,
    /// The sealed batches after the hole at `offset` that the open cuts off
    /// with it, when there are any: only with more than one write in flight.
    cut: Option<Discarded>,
}

/// Reads the last segment through to its last whole batch, checking that
/// each batch continues the chain of the one before, from the anchor in the
/// segment's header on.
///
/// What lies after the last whole batch is searched for a batch that goes on
/// from it, under the segment's seal: in a keyed segment, bytes that a
/// record of the torn batch holds are not one (DX11310).
///
/// In a segment whose batches all end on its files' write unit, the next
/// batch starts on the unit, and a crash while it was being written can have
/// left each unit it was going into as noise, with no sector of it written
/// or kept whole, on a disk that writes in blocks. Noise where its header
/// goes is the end of the log, as long as no batch that goes on from it
/// follows, whatever follows it, and no close in order says the log ended
/// there (D510).
///
/// On a unit of several blocks, as a page of 16 KiB over blocks of 4 KiB,
/// each write over the unit of a torn header covers all of it, the open's
/// own steps among them (D509), and a crash in the middle of one can leave
/// any other block of the unit as noise while the block of the header holds
/// a header a write stopped inside of. In a segment whose batches all end on
/// the unit, nothing but the torn batch lies in that unit. So where zeros
/// had to start inside it, they are looked for to the end of the block they
/// start in and from the end of the unit on, and the other blocks of the
/// unit may hold anything, as long as no batch that goes on from the log
/// lies there, and no close in order says the log ended there: after one,
/// no write was in flight, and that is damage. A header written whole and
/// damaged since in its last byte mostly still has its body after it in its
/// own block, and is reported. The exception, of the same class as the
/// zeros of D132: after a crash, a last batch whose header fails its
/// checks, damaged anywhere in it, its magic included, and ends in a zero
/// byte, the top byte of its checksum, whether the damage zeroed it or it
/// was zero already, as it is in about one header in 256, and whose body is
/// zeros to the end of the 4 KiB block its header starts in, its first
/// 4,048 bytes (3,984 where it is a segment's first batch, after the
/// segment's header; 4,064 and 4,000 under the 32-byte header of format 1),
/// is taken as torn, whatever the rest of its unit holds, as long as zeros
/// follow that unit to the end of the segment and no batch that goes on
/// from it lies after the header.
///
/// A batch whose header and body pass their checksums is whole, whatever its
/// padding holds: a crash or a bit that rotted can leave padding that is not
/// zero. Where it is the last whole batch it is kept, and the open writes
/// its padding as zeros; with a whole batch after it, it is damage (D512).
fn closed_matches(closed: Option<Closed>, seq: u64, offset: u64, next: Lsn) -> bool {
    closed.is_some_and(|c| {
        c.seq == seq && c.tail == offset && c.last.0.checked_add(1) == Some(next.0)
    })
}

/// Rejects a slot in a reused (kind-1) segment `seq` that carries a sealed
/// batch header of another live or pooled segment: either a kind-1 header for
/// any other sequence number listed in the directory (`.seg` or `.pool`), or a
/// kind-0 (`ZRB3`) header whose first position is at or above `oldest_first`,
/// the first position of the oldest live `.seg` segment.
fn check_listed_header(
    raw: &[u8; FRAME_HEADER],
    seq: u64,
    next: Lsn,
    secret: LogSecret,
    listed: &[u64],
    oldest_first: Lsn,
) -> Result<(), LogError> {
    let tail_magic = &raw[FRAME_HEADER - 4..FRAME_HEADER];
    for &other in listed {
        if other == seq {
            continue;
        }
        let seal = Seal::reused(secret, other);
        if tail_magic == seal.magic()
            && matches!(peek_frame(raw, seal), Peek::Header(_) | Peek::Wrong(_))
        {
            return Err(corrupt(
                next,
                format!("found a batch header of segment {other}"),
            ));
        }
    }
    let plain = Seal::new(Format::V5, secret);
    if let Peek::Header(h) = peek_frame(raw, plain)
        && h.first >= oldest_first
    {
        return Err(corrupt(
            next,
            format!("found a batch that starts at {}", h.first),
        ));
    }
    Ok(())
}

/// Scans a reused (kind-1) format-5 last segment using the four-class slot
/// rule without requiring zeros after the tail.
fn find_end_reused(
    dir: &dyn Dir,
    info: SegInfo,
    closed: Option<Closed>,
    secret: LogSecret,
    listed: &[u64],
    oldest_first: Lsn,
) -> Result<End, LogError> {
    let seal = Seal::of_segment(info.format, info.kind, secret, info.seq);
    let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?, seal);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    let mut starts: VecDeque<u64> = VecDeque::with_capacity(MAX_WRITES_IN_FLIGHT);
    let mut last_in_flight = 0u8;
    let mut batch_index = 0u64;
    let mut trusted = false;
    let mut paddings: Vec<(u64, u64, u64, Lsn)> = Vec::new();
    let mut cut = None;
    loop {
        if offset + FRAME_HEADER as u64 > info.size {
            trusted = closed_matches(closed, info.seq, offset, next);
            break;
        }
        let Some(slice) = reader.read_bytes(offset, FRAME_HEADER, info.size)? else {
            return Err(corrupt(next, "segment is shorter than its header says"));
        };
        let mut raw = [0u8; FRAME_HEADER];
        raw.copy_from_slice(slice);
        let mut checked_listed = false;
        if raw[FRAME_HEADER - 4..FRAME_HEADER] == seal.magic() {
            match peek_frame(&raw, seal) {
                Peek::Header(hdr) => {
                    if hdr.first >= info.first {
                        let body_at = offset + FRAME_HEADER as u64;
                        let whole_u64 = u64::from(hdr.body_len) + u64::from(hdr.pad);
                        let end = body_at.saturating_add(whole_u64);
                        if end > info.size {
                            return Err(corrupt(next, "batch runs past the end of its segment"));
                        }
                        let body_len = hdr.body_len as usize;
                        let whole = usize::try_from(whole_u64)
                            .map_err(|_| corrupt(next, "batch runs past the end of its segment"))?;
                        let Some(data) = reader.read_bytes(body_at, whole, info.size)? else {
                            return Err(corrupt(next, "segment is shorter than its header says"));
                        };
                        let body = &data[..body_len];
                        if crc32c(body) == hdr.body_crc {
                            if !check_body(body, hdr.count) {
                                return Err(corrupt(next, "batch body is not framed records"));
                            }
                            let padded = (!data[body_len..].iter().all(|b| *b == 0))
                                .then_some(body_at + body_len as u64);
                            check_window_paddings(
                                info.format,
                                closed.is_some(),
                                batch_index,
                                hdr.in_flight,
                                &paddings,
                            )?;
                            let batch = Batch {
                                first: hdr.first,
                                count: hdr.count,
                                view: hdr.view,
                                parent: hdr.parent,
                                hash: batch_chain_hash(
                                    hdr.parent,
                                    hdr.view,
                                    hdr.first.0,
                                    hdr.count,
                                    hdr.body_crc,
                                ),
                                end,
                                in_flight: hdr.in_flight,
                                max_in_flight: hdr.max_in_flight,
                            };
                            if let Some(why) = batch.out_of_place(info.format, next, chain) {
                                return Err(corrupt(next, why));
                            }
                            if let Some(at) = padded {
                                paddings.push((batch_index, at, batch.end, next));
                            }
                            let start = if offset == SEG_HEADER as u64 {
                                0
                            } else {
                                offset
                            };
                            if starts.len() == MAX_WRITES_IN_FLIGHT {
                                starts.pop_front();
                            }
                            starts.push_back(start);
                            last_in_flight = hdr.in_flight;
                            batch_index += 1;
                            offset = batch.end;
                            next = Lsn(next.0 + u64::from(batch.count));
                            chain = batch.hash;
                            continue;
                        }
                    }
                    // Class 1 with an earlier-life position or a torn body: hole.
                }
                Peek::Wrong(why) => return Err(corrupt(next, why)),
                Peek::Bad(why) => {
                    // Class 2: keyed magic intact and seal failed -> damage,
                    // except a split across a 512-byte sector with one side zero.
                    if !sector_split_zero(&raw, offset) {
                        return Err(corrupt(next, why));
                    }
                }
                Peek::End => {}
            }
        } else {
            let mut mended = raw;
            mended[FRAME_HEADER - 4..FRAME_HEADER].copy_from_slice(&seal.magic());
            match peek_frame(&mended, seal) {
                Peek::Wrong(why) => return Err(corrupt(next, why)),
                Peek::Header(hdr) => {
                    // Class 3: damaged magic (3a, refused) if body checks out,
                    // or a write stopped inside the last four bytes (3b, hole).
                    let body_at = offset + FRAME_HEADER as u64;
                    let end = body_at
                        .checked_add(u64::from(hdr.body_len))
                        .and_then(|e| e.checked_add(u64::from(hdr.pad)));
                    if end.is_some_and(|e| e <= info.size)
                        && let Some(body) =
                            reader.read_bytes(body_at, hdr.body_len as usize, info.size)?
                        && crc32c(body) == hdr.body_crc
                        && check_body(body, hdr.count)
                    {
                        return Err(corrupt(next, "not a batch header"));
                    }
                }
                Peek::End | Peek::Bad(_) => {
                    check_listed_header(&raw, info.seq, next, secret, listed, oldest_first)?;
                    checked_listed = true;
                    // Class 4: trusted without reading further after a matching
                    // close in order; otherwise a hole.
                    if closed_matches(closed, info.seq, offset, next) {
                        trusted = true;
                        break;
                    }
                }
            }
        }
        if !checked_listed {
            check_listed_header(&raw, info.seq, next, secret, listed, oldest_first)?;
        }
        // Hole at `offset`: after a close in order, nothing was in flight so
        // any later header is damage; after a crash, damage when any sealed
        // header of this segment's life after `offset` proves `next` was
        // already durable (`c_m <= n`).
        let damaged = if closed.is_some() {
            batch_after(reader.file(), offset + 1, info.size, next, &[seal])?
        } else {
            hole_is_damage(reader.file(), offset + 1, info.size, next, &[seal])?
        };
        if damaged {
            return Err(corrupt(
                next,
                "a batch is missing, and the log goes on after it",
            ));
        }
        cut = sealed_after(reader.file(), offset + 1, info.size, next, &[seal])?;
        break;
    }
    if !paddings.is_empty() {
        trusted = false;
    }
    Ok(End {
        file: reader.into_file(),
        offset,
        last_start: window_start(&starts, last_in_flight),
        next,
        chain,
        trusted,
        paddings: paddings.into_iter().map(|(_, s, e, _)| (s, e)).collect(),
        zeros_from: None,
        cut,
    })
}

fn find_end(
    dir: &dyn Dir,
    info: SegInfo,
    closed: Option<Closed>,
    secret: LogSecret,
    listed: &[u64],
    oldest_first: Lsn,
) -> Result<End, LogError> {
    if info.kind == SegKind::Reused {
        return find_end_reused(dir, info, closed, secret, listed, oldest_first);
    }
    let seal = Seal::of_segment(info.format, info.kind, secret, info.seq);
    let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?, seal);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    // Start offsets of the last `MAX_WRITES_IN_FLIGHT` whole batches. The
    // segment header counts as part of its first batch: they were one write.
    let mut starts: VecDeque<u64> = VecDeque::with_capacity(MAX_WRITES_IN_FLIGHT);
    let mut last_in_flight = 0u8;
    let mut last_max_in_flight = 0u8;
    let mut batch_index = 0u64;
    let mut trusted = false;
    // The write unit, while every batch so far ends on it.
    let unit = unit_of(reader.file())?;
    let mut on_unit = unit > 1;
    // Whole batches in the current in-flight window whose padding is not zero:
    // `(batch_index, pad_start, pad_end, first_lsn)`.
    let mut paddings: Vec<(u64, u64, u64, Lsn)> = Vec::new();
    // Where zeros had to start after a torn batch, for it to be the end.
    let mut torn_zeros = None;
    // The sealed batches after the hole that the open cuts off with it.
    let mut cut = None;
    loop {
        let (batch, padded) = match reader.scan(offset, info.size)? {
            Scan::Frame(batch) => (batch, None),
            Scan::Padded { batch, padding: at } => (batch, Some(at)),
            Scan::End => {
                // A record naming the last position there is names no
                // position after it (D475).
                trusted = closed.is_some_and(|c| {
                    c.seq == info.seq && c.tail == offset && c.last.0.checked_add(1) == Some(next.0)
                });
                // Zeros where the next header would be. They are the end of
                // the log unless a later header proves this hole was durable
                // when that later batch began (at `K = 1`, any later header).
                let file = reader.file();
                if !trusted && last_data(file, offset, info.size)?.is_some() {
                    let damaged = if closed.is_some() {
                        batch_after(file, offset, info.size, next, &[seal])?
                    } else {
                        hole_is_damage(file, offset, info.size, next, &[seal])?
                    };
                    if damaged {
                        return Err(corrupt(
                            next,
                            "a batch is missing, and the log goes on after it",
                        ));
                    }
                    cut = sealed_after(file, offset, info.size, next, &[seal])?;
                }
                break;
            }
            Scan::Bad { why, torn } => {
                // A batch that did not reach the disk whole before a crash
                // is the end of the log. Anything else is damage to records
                // that were acknowledged, and is never cut off quietly.
                let is_tail = match torn {
                    Torn::No => false,
                    Torn::Maybe {
                        zeros_from,
                        batch_from,
                        max_in_flight,
                    } => {
                        let file = reader.file();
                        // Zeros are required whenever the hole ran alone: its
                        // own sealed header carries `k = 0`, or (when its
                        // header is unreadable) it is the segment's first
                        // batch, the prior whole batch carries `k = 0`, or the
                        // segment predates format 5. After a close in order,
                        // nothing was in flight so zeros stay required.
                        let hole_k = match max_in_flight {
                            Some(k) => k,
                            None if info.format == Format::V5 && offset > SEG_HEADER as u64 => {
                                last_max_in_flight
                            }
                            None => 0,
                        };
                        let require_zeros = hole_k == 0 || closed.is_some();
                        let zeros = if require_zeros {
                            match zeros_from {
                                Some(at) => {
                                    last_data(file, at, info.size)?.is_none()
                                        || (on_unit
                                            && unit > BLOCK
                                            && closed.is_none()
                                            && zeros_around_the_unit(
                                                file, at, offset, unit, info.size, next, seal,
                                            )?)
                                }
                                None => true,
                            }
                        } else {
                            true
                        };
                        let search_from = if require_zeros {
                            batch_from
                        } else {
                            batch_from.or(zeros_from).or_else(|| offset.checked_add(1))
                        };
                        let no_batch = match search_from {
                            Some(at) if closed.is_some() => {
                                !batch_after(file, at, info.size, next, &[seal])?
                            }
                            Some(at) => !hole_is_damage(file, at, info.size, next, &[seal])?,
                            None => true,
                        };
                        if zeros && no_batch && require_zeros {
                            torn_zeros = zeros_from;
                        }
                        zeros && no_batch
                    }
                };
                let is_tail = is_tail || {
                    let file = reader.file();
                    on_unit
                        && closed.is_none()
                        && offset.is_multiple_of(unit)
                        && noise_at(file, offset, seal)?
                        && !hole_is_damage(file, offset, info.size, next, &[seal])?
                };
                if !is_tail {
                    return Err(corrupt(next, why));
                }
                // Past the batch taken for a torn write: its own header, if it
                // has one, starts at `next`.
                cut = sealed_after(reader.file(), offset + 1, info.size, next, &[seal])?;
                break;
            }
        };
        // A batch whose checksums pass is whole, so no crash left it: one
        // that is out of place is damage (D296), and so is non-zero padding on
        // any earlier batch that was already durable when this batch began.
        check_window_paddings(
            info.format,
            closed.is_some(),
            batch_index,
            batch.in_flight,
            &paddings,
        )?;
        if let Some(why) = batch.out_of_place(info.format, next, chain) {
            return Err(corrupt(next, why));
        }
        if let Some(at) = padded {
            paddings.push((batch_index, at, batch.end, next));
        }
        let start = if offset == SEG_HEADER as u64 {
            0
        } else {
            offset
        };
        if starts.len() == MAX_WRITES_IN_FLIGHT {
            starts.pop_front();
        }
        starts.push_back(start);
        last_in_flight = if info.format == Format::V5 {
            batch.in_flight
        } else {
            0
        };
        last_max_in_flight = if info.format == Format::V5 {
            batch.max_in_flight
        } else {
            0
        };
        batch_index += 1;
        offset = batch.end;
        next = Lsn(next.0 + batch.count as u64);
        chain = batch.hash;
        on_unit &= offset.is_multiple_of(unit);
    }
    // The open writes the padding again only where the log is not trusted.
    if !paddings.is_empty() {
        trusted = false;
    }
    Ok(End {
        file: reader.into_file(),
        offset,
        last_start: window_start(&starts, last_in_flight),
        next,
        chain,
        trusted,
        paddings: paddings.into_iter().map(|(_, s, e, _)| (s, e)).collect(),
        zeros_from: torn_zeros,
        cut,
    })
}

impl Wal {
    /// Opens the log in `dir`, creating it if the directory holds none.
    ///
    /// A torn last batch is cut off and what follows it is wiped. Damage
    /// anywhere else in the segment headers or in the last segment is an
    /// error, zeros included where a batch that goes on from them follows
    /// (D132), and so is a batch of the last segment that does not continue
    /// the chain, or a last segment that does not continue the chain of the
    /// segment before it, whose batch headers are read for that. Damage
    /// inside older segments, and a chain broken between them, are found
    /// when they are read (D296). The last batch found is written and
    /// synced again, so that it is durable even if the sync that should have
    /// made it so had failed.
    ///
    /// After a close in order none of that is needed, and none of it is
    /// done: the end of the log and the segment prepared after it are taken
    /// as the close left them (D201). Unless the log is empty and its first
    /// segment has no header yet, such an open writes nothing but any
    /// prepared segment other than the one the close recorded as ready at
    /// the size the log is opened with, which is emptied, synced and removed
    /// as at any open. The record of the close goes before anything is
    /// written, emptied before it is removed (DX20308): at the open if the
    /// open writes, and otherwise at the first append, so that an open with
    /// no append after it changes nothing. A log that ends below
    /// the position the close recorded is an error, whatever its segments
    /// show (DX20305).
    ///
    /// A log of an earlier format opens as it is, and goes on in the format
    /// that is written from its next batch on, in a new segment (D293, D294,
    /// DX11316).
    ///
    /// A log this creates has no secret of its own: its batch headers are
    /// sealed with [`LogSecret::PUBLIC`], which anyone can do. That is
    /// enough where no client chooses the bytes of a record, as in tests.
    /// Where one does, create the log with [`Wal::open_with_secret`]
    /// (DX11313).
    pub fn open(dir: Arc<dyn Dir>, cfg: WalConfig) -> Result<Wal, LogError> {
        Wal::open_with_secret(dir, cfg, LogSecret::PUBLIC)
    }

    /// Opens the log in `dir` as [`Wal::open_with_secret`] does, but keeps
    /// the damage it finds inside the segment before the last, rather than
    /// refuse to open: a batch header that fails its check, zeros or the end
    /// of the file where one should be, or a batch out of its place. Of the
    /// segments before the last, the open reads only the batch headers of
    /// that one, up to the first damage: the others are checked when they
    /// are read (D296). What it keeps is [`Log::damage_at_open`], with the
    /// position a snapshot must reach to cover it: the last position before
    /// the last segment. Whoever opens the log so decides whether to go on
    /// from such a snapshot, or to refuse with the error the other open
    /// gives.
    ///
    /// Everything else it refuses as the other open does: a damaged segment
    /// header, a segment before the last that runs past where the last
    /// starts (D481), a last segment that does not continue the chain of the
    /// one before it (D296), damage in the last segment, and errors of the
    /// disk. The first two put the last segment itself in doubt, which no
    /// snapshot covers. What it writes is what the other open writes on the
    /// same log without the damage: nothing in the segment before the last.
    /// Readers that read that segment meet the damage there, as an error.
    pub fn open_deferring(
        dir: Arc<dyn Dir>,
        cfg: WalConfig,
        secret: LogSecret,
    ) -> Result<Wal, LogError> {
        Wal::opened(dir, cfg, secret, true, Lsn::ZERO)
    }

    /// Opens the log in `dir` as [`Wal::open_deferring`] does, refusing with
    /// [`LogError::Corrupt`] before modifying any file if the recovered log end
    /// lies below `floor` (the last position the caller knows was acknowledged).
    pub fn open_deferring_at_least(
        dir: Arc<dyn Dir>,
        cfg: WalConfig,
        secret: LogSecret,
        floor: Lsn,
    ) -> Result<Wal, LogError> {
        Wal::opened(dir, cfg, secret, true, floor)
    }

    /// Opens the log in `dir` as [`Wal::open`] does, creating it with
    /// `secret` if the directory holds none.
    ///
    /// The secret is to be 64 bits drawn at random that no client can learn
    /// or guess; the log draws nothing itself. It is written into the header
    /// of each segment and every batch header is sealed with it, so that a
    /// record whose bytes form a batch header is never taken for one of the
    /// log's batches when a torn tail is told from damage (DX11310).
    ///
    /// A log that has a secret keeps it: `secret` is then not used, and may
    /// be drawn anew at every open. It is used when the log is created, and
    /// when a log of an earlier format, which has none, starts its first
    /// segment of this one (DX11312, DX11316).
    pub fn open_with_secret(
        dir: Arc<dyn Dir>,
        cfg: WalConfig,
        secret: LogSecret,
    ) -> Result<Wal, LogError> {
        Wal::opened(dir, cfg, secret, false, Lsn::ZERO)
    }

    /// Opens the log in `dir` as [`Wal::open_with_secret`] does, refusing with
    /// [`LogError::Corrupt`] before modifying any file if the recovered log end
    /// lies below `floor` (the last position the caller knows was acknowledged).
    pub fn open_at_least(
        dir: Arc<dyn Dir>,
        cfg: WalConfig,
        secret: LogSecret,
        floor: Lsn,
    ) -> Result<Wal, LogError> {
        Wal::opened(dir, cfg, secret, false, floor)
    }

    /// The open of both: one that `keeps` the damage inside the segment
    /// before the last, or one that refuses it.
    fn opened(
        dir: Arc<dyn Dir>,
        cfg: WalConfig,
        secret: LogSecret,
        keeps: bool,
        floor: Lsn,
    ) -> Result<Wal, LogError> {
        if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&cfg.segment_size) {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segment size out of range",
            )));
        }
        if !(1..=MAX_WRITES_IN_FLIGHT).contains(&cfg.writes_in_flight) {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "writes_in_flight is {}; must be between 1 and {MAX_WRITES_IN_FLIGHT}",
                    cfg.writes_in_flight
                ),
            )));
        }
        let names = dir.list()?;
        // A copy that an open kept of what it was writing again at the end
        // of the log: that open stopped before the writes were durable, and
        // a crash in the middle of one can have left a block of it as noise.
        // The copy goes back where it was before anything reads the log. A
        // copy that is not whole was cut short before anything was written
        // again, and is only removed (D511).
        let mut put_back_copy = false;
        if names.iter().any(|n| n == COPY_NAME) {
            let record = read_copy(&*dir)?;
            if let Some(copy) = Rewrite::decode(&record) {
                put_back(&*dir, &names, &record, &copy)?;
                put_back_copy = true;
            }
        }
        // What a close in order recorded. It is trusted only if the log ends
        // exactly where it says, and it is gone before anything is written.
        let marked = names.iter().any(|n| n == CLOSED_NAME);
        let closed = if marked { read_closed(&*dir)? } else { None };
        let mut seqs: Vec<u64> = names.iter().filter_map(|n| parse_segment_name(n)).collect();
        seqs.sort_unstable();
        let mut pool_seqs: Vec<u64> = names.iter().filter_map(|n| parse_pool_name(n)).collect();
        pool_seqs.sort_unstable();
        let mut listed = Vec::with_capacity(seqs.len() + pool_seqs.len());
        listed.extend_from_slice(&seqs);
        listed.extend_from_slice(&pool_seqs);
        listed.sort_unstable();
        listed.dedup();
        let has_pool = !pool_seqs.is_empty();
        let reuse_on = cfg.reuse_segments > 0 || has_pool;

        let mut valid: Vec<SegInfo> = Vec::new();
        // The first segment that names a cluster, and the cluster.
        let mut cluster: Option<(u64, u64)> = None;
        // The first keyed segment, and the secret it carries: the log's.
        let mut keyed: Option<(u64, LogSecret)> = None;
        // Unwritten segment numbers above the log, and the earlier segment
        // number carried in its header if it was a renamed pool file.
        let mut blank: Vec<(u64, Option<u64>)> = Vec::new();
        // Segments a close in order found prepared and unwritten:
        // `(seq, header_bytes_read, header_all_zero, position_bound, check_reused)`.
        let mut unread: Vec<(u64, u64, bool, Lsn, bool)> = Vec::new();
        // Files without a byte, below every segment that has a header and
        // every prepared one. If a segment with a header follows them, they
        // are segments that a release emptied and whose removal did not
        // reach the disk, or was not made (DX11322).
        let mut emptied: Vec<u64> = Vec::new();
        // The first segment without a header whose file still holds its
        // bytes: one prepared and not yet emptied for its removal.
        let mut prepared: Option<u64> = None;
        for seq in seqs {
            let file = dir.open(&segment_name(seq))?;
            if valid.is_empty() && blank.is_empty() && file.len()? == 0 {
                emptied.push(seq);
                continue;
            }
            let mut head = [0u8; SEG_HEADER];
            let mut got = 0;
            while got < SEG_HEADER {
                let n = file.read_at(got as u64, &mut head[got..])?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            // A header of a format a later build writes, which nothing here
            // can read. It is named for what it is, and left as it is:
            // taken for damage, or for a first write that stopped inside the
            // header, it would be misreported or removed (DX20303).
            if let Some(number) = unknown_format(&head[..got]) {
                return Err(corrupt(
                    Lsn::ZERO,
                    format!(
                        "segment {seq} is of format {number}, and this build reads formats {}",
                        formats_read()
                    ),
                ));
            }
            let allow_reused_blank = reuse_on && !valid.is_empty();
            let bound = if allow_reused_blank {
                valid.last().map_or(Lsn(1), |s| s.first)
            } else {
                Lsn(1)
            };
            let decoded_head = (got == SEG_HEADER)
                .then(|| SegHeader::decode(&head))
                .flatten();
            let mut earlier_header = None;
            let unwritten = if head[..got].iter().all(|b| *b == 0) {
                // Zeros where the header should be. The segment's first
                // write held the header and a batch whose header was in the
                // same sector, so a batch later in the file shows that the
                // segment was in use and its first sector was lost (D132).
                if closed.is_some_and(|c| c.left_unwritten(seq)) {
                    unread.push((seq, got as u64, true, bound, allow_reused_blank));
                } else {
                    check_headless(
                        &*file,
                        seq,
                        got as u64,
                        keyed.map(|(_, s)| s),
                        bound,
                        allow_reused_blank,
                    )?;
                }
                true
            } else if allow_reused_blank
                && let Some(h) = decoded_head
                && valid.first().is_some_and(|v| h.seq < v.seq)
                && h.format == Format::V5
                && keyed.is_some_and(|(_, s)| s == h.secret)
            {
                // A pooled format-5 file renamed to `seq` whose new header has
                // not reached the disk yet.
                if closed.is_some_and(|c| c.left_unwritten(seq)) {
                    unread.push((seq, SEG_HEADER as u64, false, bound, true));
                } else {
                    check_headless(
                        &*file,
                        seq,
                        SEG_HEADER as u64,
                        keyed.map(|(_, s)| s),
                        bound,
                        true,
                    )?;
                }
                earlier_header = Some(h.seq);
                true
            } else if got == SEG_HEADER
                && ((closed.is_none_or(|c| c.seq < seq && !c.left_unwritten(seq))
                    && segment_noise(&head))
                    || (allow_reused_blank
                        && closed.is_none_or(|c| c.seq < seq)
                        && segment_noise_for(&head, seq)))
            {
                // A first write that a crash left as noise from the start of
                // the segment, on a disk that writes in blocks, or a renamed
                // pool file whose start holds noise or rotated earlier bytes.
                if allow_reused_blank && closed.is_some_and(|c| c.left_unwritten(seq)) {
                    unread.push((seq, SEG_HEADER as u64, false, bound, true));
                } else {
                    check_headless(
                        &*file,
                        seq,
                        SEG_HEADER as u64,
                        keyed.map(|(_, s)| s),
                        bound,
                        allow_reused_blank,
                    )?;
                }
                true
            } else if allow_reused_blank {
                // A first write that stopped inside the header over an earlier
                // life (byte 63 need not be zero and old bytes follow).
                if got == SEG_HEADER
                    && closed.is_none_or(|c| c.seq < seq)
                    && segment_magic_stem(&head)
                    && decoded_head.is_none()
                    && crc32c(&head[..SEG_HEADER - 4])
                        != u32::from_le_bytes([head[60], head[61], head[62], head[63]])
                {
                    if closed.is_some_and(|c| c.left_unwritten(seq)) {
                        unread.push((seq, SEG_HEADER as u64, false, bound, true));
                    } else {
                        check_headless(
                            &*file,
                            seq,
                            SEG_HEADER as u64,
                            keyed.map(|(_, s)| s),
                            bound,
                            true,
                        )?;
                    }
                    true
                } else {
                    false
                }
            } else {
                // A first write that stopped inside the header (reuse off).
                got == SEG_HEADER
                    && head[SEG_HEADER - 1] == 0
                    && decoded_head.is_none()
                    && last_data(&*file, SEG_HEADER as u64, file.len()?)?.is_none()
            };
            if unwritten {
                // Prepared and never written, or its first write was lost.
                if prepared.is_none() && file.len()? > 0 {
                    prepared = Some(seq);
                }
                blank.push((seq, earlier_header));
                continue;
            }
            if let Some(&(b, carried)) = blank.first() {
                if let Some(other) = carried {
                    return Err(corrupt(
                        Lsn::ZERO,
                        format!("segment {b} carries the header of segment {other}"),
                    ));
                }
                return Err(corrupt(
                    Lsn::ZERO,
                    format!("segment {b} has no header but segment {seq} follows it"),
                ));
            }
            let Some(header) = decoded_head else {
                return Err(corrupt(
                    Lsn::ZERO,
                    format!("segment {seq} has a damaged header"),
                ));
            };
            if header.seq != seq {
                return Err(corrupt(
                    header.first,
                    format!("segment {seq} carries the header of segment {}", header.seq),
                ));
            }
            if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&header.size) || file.len()? < header.size {
                return Err(corrupt(
                    header.first,
                    format!("segment {seq} is shorter than its header says"),
                ));
            }
            if header.first.0 == 0 {
                return Err(corrupt(
                    header.first,
                    format!("segment {seq} starts at position 0"),
                ));
            }
            if let Some(prev) = valid.last() {
                if seq != prev.seq + 1 {
                    return Err(corrupt(
                        header.first,
                        format!("segment {} is missing", prev.seq + 1),
                    ));
                }
                if header.first <= prev.first {
                    // A segment that holds nothing but its header is
                    // followed by one that starts at the same position: when
                    // the first append to a log of an earlier format starts
                    // a segment of this one (D294), and when the batch does
                    // not fit in what is left of a segment that was made
                    // smaller (DX11317).
                    let after_empty = header.first == prev.first
                        && prev.format <= header.format
                        && holds_only_its_header(&*dir, *prev, keyed.map_or(secret, |(_, s)| s))?;
                    if !after_empty {
                        return Err(corrupt(
                            header.first,
                            format!("segment {seq} does not continue segment {}", prev.seq),
                        ));
                    }
                }
                // The formats of a log never go back, and a segment after
                // one without a chain has no chain hash to name for it
                // (D293).
                if header.format < prev.format {
                    return Err(corrupt(
                        header.first,
                        format!(
                            "segment {seq} is of format {} and follows segment {}, of format {}",
                            header.format.number(),
                            prev.seq,
                            prev.format.number()
                        ),
                    ));
                }
                if !prev.format.chained() && header.prev_chain_hash != 0 {
                    return Err(corrupt(
                        header.first,
                        format!(
                            "segment {seq} names a chain hash for segment {}, of format {}",
                            prev.seq,
                            prev.format.number()
                        ),
                    ));
                }
            }
            if header.format.keyed() {
                match keyed {
                    None => keyed = Some((seq, header.secret)),
                    // Not shown: the secret is in no message (DX11313).
                    Some((other, secret)) if secret != header.secret => {
                        return Err(corrupt(
                            header.first,
                            format!(
                                "segment {seq} does not carry the secret that segment {other} carries"
                            ),
                        ));
                    }
                    Some(_) => {}
                }
            }
            if header.format.chained() {
                if header.first == Lsn(1) && header.prev_chain_hash != 0 {
                    return Err(corrupt(
                        header.first,
                        format!("segment {seq} starts the log and names a chain hash before it"),
                    ));
                }
                match cluster {
                    None => cluster = Some((seq, header.cluster_id)),
                    Some((other, id)) if id != header.cluster_id => {
                        return Err(corrupt(
                            header.first,
                            format!(
                                "segment {seq} belongs to cluster {}, segment {other} to cluster {id}",
                                header.cluster_id
                            ),
                        ));
                    }
                    Some(_) => {}
                }
            }
            valid.push(SegInfo {
                seq,
                first: header.first,
                size: header.size,
                format: header.format,
                kind: header.kind,
                prev_chain_hash: header.prev_chain_hash,
            });
        }
        if valid.is_empty() {
            // No segment with a header follows them: files that were made
            // and never written, like the prepared ones after them.
            let mut merged: Vec<(u64, Option<u64>)> =
                emptied.drain(..).map(|s| (s, None)).collect();
            merged.append(&mut blank);
            blank = merged;
        }
        if valid.is_empty() && blank.iter().any(|(s, _)| *s > 2) {
            return Err(corrupt(Lsn::ZERO, "the segment written last is missing"));
        }
        // The last segment starts where the one before it ends, and goes on
        // from its chain. Segments of format 1 carry no chain, but where they
        // end is checked all the same (D481). The links between older
        // segments are checked when they are read (D296).
        // The secret the log has, or the one it will get with its first
        // keyed segment.
        let on_disk = keyed.map(|(_, s)| s);
        let secret = on_disk.unwrap_or(secret);
        let mut open_damage = None;
        if let [.., prev, last] = valid.as_slice() {
            match last_chain_of(&*dir, *prev, last.first, secret)? {
                Ok(chain) => {
                    if prev.format.chained()
                        && last.format.chained()
                        && chain != last.prev_chain_hash
                    {
                        return Err(corrupt(
                            last.first,
                            format!(
                                "segment {} does not continue the chain of segment {}",
                                last.seq, prev.seq
                            ),
                        ));
                    }
                }
                // Damage among the records of the segment before the last,
                // which a start from a snapshot of every record before the
                // last segment never reads. It leaves no chain for the last
                // segment to be checked against: that segment is read from
                // the chain its header names, as a reader reads it.
                Err(inside) => {
                    let damage = OpenDamage::new(
                        inside.damage,
                        Lsn(last.first.0 - 1),
                        inside.lsn,
                        inside.detail,
                    );
                    if !keeps {
                        return Err(damage.error());
                    }
                    open_damage = Some((prev.seq, damage));
                }
            }
        }

        let end = match valid.last() {
            Some(info) => {
                let oldest_first = valid.first().map_or(info.first, |s| s.first);
                Some(find_end(
                    &*dir,
                    *info,
                    closed,
                    secret,
                    &listed,
                    oldest_first,
                )?)
            }
            None => None,
        };
        // A segment is prepared only once the one before it has its name in
        // the directory for good, and the open empties a segment without a
        // header, and syncs its file, before it removes it. So a prepared
        // segment that still holds its bytes above a segment that has no
        // file shows that the missing one had its name for good: it was
        // written, or was to be, and may have held records. A file without
        // a byte there is what a removal left, whichever of the removals a
        // crash kept (DX20302). An earlier build removed them lowest first
        // with no sync between, and one stopped between two removals leaves
        // the same files with no record lost; they cannot be told apart, and
        // ending the log early without a word is the worse error, so the
        // open refuses and names both (DX20307).
        if let (Some(last), Some(end), Some(above)) = (valid.last(), end.as_ref(), prepared)
            && blank.first().map(|(s, _)| *s) != Some(last.seq + 1)
        {
            return Err(corrupt(
                end.next,
                format!(
                    "segment {} is missing below segment {above}, which is prepared and holds \
                     no record: either a written segment was lost, or a build before this one \
                     was stopped while it removed prepared segments",
                    last.seq + 1
                ),
            ));
        }
        // A whole record of a close in order is a durable mark of how far
        // the log reached: everything up to it was durable when it was
        // written, and the open removes it before anything is appended. A
        // log that ends below it lost records to damage, as a last segment
        // of one batch does when it loses its first sector and reads as one
        // never written; no crash shortens it. A record naming the last
        // position there is names no log (D475) (DX20305).
        let (idle_gen, idle_floor) = if names.iter().any(|n| n == IDLE_NAME) {
            read_idle_mark(&*dir, on_disk.or(Some(secret)))?
        } else {
            (0, Lsn::ZERO)
        };
        let archived = if names.iter().any(|n| n == ARCHIVED_NAME) {
            Some(read_archived_mark(&*dir)?)
        } else {
            None
        };
        let archived_floor = archived.map_or(Lsn::ZERO, |a| a.last);
        let effective_floor = floor.max(idle_floor).max(archived_floor);
        let found = end.as_ref().map_or(0, |e| e.next.0 - 1);
        if let Some(c) = closed
            && c.last.0 < u64::MAX
            && found < c.last.0
        {
            return Err(corrupt(
                Lsn(found + 1),
                format!(
                    "the log ends at position {found} and was closed in order at position {}",
                    c.last.0
                ),
            ));
        }
        if effective_floor.0 > 0 && effective_floor.0 < u64::MAX && found < effective_floor.0 {
            return Err(corrupt(
                Lsn(found + 1),
                format!(
                    "the log ends at position {found} and was known to be durable through position {}",
                    effective_floor.0
                ),
            ));
        }
        if let Some(a) = archived {
            let last_seq = valid.last().map_or(0, |s| s.seq);
            if last_seq < a.seq {
                return Err(corrupt(
                    Lsn(found + 1),
                    format!(
                        "the log ends at segment {last_seq} and was archived through segment {}",
                        a.seq
                    ),
                ));
            }
            if last_seq == a.seq && found > a.last.0 {
                return Err(corrupt(
                    a.last.next(),
                    format!(
                        "segment {} ends at position {found} and was sealed for archive at position {}",
                        a.seq, a.last.0
                    ),
                ));
            }
        }
        // A log closed in order before anything was appended to it: its
        // first segment and the one after it are as their preparation left
        // them.
        let empty = valid.is_empty()
            && closed
                .is_some_and(|c| c.seq == 1 && c.last == Lsn::ZERO && c.tail == SEG_HEADER as u64);
        let trusted = empty || end.as_ref().is_some_and(|e| e.trusted);
        if !trusted {
            for &(seq, from, _, bound, check_reused) in &unread {
                check_headless(
                    &*dir.open(&segment_name(seq))?,
                    seq,
                    from,
                    on_disk,
                    bound,
                    check_reused,
                )?;
            }
        }
        // What a release left behind goes now. Each file is emptied again
        // and synced first: the process that emptied it may have stopped on
        // a failed sync, with the machine up, and then the file reads empty
        // here while the disk may hold it whole. That is a new change and a
        // sync of it, not a failed sync tried again. Whether the removal
        // reaches the disk does not matter after it (DX11322).
        // Whether the open writes anything. One that writes nothing leaves
        // the record of a close in order where it is, for the first append
        // to remove: so an open that is followed by no append, or that a
        // later check of the store refuses, changes nothing.
        // Putting back a copy wrote to the log as well.
        let mut wrote = put_back_copy || !emptied.is_empty();
        for seq in &emptied {
            let name = segment_name(*seq);
            let mut file = dir.open(&name)?;
            file.set_len(0)?;
            file.sync()?;
            dir.remove(&name)?;
        }
        // The segment after the one to be written next.
        let spare_seq = valid.last().map_or(2, |info| info.seq + 1);
        let mut spare = Spare::None;
        let mut kept_first = None;
        let pool_unit_ok = dir.write_unit() >= SECTOR as usize;
        // Highest first, and each emptied and synced before it goes: a
        // crash may keep the removal of any of them and forget any other,
        // and what it brings back is a file without a byte, never a
        // prepared segment above one that is gone (DX20302).
        for &(seq, _) in blank.iter().rev() {
            // Prepared and synced before the close, and untouched since: it
            // is as it was then.
            let unread_entry = unread.iter().find(|(s, ..)| *s == seq);
            let kept = trusted
                && unread_entry.is_some()
                && dir.open(&segment_name(seq))?.len()? == cfg.segment_size;
            let all_zero_head = unread_entry.is_some_and(|e| e.2);
            if kept && empty && seq == 1 && all_zero_head {
                kept_first = Some(dir.open(&segment_name(1))?);
                continue;
            }
            if kept && seq == spare_seq {
                if on_disk.is_some() && cfg.reuse_segments > 0 && pool_unit_ok {
                    // Mark as reused without scanning its contents: sound over
                    // both an earlier life (even one with rotated zeros at
                    // 0..64) and a zero-filled file.
                    spare = Spare::Ready {
                        kind: SegKind::Reused,
                    };
                    continue;
                }
                if all_zero_head && !has_pool {
                    spare = Spare::Ready {
                        kind: SegKind::Fresh,
                    };
                    continue;
                }
            }
            // Emptied even when it reads empty: the process that emptied it
            // may have stopped on a failed sync, as for a released one.
            wrote = true;
            let name = segment_name(seq);
            let mut file = dir.open(&name)?;
            file.set_len(0)?;
            file.sync()?;
            drop(file);
            dir.remove(&name)?;
        }
        // Pool files hold nothing of the log: rebuild the pool from names and
        // lengths alone, removing wrong-sized or surplus entries after the
        // link check. A failed removal leaves the file out of the pool without
        // failing the open.
        let mut pool = VecDeque::new();
        let mut pool_removed = false;
        for seq in pool_seqs {
            let name = pool_name(seq);
            let keep = pool_unit_ok
                && pool.len() < cfg.reuse_segments
                && dir
                    .open(&name)
                    .and_then(|f| f.len())
                    .is_ok_and(|len| len == cfg.segment_size);
            if keep {
                pool.push_back(seq);
            } else if dir.remove(&name).is_ok() {
                pool_removed = true;
                wrote = true;
            }
        }
        if pool_removed {
            let _ = dir.sync();
        }

        // The last segment, the last record and the chain hash of the last
        // batch. A last segment of an earlier format takes no more batches:
        // the next append starts a segment of the format that is written
        // (D294, DX11316).
        // What the open cuts off after a batch it takes for a torn write,
        // beyond that batch: said to whoever opened the log.
        let open_cut = end.as_ref().and_then(|end| {
            end.cut
                .map(|d| OpenCut::new(end.next, d.batches, d.first, d.last))
        });
        let (active, last, chain, found) = match (valid.last().copied(), end) {
            (Some(info), Some(end)) => {
                let mut file = end.file;
                // Asked before anything is written to it.
                let align = unit_of(&*file)?;
                if !end.trusted {
                    wrote = true;
                    // Every acknowledged byte of the units the writes go
                    // into. A segment that holds its header and nothing
                    // more holds no record (D510).
                    if end.offset > SEG_HEADER as u64 {
                        let start = end.last_start - end.last_start % align;
                        keep_copy(&*dir, &*file, info.seq, start, end.offset)?;
                    }
                    settle_tail(
                        &mut *file,
                        end.last_start,
                        end.offset,
                        &end.paddings,
                        end.zeros_from,
                        info.size,
                        align,
                        info.format.frame_header(),
                        info.kind,
                    )?;
                }
                // Nothing but a header, left so by a crash in the segment's
                // first write. In a log that pads its batches, the header
                // goes out again with the first batch, the same bytes in
                // one write from the start of the segment, rather than the
                // batch going into the sector the header is in (D402).
                let rewrite_header = align > 1 && end.offset == SEG_HEADER as u64;
                let active = Active {
                    file,
                    seq: info.seq,
                    size: info.size,
                    first: info.first,
                    offset: end.offset,
                    headed: !rewrite_header,
                    format: info.format,
                    kind: info.kind,
                    prev_chain_hash: info.prev_chain_hash,
                    align,
                };
                (active, Lsn(end.next.0 - 1), end.chain, true)
            }
            _ => {
                wrote = true;
                let mut file = match kept_first {
                    Some(file) => file,
                    None => {
                        wait(dir.begin_prepare(&segment_name(1), cfg.segment_size))?;
                        dir.open(&segment_name(1))?
                    }
                };
                // Asked before the header is written.
                let align = unit_of(&*file)?;
                // The log's first segment gets its header now, on its own,
                // and with it the log gets its secret: no write that holds
                // a record goes out before the secret is durable. Were the
                // header to go out with the first batch only, as the header
                // of a later segment does, a crash could leave the batch's
                // later sectors without its first, and what the records
                // hold could not be told from batches with the secret gone
                // (DX11314). The first append writes the header again with
                // its batch, the same bytes in one write from the start of
                // the segment, as D402 has it.
                let mut head = Vec::with_capacity(SEG_HEADER);
                SegHeader {
                    format: Format::WRITTEN,
                    seq: 1,
                    first: Lsn(1),
                    size: cfg.segment_size,
                    cluster_id: 0,
                    prev_chain_hash: 0,
                    secret,
                    kind: SegKind::Fresh,
                }
                .encode(&mut head);
                file.write_at(0, &head)?;
                file.sync()?;
                valid.push(SegInfo {
                    seq: 1,
                    first: Lsn(1),
                    size: cfg.segment_size,
                    format: Format::WRITTEN,
                    kind: SegKind::Fresh,
                    prev_chain_hash: 0,
                });
                let active = Active {
                    file,
                    seq: 1,
                    size: cfg.segment_size,
                    first: Lsn(1),
                    offset: SEG_HEADER as u64,
                    headed: false,
                    format: Format::WRITTEN,
                    kind: SegKind::Fresh,
                    prev_chain_hash: 0,
                    align,
                };
                (active, Lsn::ZERO, 0, false)
            }
        };
        if dir.exists(COPY_NAME)? {
            // What it holds is durable in place.
            drop_copy(&*dir)?;
        }
        if dir.exists(COPY_NEW)? {
            // Left by an open that stopped before it renamed its copy: no
            // write over the segment followed it. Synced, as the removal of
            // the copy is, so that the name does not come back.
            dir.remove(COPY_NEW)?;
            dir.sync()?;
        }
        if dir.exists(ARCHIVED_TMP_NAME)? {
            dir.remove(ARCHIVED_TMP_NAME)?;
            dir.sync()?;
            wrote = true;
        }
        // The record of a close in order describes the log as long as
        // nothing is written to it. An open that writes, here or in
        // preparing the next segment, removes it now; one that writes
        // nothing leaves it to the first append, and to a close, which then
        // finds it saying what it would write.
        let kept_mark = marked && trusted && !wrote && !matches!(spare, Spare::None);
        if marked && !kept_mark {
            unmark(&*dir)?;
        }

        let first_seq = valid.first().map_or(active.seq, |s| s.seq);
        let shared = Arc::new(Shared {
            dir,
            secret,
            durable: AtomicU64::new(last.0),
            // The header of a segment found on disk is durable, and so is
            // the one a new log's first segment was just given, whether or
            // not the first append writes it again.
            headed: AtomicU64::new(active.seq),
            first_seq: AtomicU64::new(first_seq),
            archived_seq: AtomicU64::new(archived.map_or(0, |a| a.seq)),
            shipped_seq: AtomicU64::new(archived.map_or(0, |a| a.seq)),
            archive_enabled: AtomicBool::new(false),
            segment_size: cfg.segment_size,
            reuse_segments: cfg.reuse_segments,
            pool_unit_ok,
            pool: Mutex::new(pool),
            halted: Arc::new(AtomicBool::new(false)),
            segments: Mutex::new(valid),
            release_stopped: Mutex::new(false),
            dir_sync_fail_gen: AtomicU64::new(0),
        });
        let slot_bytes = (active.align as usize).max(IDLE_SLOT_MIN);
        let head_offset = active.offset;
        let cap = cfg.writes_in_flight;
        let mut wal = Wal {
            shared,
            cfg,
            active,
            last,
            bufs: Vec::with_capacity(cap),
            in_flight: VecDeque::with_capacity(cap),
            head_offset,
            head_last: last,
            head_chain: chain,
            first_pending: true,
            spare,
            stopped: false,
            closed: false,
            chain,
            cluster_id: cluster.map_or(0, |(_, id)| id),
            secret,
            // A new log's first segment has just been given it.
            keyed: on_disk.is_some() || !found,
            marked: kept_mark,
            open_damage,
            open_cut,
            watch_fd: None,
            wake: None,
            archive_callback: None,
            archive_shipper: None,
            last_archive_error: Arc::new(Mutex::new(None)),
            idle: IdleState {
                file: None,
                slot_bytes,
                generation: idle_gen,
                written_lsn: idle_floor,
                in_flight: None,
                buf: None,
                unmarked_overlap: false,
                disabled: false,
            },
        };
        if matches!(wal.spare, Spare::None) {
            wal.prepare_spare();
        }
        Ok(wal)
    }

    /// Whether the log has stopped after a failed write or sync.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// The number of segment files that hold records, counting the one
    /// being written.
    pub fn segments(&self) -> usize {
        self.shared.segments().len()
    }

    /// Begins appending `records` as one batch written in `view`, as
    /// [`Log::begin_append`] does for view 0.
    ///
    /// A log on its own writes view 0. Which views a replicated log's
    /// batches carry, and in what order, is for its protocol to keep: the
    /// log writes the view into the batch and covers it with the chain hash,
    /// and a reader is told it ([`WalReader::read_batches`]) (D298).
    pub fn begin_append_in(&mut self, view: u64, records: &Records) -> Result<(), LogError> {
        self.append(view, records)
    }

    /// The chain hash of the last batch, which the next batch will name as
    /// the hash of the batch before it.
    ///
    /// Zero when there is no such batch: in an empty log, and when the last
    /// batch was written by zero-rs 0.2 (format 1), which carries no chain
    /// (D293).
    pub fn last_chain_hash(&self) -> u64 {
        self.chain
    }

    /// A reader of this log, as [`Log::reader`] gives, of the type that can
    /// also tell each batch's view and chain hash.
    pub fn wal_reader(&self) -> WalReader {
        WalReader::new(self.shared.clone())
    }

    #[inline]
    fn wake_archive_shipper(&self) {
        if let Some(shipper) = &self.archive_shipper {
            shipper.wake();
        }
    }

    fn stop_archive_shipper(&mut self) {
        if let Some(mut shipper) = self.archive_shipper.take() {
            shipper.stop();
        }
    }

    /// Registers (or clears, with `None`) the archive callback invoked
    /// asynchronously for each closed segment once its successor segment's
    /// first write is durable.
    pub fn set_archive_callback(&mut self, callback: Option<Arc<dyn WalArchiveCallback>>) {
        self.stop_archive_shipper();
        match callback {
            Some(cb) => {
                *self
                    .last_archive_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                self.archive_callback = Some(Arc::clone(&cb));
                self.shared.archive_enabled.store(true, Ordering::Release);
                self.archive_shipper = Some(ArchiveShipper::spawn(
                    Arc::clone(&self.shared),
                    cb,
                    Arc::clone(&self.last_archive_error),
                ));
            }
            None => {
                self.archive_callback = None;
                self.shared.archive_enabled.store(false, Ordering::Release);
            }
        }
    }

    /// Builder-style helper that registers `callback` to receive immutable
    /// [`SealedWalSegment`]s asynchronously upon WAL segment rotation.
    pub fn with_archive_callback(mut self, callback: Arc<dyn WalArchiveCallback>) -> Self {
        self.set_archive_callback(Some(callback));
        self
    }

    /// Blocks until the background archive shipper has delivered all closed
    /// segments whose successor segment is durable, or returns the sink error
    /// encountered while shipping.
    pub fn flush_archive(&self) -> Result<(), LogError> {
        let Some(shipper) = &self.archive_shipper else {
            return Ok(());
        };
        let target_gen = shipper.state.flush_gen.fetch_add(1, Ordering::SeqCst) + 1;
        shipper.wake();
        let mut done = shipper
            .state
            .flush_done
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while done.generation < target_gen && !shipper.state.stopping.load(Ordering::Acquire) {
            done = shipper
                .state
                .flush_cv
                .wait(done)
                .unwrap_or_else(|e| e.into_inner());
        }
        match &done.result {
            Ok(()) => Ok(()),
            Err(msg) => Err(LogError::Io(io::Error::other(msg.clone()))),
        }
    }

    /// Highest segment sequence number confirmed shipped to the registered
    /// archive callback (or initialized from the durable archive mark).
    pub fn archive_shipped_seq(&self) -> u64 {
        self.shared.shipped_seq.load(Ordering::Acquire)
    }

    /// Most recent error reported by the archive callback or shipper, if any.
    pub fn last_archive_error(&self) -> Option<String> {
        self.last_archive_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Produces an immutable, self-verifying [`SealedWalSegment`] covering all
    /// durable batches currently in the active segment, or `Ok(None)` when the
    /// active segment holds no durable records yet.
    ///
    /// Fails with [`LogError::Busy`] while appends are still in flight, or
    /// [`LogError::Stopped`] if the log has stopped after an error or halt.
    pub fn seal_active_segment(&self) -> Result<Option<SealedWalSegment>, LogError> {
        if self.stopped || self.halted() {
            return Err(LogError::Stopped);
        }
        if !self.in_flight.is_empty() {
            return Err(LogError::Busy);
        }
        self.build_sealed_active()
    }

    /// Flushes all closed unshipped segments through the background shipper,
    /// then seals the currently active segment (when non-empty), invokes the
    /// registered [`WalArchiveCallback`] if any, and durably records the
    /// archive seal mark without halting the WAL on sink errors.
    ///
    /// Intended for a final archival cut before clean shutdown or failover; any
    /// subsequent append rolls onto the next segment.
    pub fn archive_active_segment(&self) -> Result<Option<SealedWalSegment>, LogError> {
        match self.archive_active_segment_inner() {
            Ok(opt) => Ok(opt),
            Err(ArchiveCutError::Sink(e)) | Err(ArchiveCutError::Disk(e)) => Err(e),
        }
    }

    fn archive_active_segment_inner(&self) -> Result<Option<SealedWalSegment>, ArchiveCutError> {
        if self.stopped || self.halted() {
            return Err(ArchiveCutError::Disk(LogError::Stopped));
        }
        if !self.in_flight.is_empty() {
            return Err(ArchiveCutError::Disk(LogError::Busy));
        }
        self.flush_archive().map_err(ArchiveCutError::Sink)?;
        let _delivery = self.archive_shipper.as_ref().map(|shipper| {
            shipper
                .state
                .delivery_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        });
        let Some(sealed) = self.build_sealed_active().map_err(ArchiveCutError::Disk)? else {
            return Ok(None);
        };
        if let Some(callback) = &self.archive_callback {
            if let Err(err) = callback.on_segment_sealed(sealed.clone()) {
                let msg = err.to_string();
                *self
                    .last_archive_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(msg);
                return Err(ArchiveCutError::Sink(LogError::Io(io::Error::other(err))));
            }
            *self
                .last_archive_error
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        if self.shared.archived_seq.load(Ordering::Acquire) < sealed.segment_seq {
            write_archived_mark(
                &*self.shared.dir,
                ArchivedMark {
                    seq: sealed.segment_seq,
                    last: Lsn(sealed.last_lsn),
                },
            )
            .map_err(|e| {
                self.shared.dir_sync_fail_gen.fetch_add(1, Ordering::SeqCst);
                ArchiveCutError::Disk(LogError::Io(e))
            })?;
            self.shared
                .archived_seq
                .fetch_max(sealed.segment_seq, Ordering::Release);
        }
        self.shared
            .shipped_seq
            .fetch_max(sealed.segment_seq, Ordering::Release);
        Ok(Some(sealed))
    }

    fn build_sealed_active(&self) -> Result<Option<SealedWalSegment>, LogError> {
        if self.active.offset <= SEG_HEADER as u64 {
            return Ok(None);
        }
        let len = usize::try_from(self.active.offset).map_err(|_| {
            LogError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "active segment length exceeds addressable memory",
            ))
        })?;
        let mut raw = vec![0u8; len];
        let got = read_full(&*self.active.file, 0, &mut raw)?;
        if got < len {
            return Err(LogError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        let sealed =
            SealedWalSegment::seal(self.active.seq, self.active.first.0, self.last.0, &raw)
                .map_err(|err| LogError::Corrupt {
                    lsn: self.active.first,
                    detail: err.to_string(),
                })?;
        Ok(Some(sealed))
    }

    /// Whether the log was halted, from this thread or another: it begins
    /// nothing more on the disk.
    fn halted(&self) -> bool {
        self.shared.halted.load(Ordering::Acquire)
    }

    /// Computes effective write concurrency from configuration, file write
    /// unit, and file backend slot cap.
    fn effective_for(cfg_k: usize, align: u64, file_k: usize) -> usize {
        if align <= 1 {
            return 1;
        }
        cfg_k.min(file_k).clamp(1, MAX_WRITES_IN_FLIGHT)
    }

    /// How many write-and-syncs this log may currently hold in flight.
    ///
    /// Capped at `1` when the active file reports `write_unit() == 1` (so two
    /// concurrent writes can never share a sector) or when the file's backend
    /// supports fewer slots than `cfg.writes_in_flight`.
    fn effective_in_flight(&self) -> usize {
        Self::effective_for(
            self.cfg.writes_in_flight,
            self.active.align,
            self.active.file.writes_in_flight(),
        )
    }

    /// Number of write buffers currently retained for reuse (at most `K`).
    pub fn retained_buffers(&self) -> usize {
        self.bufs.len()
    }

    fn prepare_spare(&mut self) {
        if self.halted() {
            return;
        }
        let name = segment_name(self.active.seq + 1);
        let pooled = if self.keyed && self.cfg.reuse_segments > 0 && self.shared.pool_unit_ok {
            self.shared.pool().pop_front()
        } else {
            None
        };
        let dir_gen = self.shared.dir_sync_fail_gen.load(Ordering::SeqCst);
        if let Some(pool_seq) = pooled {
            self.spare = Spare::Preparing {
                pending: self.shared.dir.begin_rename(&pool_name(pool_seq), &name),
                from_pool: true,
                dir_gen,
            };
        } else {
            self.spare = Spare::Preparing {
                pending: self.shared.dir.begin_prepare(&name, self.cfg.segment_size),
                from_pool: false,
                dir_gen,
            };
        }
    }

    fn poll_spare(&mut self) {
        if let Spare::Preparing {
            pending,
            from_pool,
            dir_gen,
        } = &mut self.spare
        {
            let (from_pool, dir_gen) = (*from_pool, *dir_gen);
            match pending.poll() {
                None => {}
                Some(Ok(())) => {
                    if self.shared.dir_sync_fail_gen.load(Ordering::SeqCst) != dir_gen {
                        let _ = self.shared.dir.remove(&segment_name(self.active.seq + 1));
                        self.spare = Spare::Failed {
                            error: io::Error::other(
                                "directory sync failed during segment preparation",
                            ),
                        };
                    } else {
                        let kind = if from_pool {
                            SegKind::Reused
                        } else {
                            SegKind::Fresh
                        };
                        self.spare = Spare::Ready { kind };
                    }
                }
                Some(Err(error)) => self.spare = Spare::Failed { error },
            }
        }
    }

    /// Moves a batch that waits for the next segment on: once the segment is
    /// prepared, the log rolls onto it and the batch is written. Until then
    /// the batch stays in flight and the caller's thread is free (D202). A
    /// preparation that fails is tried once more; a second failure is the
    /// error. A log halted meanwhile begins neither the segment nor the
    /// batch: the append fails with [`LogError::Stopped`].
    fn roll_on(&mut self) -> Result<(), LogError> {
        let kind = loop {
            self.poll_spare();
            let retried = match self.in_flight.front().and_then(|f| f.rolling.as_ref()) {
                Some(rolling) => rolling.retried,
                None => return Ok(()),
            };
            if self.halted() {
                return Err(LogError::Stopped);
            }
            match std::mem::replace(&mut self.spare, Spare::None) {
                Spare::Ready { kind } => break kind,
                Spare::Preparing {
                    pending,
                    from_pool,
                    dir_gen,
                } => {
                    self.spare = Spare::Preparing {
                        pending,
                        from_pool,
                        dir_gen,
                    };
                    return Ok(());
                }
                Spare::Failed { error, .. } => {
                    // Always remove the candidate name before retrying so we
                    // never reuse a tainted cached dentry after a failed sync.
                    let to = segment_name(self.active.seq + 1);
                    if let Err(rm_err) = self.shared.dir.remove(&to)
                        && rm_err.kind() != io::ErrorKind::NotFound
                    {
                        return Err(LogError::Io(rm_err));
                    }
                    if retried {
                        return Err(LogError::Io(error));
                    }
                    if let Some(rolling) =
                        self.in_flight.front_mut().and_then(|f| f.rolling.as_mut())
                    {
                        rolling.retried = true;
                    }
                    self.prepare_spare();
                }
                Spare::None => self.prepare_spare(),
            }
        };
        let Some(mut rolling) = self.in_flight.front_mut().and_then(|f| f.rolling.take()) else {
            return Ok(());
        };
        let seq = self.active.seq + 1;
        let first = self.last.next();
        let size = self.cfg.segment_size;
        let mut file = self.shared.dir.open(&segment_name(seq))?;
        let align = unit_of(&*file)?;
        let new_eff =
            Self::effective_for(self.cfg.writes_in_flight, align, file.writes_in_flight());
        let new_k = (new_eff - 1) as u8;
        let hdr_start = rolling.from + SEG_HEADER;
        let old_k = (rolling.buf[hdr_start + 40] >> 4) & 0x0f;
        let k_changed = new_k != old_k;
        if kind != rolling.kind {
            let mut head = Vec::with_capacity(SEG_HEADER);
            SegHeader {
                format: Format::WRITTEN,
                seq,
                first,
                size,
                cluster_id: self.cluster_id,
                prev_chain_hash: self.chain,
                secret: self.secret,
                kind,
            }
            .encode(&mut head);
            rolling.buf[rolling.from..hdr_start].copy_from_slice(&head);
        }
        if kind != rolling.kind || k_changed {
            rolling.buf[hdr_start + 40] = new_k << 4;
            let seal = Seal::of_segment(Format::WRITTEN, kind, self.secret, seq);
            seal_frame_header(&mut rolling.buf[hdr_start..hdr_start + FRAME_HEADER], seal);
        }
        if k_changed {
            self.first_pending = true;
        }
        if !self.keyed {
            // The log's first keyed segment: every segment before it is of
            // an earlier format, so none holds the secret. Its header goes
            // out on its own first, and is synced, so that the secret is
            // durable before any record is written under it, as in a new
            // log (DX11314). This waits for the sync, once in the life of a
            // log that an earlier version wrote. The batch then goes out
            // with the same header, as in every roll.
            file.write_at(0, &rolling.buf[rolling.from..][..SEG_HEADER])?;
            file.sync()?;
            self.keyed = true;
        }
        self.shared.segments().push(SegInfo {
            seq,
            first,
            size,
            format: Format::WRITTEN,
            kind,
            prev_chain_hash: self.chain,
        });
        self.active.file.watch_fd(None);
        self.active.file.set_wake(None);
        if let Some(fd) = self.watch_fd {
            file.watch_fd(Some(fd));
        }
        if let Some(wake) = &self.wake {
            file.set_wake(Some(wake.clone()));
        }
        self.active = Active {
            file,
            seq,
            size,
            first,
            offset: SEG_HEADER as u64,
            headed: false,
            format: Format::WRITTEN,
            kind,
            prev_chain_hash: self.chain,
            align,
        };
        self.prepare_spare();
        self.active
            .file
            .begin_write_sync_from(0, rolling.buf, rolling.from, rolling.pad)
            .map_err(LogError::Io)
    }

    /// Non-blocking poll of any in-flight asynchronous [`IDLE_NAME`] slot write.
    fn poll_idle(&mut self) {
        let Some(target) = self.idle.in_flight else {
            return;
        };
        let Some(file) = self.idle.file.as_mut() else {
            self.idle.in_flight = None;
            return;
        };
        let Some((buf, result)) = file.poll_write_sync() else {
            return;
        };
        self.idle.in_flight = None;
        self.idle.buf = Some(buf);
        match result {
            Ok(()) => {
                if target > self.idle.written_lsn {
                    self.idle.written_lsn = target;
                }
            }
            Err(_) => {
                self.idle.disabled = true;
            }
        }
    }

    /// Waits for any in-flight [`IDLE_NAME`] slot write before closing or dropping.
    fn finish_idle(&mut self) {
        while self.idle.in_flight.is_some() {
            self.poll_idle();
            if self.idle.in_flight.is_some()
                && let Some(file) = self.idle.file.as_mut()
            {
                file.wait_write_sync(Duration::from_millis(10));
            }
        }
    }

    /// Begins an asynchronous ping-pong durable high-water mark write when an
    /// overlapping (`c > 0`) append burst has drained to zero writes in flight.
    ///
    /// Adds zero syncs while writes are in flight, never writes at `K = 1` or
    /// after purely sequential appends, and alternates between two disjoint
    /// write-unit-aligned slots so a torn mark write never overwrites the prior
    /// durable slot.
    pub fn note_idle(&mut self) {
        self.poll_idle();
        if self.stopped
            || self.closed
            || self.halted()
            || self.idle.disabled
            || !self.in_flight.is_empty()
            || self.idle.in_flight.is_some()
            || !self.idle.unmarked_overlap
            || self.last == Lsn::ZERO
            || self.last <= self.idle.written_lsn
        {
            return;
        }
        let slot_bytes = (self.active.align as usize)
            .max(self.idle.slot_bytes)
            .max(IDLE_SLOT_MIN);
        self.idle.slot_bytes = slot_bytes;
        let total_len = (slot_bytes as u64).saturating_mul(2);
        if self.idle.file.is_none() {
            let dir = &self.shared.dir;
            let opened = match dir.exists(IDLE_NAME) {
                Ok(true) => dir.open(IDLE_NAME).and_then(|mut f| {
                    if f.len()? < total_len {
                        f.set_len(total_len)?;
                    }
                    Ok(f)
                }),
                Ok(false) => dir.create(IDLE_NAME).and_then(|mut f| {
                    f.set_len(total_len)?;
                    if let Err(e) = dir.sync() {
                        self.shared.dir_sync_fail_gen.fetch_add(1, Ordering::SeqCst);
                        let _ = dir.remove(IDLE_NAME);
                        return Err(e);
                    }
                    Ok(f)
                }),
                Err(e) => Err(e),
            };
            match opened {
                Ok(f) => self.idle.file = Some(f),
                Err(_) => {
                    self.idle.disabled = true;
                    return;
                }
            }
        }
        let Some(file) = self.idle.file.as_mut() else {
            return;
        };
        let next_gen = self.idle.generation.saturating_add(1);
        let slot_idx = (next_gen - 1) & 1;
        let slot_offset = slot_idx * (slot_bytes as u64);
        let mem_align = file.direct_mem_align();
        let mut buf = self.idle.buf.take().unwrap_or_default();
        let from = lead(&mut buf, mem_align, slot_bytes);
        buf.resize(from + slot_bytes, 0);
        IdleMark {
            generation: next_gen,
            seq: self.active.seq,
            last: self.last,
        }
        .encode_into(self.secret, &mut buf[from..from + slot_bytes]);
        match file.begin_write_sync_from(slot_offset, buf, from, 0) {
            Ok(()) => {
                self.idle.generation = next_gen;
                self.idle.in_flight = Some(self.last);
                self.idle.unmarked_overlap = false;
            }
            Err(_) => {
                self.idle.disabled = true;
            }
        }
    }

    fn append(&mut self, view: u64, records: &Records) -> Result<(), LogError> {
        if self.stopped || self.closed || self.halted() {
            return Err(LogError::Stopped);
        }
        if self.idle.in_flight.is_some() {
            self.poll_idle();
        }
        let eff = self.effective_in_flight();
        if self.in_flight.len() >= eff || self.in_flight.iter().any(|f| f.header_or_first) {
            return Err(LogError::Busy);
        }
        if records.is_empty() {
            self.in_flight.push_back(InFlight {
                last: self.head_last,
                end: self.head_offset,
                empty: true,
                header_or_first: false,
                rolling: None,
                chain: self.head_chain,
            });
            return Ok(());
        }
        if records.framed_len() > self.max_batch() {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch is larger than the log takes",
            )));
        }
        let frame = frame_len(records) as u64;
        // The last record is never past the last position but one, so the
        // next position is one there is. No batch runs past the last
        // position there is, so that the position after its last record is
        // one too (D475).
        let first = self.head_last.next();
        let Some(after) = first.0.checked_add(records.len() as u64) else {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the log has no positions left for the batch",
            )));
        };
        let last = Lsn(after - 1);
        // A segment of an earlier format takes no more batches, nor does one
        // whose batches end off the unit the log pads to, as the next batch
        // would go into the unit the last one ends in (D402).
        let needs_roll = self.active.format != Format::WRITTEN
            || self.shared.archived_seq.load(Ordering::Acquire) >= self.active.seq
            || self.head_offset + frame > self.active.size
            || (self.active.headed && !self.head_offset.is_multiple_of(self.active.align));
        let needs_header = needs_roll || !self.active.headed;
        // Segment-header writes (including rolls) and the first non-empty batch
        // after open always drain first and run alone.
        if (needs_header || self.first_pending) && !self.in_flight.is_empty() {
            return Err(LogError::Busy);
        }
        if self.marked {
            // The open left the record of the close in order, having written
            // nothing; it goes before the first batch. A failure stops the
            // log, as a failed write or sync of the log does: the removal is
            // in doubt, and a sync is not tried again.
            if let Err(e) = unmark(&*self.shared.dir) {
                self.stopped = true;
                self.shared.halted.store(true, Ordering::Release);
                return Err(LogError::Io(e));
            }
            self.marked = false;
        }
        let c_flag = self.in_flight.iter().filter(|f| !f.empty).count() as u8;
        if c_flag > 0 {
            self.idle.unmarked_overlap = true;
        }
        let k_flag = (eff - 1) as u8;
        let header_or_first = needs_header || self.first_pending;
        // Built where the file writes it from, with room for a segment's
        // header and the most padding there can be.
        let mut buf = self.bufs.pop().unwrap_or_default();
        let room = SEG_HEADER + frame as usize + self.active.align as usize;
        let from = lead(&mut buf, self.active.file.direct_mem_align(), room);
        if needs_roll {
            // The batch opens the next segment, whose header goes out with
            // it in the same write. `roll_on` rewrites both headers if a spare
            // retry ends up producing the other segment kind.
            let next_seq = self.active.seq + 1;
            let roll_kind = self.spare.expected_kind();
            let roll_seal = Seal::of_segment(Format::WRITTEN, roll_kind, self.secret, next_seq);
            SegHeader {
                format: Format::WRITTEN,
                seq: next_seq,
                first,
                size: self.cfg.segment_size,
                cluster_id: self.cluster_id,
                prev_chain_hash: self.head_chain,
                secret: self.secret,
                kind: roll_kind,
            }
            .encode(&mut buf);
            // Padded as this segment's batches are: the next one is in the
            // same directory. Were its unit to differ, the append after this
            // one would open the segment after it.
            let end = SEG_HEADER as u64 + frame;
            let pad = padding(end, self.active.align, self.cfg.segment_size);
            let chain = encode_frame_with_flight(
                &mut buf,
                roll_seal,
                first,
                view,
                self.head_chain,
                records,
                pad as usize,
                0,
                k_flag,
            );
            self.in_flight.push_back(InFlight {
                last,
                end: end + pad,
                empty: false,
                header_or_first: true,
                rolling: Some(Rolling {
                    buf,
                    from,
                    pad: pad as usize,
                    kind: roll_kind,
                    retried: false,
                }),
                chain,
            });
            self.head_offset = end + pad;
            self.head_last = last;
            self.head_chain = chain;
            if let Err(e) = self.roll_on() {
                self.stopped = true;
                self.shared.halted.store(true, Ordering::Release);
                self.in_flight.clear();
                return Err(e);
            }
            return Ok(());
        }
        let seal = Seal::of_segment(
            Format::WRITTEN,
            self.active.kind,
            self.secret,
            self.active.seq,
        );
        let at = if self.active.headed {
            self.head_offset
        } else {
            // The header goes out with the first batch, in the same write.
            SegHeader {
                format: Format::WRITTEN,
                seq: self.active.seq,
                first: self.active.first,
                size: self.active.size,
                cluster_id: self.cluster_id,
                prev_chain_hash: self.active.prev_chain_hash,
                secret: self.secret,
                kind: self.active.kind,
            }
            .encode(&mut buf);
            0
        };
        let end = self.head_offset + frame;
        let pad = padding(end, self.active.align, self.active.size);
        let chain = encode_frame_with_flight(
            &mut buf,
            seal,
            first,
            view,
            self.head_chain,
            records,
            pad as usize,
            c_flag,
            k_flag,
        );
        if let Err(e) = self
            .active
            .file
            .begin_write_sync_from(at, buf, from, pad as usize)
        {
            self.stopped = true;
            self.shared.halted.store(true, Ordering::Release);
            self.in_flight.clear();
            return Err(LogError::Io(e));
        }
        self.in_flight.push_back(InFlight {
            last,
            end: end + pad,
            empty: false,
            header_or_first,
            rolling: None,
            chain,
        });
        self.head_offset = end + pad;
        self.head_last = last;
        self.head_chain = chain;
        Ok(())
    }
}

impl Log for Wal {
    fn last(&self) -> Lsn {
        self.last
    }

    fn first(&self) -> Lsn {
        self.shared
            .segments()
            .first()
            .map(|s| s.first)
            .unwrap_or(self.last.next())
    }

    fn max_batch(&self) -> usize {
        (self.cfg.segment_size - (SEG_HEADER + FRAME_HEADER) as u64).min(1 << 30) as usize
    }

    fn appends_in_flight(&self) -> usize {
        self.effective_in_flight()
    }

    fn last_chain_hash(&self) -> Option<u64> {
        Some(self.last_chain_hash())
    }

    /// Appends in view 0, the view of a log on its own (D298).
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.append(0, records)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        if self.stopped {
            return None;
        }
        let (empty, rolling) = {
            let flight = self.in_flight.front()?;
            (flight.empty, flight.rolling.is_some())
        };
        if empty {
            let flight = self.in_flight.pop_front()?;
            return Some(Ok(flight.last));
        }
        if rolling {
            if let Err(e) = self.roll_on() {
                self.stopped = true;
                self.shared.halted.store(true, Ordering::Release);
                self.in_flight.clear();
                return Some(Err(e));
            }
            if self.in_flight.front()?.rolling.is_some() {
                return None;
            }
        }
        let (buf, result) = self.active.file.poll_write_sync()?;
        let flight = self.in_flight.pop_front()?;
        if self.bufs.len() < self.cfg.writes_in_flight {
            self.bufs.push(buf);
        }
        match result {
            Ok(()) => {
                self.active.offset = flight.end;
                if !self.active.headed {
                    self.active.headed = true;
                    self.shared.headed.store(self.active.seq, Ordering::Release);
                    self.wake_archive_shipper();
                }
                self.first_pending = false;
                self.chain = flight.chain;
                self.last = flight.last;
                self.shared.durable.store(self.last.0, Ordering::Release);
                self.poll_spare();
                Some(Ok(self.last))
            }
            Err(e) => {
                // The batch may or may not be on disk. Nothing more is
                // written, and above all nothing is synced again.
                self.stopped = true;
                self.shared.halted.store(true, Ordering::Release);
                self.in_flight.clear();
                Some(Err(LogError::Io(e)))
            }
        }
    }

    fn wait_append(&mut self, timeout: Duration) {
        match self.in_flight.front() {
            Some(flight) if flight.rolling.is_some() => {
                // Waiting for the next segment. Once it is prepared, or its
                // preparation failed, the next poll moves on at once.
                if let Spare::Preparing { pending, .. } = &mut self.spare {
                    pending.wait(timeout);
                }
            }
            Some(flight) if !flight.empty => self.active.file.wait_write_sync(timeout),
            _ => std::thread::park_timeout(timeout),
        }
    }

    fn wait_ends_on_bell(&self) -> bool {
        // Only a wait on the segment's write can; one for the next segment
        // to be prepared, or with nothing written, cannot.
        match self.in_flight.front() {
            Some(flight) if flight.rolling.is_none() && !flight.empty => {
                self.active.file.wait_ends_on_bell()
            }
            _ => false,
        }
    }

    fn watch_fd(&mut self, fd: Option<i32>) -> bool {
        self.watch_fd = fd;
        self.active.file.watch_fd(fd)
    }

    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.wake = wake.clone();
        self.active.file.set_wake(wake);
    }

    fn shares_full_flushes(&self) -> bool {
        self.shared.dir.shares_full_flushes()
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        if from > self.last.next() {
            return Err(LogError::OutOfRange(from));
        }
        let mut reader = WalReader::new(self.shared.clone());
        let mut at = from;
        while at <= self.last {
            let next = reader.read(at, usize::MAX, visit)?;
            if next == at {
                return Err(corrupt(at, "durable records cannot be read back"));
            }
            at = next;
        }
        Ok(())
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.shared.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(WalReader::new(self.shared.clone())))
    }

    fn reader_factory(&self) -> Option<zr_core::LogReaderFactory> {
        let shared = self.shared.clone();
        Some(Arc::new(move || {
            Ok(Box::new(WalReader::new(shared.clone())))
        }))
    }

    fn note_idle(&mut self) {
        Wal::note_idle(self);
    }

    /// Records where the log ends, so that the next open can take the end of
    /// the last segment, and the segment prepared after it, as they are
    /// instead of wiping and preparing them again (D201). Everything
    /// appended is durable already, and nothing more is appended.
    fn close(&mut self) -> Result<(), LogError> {
        if self.stopped || self.closed || self.halted() {
            return Err(LogError::Stopped);
        }
        if !self.in_flight.is_empty() {
            return Err(LogError::Busy);
        }
        self.finish_idle();
        self.idle.file = None;
        if self.archive_callback.is_some()
            && self.shared.archived_seq.load(Ordering::Acquire) < self.active.seq
        {
            match self.archive_active_segment_inner() {
                Ok(_) => {}
                Err(ArchiveCutError::Sink(_)) => {}
                Err(ArchiveCutError::Disk(e)) => {
                    self.stopped = true;
                    self.shared.halted.store(true, Ordering::Release);
                    self.stop_archive_shipper();
                    return Err(e);
                }
            }
        }
        self.stop_archive_shipper();
        self.closed = true;
        self.poll_spare();
        let closed = Closed {
            seq: self.active.seq,
            tail: self.active.offset,
            last: self.last,
            spare: if matches!(self.spare, Spare::Ready { .. }) {
                self.cfg.segment_size
            } else {
                0
            },
        };
        let dir = &self.shared.dir;
        if self.marked {
            // Nothing was appended since the open, which left the record
            // it found. One that says what this one would is kept as it is.
            if read_closed(&**dir)? == Some(closed) {
                if dir.exists(IDLE_NAME)? {
                    let mut idle_file = dir.open(IDLE_NAME)?;
                    idle_file.set_len(0)?;
                    idle_file.sync()?;
                    drop(idle_file);
                    dir.remove(IDLE_NAME)?;
                    dir.sync()?;
                }
                return Ok(());
            }
            unmark(&**dir)?;
            self.marked = false;
        }
        if self.active.kind == SegKind::Reused
            && self.active.offset + FRAME_HEADER as u64 <= self.active.size
        {
            // Clear a chance per-segment batch magic at the tail of a reused
            // segment so reopening after a clean close never rejects an intact
            // log on a 2^-32 earlier-life collision.
            let mut tail = [0u8; FRAME_HEADER];
            let got = read_full(&*self.active.file, self.active.offset, &mut tail)?;
            let seal = Seal::of_segment(
                self.active.format,
                self.active.kind,
                self.secret,
                self.active.seq,
            );
            if got == FRAME_HEADER && tail[FRAME_HEADER - 4..FRAME_HEADER] == seal.magic() {
                let clear_at = self.active.offset + (FRAME_HEADER - 4) as u64;
                let cleared = self
                    .active
                    .file
                    .write_at(clear_at, &[0u8; 4])
                    .and_then(|()| self.active.file.sync());
                if let Err(e) = cleared {
                    self.stopped = true;
                    self.shared.halted.store(true, Ordering::Release);
                    return Err(LogError::Io(e));
                }
            }
        }
        let mut file = dir.create(CLOSED_NAME)?;
        file.write_at(0, &closed.encode())?;
        file.sync()?;
        drop(file);
        if dir.exists(IDLE_NAME)? {
            let mut idle_file = dir.open(IDLE_NAME)?;
            idle_file.set_len(0)?;
            idle_file.sync()?;
            drop(idle_file);
            dir.remove(IDLE_NAME)?;
        }
        dir.sync()?;
        Ok(())
    }

    /// A scrub of the segments below the one being written, which reads
    /// through handles of its own and takes none of the log's locks.
    ///
    /// The segment that holds the damage the open kept is passed by: the
    /// damage is reported already, by whoever opened the log.
    fn scrubber(&self) -> Option<Box<dyn zr_core::Scrub>> {
        let mut scrub = crate::scrub::WalScrub::new(self.shared.clone());
        if let Some((seq, _)) = &self.open_damage {
            scrub.remember(*seq);
        }
        Some(Box::new(scrub))
    }

    /// Halts the log as a failed write or sync stops it: what is in
    /// flight goes on to its end, and nothing more is begun on the disk,
    /// by a release either.
    fn halt_handle(&self) -> Option<LogHalt> {
        Some(LogHalt::new(self.shared.halted.clone()))
    }

    /// What [`Wal::open_deferring`] kept; never anything after
    /// [`Wal::open`] or [`Wal::open_with_secret`].
    fn damage_at_open(&self) -> Option<OpenDamage> {
        self.open_damage.as_ref().map(|(_, damage)| damage.clone())
    }

    fn cut_at_open(&self) -> Option<OpenCut> {
        self.open_cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_built_for_memory_on_an_alignment_starts_on_it_and_does_not_move_as_it_grows() {
        for (mem_align, len) in [(4096, 1), (4096, 5000), (512, 48), (16, 100)] {
            let mut buf = vec![9u8; 3];
            let from = lead(&mut buf, mem_align, len);
            assert!(from < mem_align);
            assert_eq!(buf.len(), from);
            assert!(buf.iter().all(|byte| *byte == 0));
            assert_eq!((buf.as_ptr().addr() + from) % mem_align, 0);
            let at = buf.as_ptr();
            buf.resize(from + len, 1);
            assert_eq!(buf.as_ptr(), at, "{mem_align} {len}");
        }
        // Nothing before it where the file asks for no alignment.
        let mut buf = vec![9u8; 3];
        assert_eq!(lead(&mut buf, 1, 100), 0);
        assert!(buf.is_empty());
    }

    #[test]
    fn a_pass_of_the_scrub_ends_while_both_of_the_logs_locks_are_held() {
        use zr_io::{SimClock, SimDisk};
        let clock = SimClock::new(0);
        let disk = SimDisk::new(3, clock.clone());
        let mut wal = Wal::open(
            disk.dir("wal"),
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
        )
        .unwrap();
        let payload = vec![7u8; 300];
        while wal.segments() < 6 {
            let mut records = Records::new();
            for _ in 0..3 {
                records.push(&payload);
            }
            wal.begin_append(&records).unwrap();
            while wal.poll_append().is_none() {
                clock.advance(25_000);
            }
        }
        let mut scrub = wal.scrubber().unwrap();
        // The lock the writer takes for its segments, and the one a release
        // holds, both held while the scrub makes a whole pass on another
        // thread: a scrub that took either would never end it.
        let segments = wal.shared.segments();
        let stopped = wal
            .shared
            .release_stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut checked = 0;
            loop {
                let step = scrub.step(1 << 20);
                assert_eq!(step.damage, None);
                checked += step.checked;
                if step.passed {
                    let _ = tx.send(checked);
                    return;
                }
            }
        });
        let checked = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("a pass of the scrub ends while the log's locks are held");
        assert!(checked > 4 * (SEG_HEADER as u64), "{checked}");
        drop(stopped);
        drop(segments);
    }

    #[test]
    fn watch_fd_and_set_wake_carry_across_segment_rolls_and_clear_on_drop() {
        use std::os::fd::RawFd;
        use zr_io::{DirLock, IoBuf, Pending, SimClock, SimDisk};

        type LogEvent = (String, &'static str, Option<RawFd>);

        struct TrackDir {
            inner: Arc<dyn Dir>,
            events: Arc<Mutex<Vec<LogEvent>>>,
        }

        impl TrackDir {
            fn wrap(inner: Arc<dyn Dir>, events: Arc<Mutex<Vec<LogEvent>>>) -> Arc<dyn Dir> {
                Arc::new(TrackDir { inner, events })
            }
        }

        impl Dir for TrackDir {
            fn list(&self) -> io::Result<Vec<String>> {
                self.inner.list()
            }
            fn exists(&self, name: &str) -> io::Result<bool> {
                self.inner.exists(name)
            }
            fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
                Ok(Box::new(TrackFile {
                    name: name.to_string(),
                    inner: self.inner.open(name)?,
                    events: self.events.clone(),
                }))
            }
            fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
                Ok(Box::new(TrackFile {
                    name: name.to_string(),
                    inner: self.inner.create(name)?,
                    events: self.events.clone(),
                }))
            }
            fn remove(&self, name: &str) -> io::Result<()> {
                self.inner.remove(name)
            }
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                self.inner.rename(from, to)
            }
            fn sync(&self) -> io::Result<()> {
                self.inner.sync()
            }
            fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
                Ok(TrackDir::wrap(
                    self.inner.subdir(name)?,
                    self.events.clone(),
                ))
            }
            fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
                self.inner.begin_prepare(name, len)
            }
            fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
                self.inner.lock(name)
            }
            fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
                self.inner.lock_anywhere(name)
            }
            fn write_unit(&self) -> usize {
                self.inner.write_unit()
            }
        }

        struct TrackFile {
            name: String,
            inner: Box<dyn File>,
            events: Arc<Mutex<Vec<LogEvent>>>,
        }

        impl File for TrackFile {
            fn len(&self) -> io::Result<u64> {
                self.inner.len()
            }
            fn write_unit(&self) -> usize {
                self.inner.write_unit()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read_at(offset, buf)
            }
            fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
                self.inner.write_at(offset, data)
            }
            fn sync(&mut self) -> io::Result<()> {
                self.inner.sync()
            }
            fn set_len(&mut self, len: u64) -> io::Result<()> {
                self.inner.set_len(len)
            }
            fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
                self.inner.begin_write_sync(offset, buf)
            }
            fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
                self.inner.poll_write_sync()
            }
            fn wait_write_sync(&mut self, timeout: Duration) {
                self.inner.wait_write_sync(timeout);
            }
            fn watch_fd(&mut self, fd: Option<RawFd>) -> bool {
                self.events
                    .lock()
                    .unwrap()
                    .push((self.name.clone(), "watch_fd", fd));
                fd.is_some()
            }
            fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
                self.events.lock().unwrap().push((
                    self.name.clone(),
                    "set_wake",
                    wake.as_ref().map(|_| 1),
                ));
            }
        }

        let clock = SimClock::new(0);
        let disk = SimDisk::new(7, clock.clone());
        let events = Arc::new(Mutex::new(Vec::new()));
        let dir = TrackDir::wrap(disk.dir("wal"), events.clone());
        let mut wal = Wal::open(
            dir,
            WalConfig {
                segment_size: 4096,
                ..WalConfig::default()
            },
        )
        .unwrap();

        assert!(wal.watch_fd(Some(42)));
        wal.set_wake(Some(Arc::new(|| {})));

        let payload = vec![5u8; 512];
        while wal.segments() < 2 {
            let mut records = Records::new();
            for _ in 0..3 {
                records.push(&payload);
            }
            wal.begin_append(&records).unwrap();
            while wal.poll_append().is_none() {
                clock.advance(25_000);
            }
        }
        drop(wal);

        let log = events.lock().unwrap().clone();
        // Segment 1 received the initial hooks, then cleared them before
        // segment 2 received them, and segment 2 cleared them on drop.
        assert!(log.len() >= 8, "unexpected hook log: {log:?}");
        let seg1 = log[0].0.clone();
        assert_eq!(log[0], (seg1.clone(), "watch_fd", Some(42)));
        assert_eq!(log[1], (seg1.clone(), "set_wake", Some(1)));
        assert_eq!(log[2], (seg1.clone(), "watch_fd", None));
        assert_eq!(log[3], (seg1.clone(), "set_wake", None));
        let seg2 = log[4].0.clone();
        assert_ne!(seg1, seg2, "roll must switch to a new segment file");
        assert_eq!(log[4], (seg2.clone(), "watch_fd", Some(42)));
        assert_eq!(log[5], (seg2.clone(), "set_wake", Some(1)));
        assert_eq!(
            log[log.len() - 2],
            (seg2.clone(), "watch_fd", None),
            "drop must clear watch_fd on active segment: {log:?}"
        );
        assert_eq!(
            log[log.len() - 1],
            (seg2, "set_wake", None),
            "drop must clear set_wake on active segment: {log:?}"
        );
    }
}
