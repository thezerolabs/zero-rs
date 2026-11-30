//! The writer, and opening a log after a crash.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Dir, File, IoBuf, Pending};

use crate::format::{
    FRAME_HEADER, SEG_HEADER, Scan, SegHeader, SegReader, Torn, batch_after, encode_frame,
    frame_len, parse_segment_name, segment_name,
};
use crate::reader::WalReader;

/// The smallest segment size accepted.
const MIN_SEGMENT: u64 = 4096;
/// The largest segment size accepted.
const MAX_SEGMENT: u64 = 1 << 40;

/// Settings for a [`Wal`].
#[derive(Clone, Debug)]
pub struct WalConfig {
    /// The size of each segment file in bytes. A batch has to fit in one
    /// segment, so this bounds the size of a batch as well. Changing it
    /// affects segments created from then on.
    pub segment_size: u64,
}

impl Default for WalConfig {
    fn default() -> WalConfig {
        WalConfig {
            segment_size: 64 << 20,
        }
    }
}

/// What is known about a segment without opening it.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SegInfo {
    pub seq: u64,
    pub first: Lsn,
    pub size: u64,
}

/// What the writer and its readers share.
pub(crate) struct Shared {
    pub dir: Arc<dyn Dir>,
    /// The last durable position.
    pub durable: AtomicU64,
    /// The highest sequence number of a segment whose header is durable.
    pub headed: AtomicU64,
    /// The segments in use, oldest first. The last one is being written.
    segments: Mutex<Vec<SegInfo>>,
}

impl Shared {
    pub(crate) fn segments(&self) -> MutexGuard<'_, Vec<SegInfo>> {
        self.segments.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Removes whole segments that hold only records before `lsn`.
    ///
    /// A segment goes only when the one after it has a durable header.
    /// Otherwise a crash could leave no segment that says where the log had
    /// got to.
    pub(crate) fn release_before(&self, lsn: Lsn) -> Result<(), LogError> {
        let mut removed = false;
        loop {
            let seq = {
                let segs = self.segments();
                if segs.len() < 2 {
                    break;
                }
                let next = segs[1];
                if next.first > lsn || next.seq > self.headed.load(Ordering::Acquire) {
                    break;
                }
                segs[0].seq
            };
            // Oldest first, so that whatever part of this survives a crash
            // leaves the segments without a hole.
            match self.dir.remove(&segment_name(seq)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LogError::Io(e)),
            }
            let mut segs = self.segments();
            if segs.first().is_some_and(|s| s.seq == seq) {
                segs.remove(0);
            }
            removed = true;
        }
        if removed {
            self.dir.sync()?;
        }
        Ok(())
    }
}

/// The segment being written.
struct Active {
    file: Box<dyn File>,
    seq: u64,
    size: u64,
    first: Lsn,
    /// Where the next batch goes.
    offset: u64,
    /// Whether the segment's header is on disk.
    headed: bool,
}

struct InFlight {
    /// The last position once this append is durable.
    last: Lsn,
    /// Where the batch after this one goes.
    end: u64,
    /// An append of no records: nothing was written.
    empty: bool,
}

/// The segment after the active one.
enum Spare {
    None,
    Preparing(Box<dyn Pending>),
    Ready,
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
    buf: IoBuf,
    in_flight: Option<InFlight>,
    spare: Spare,
    stopped: bool,
}

fn corrupt(lsn: Lsn, detail: impl Into<String>) -> LogError {
    LogError::Corrupt {
        lsn,
        detail: detail.into(),
    }
}

/// Waits for work on another thread. The simulated disk answers at once; a
/// real one takes as long as writing a segment of zeros.
fn wait(mut pending: Box<dyn Pending>) -> io::Result<()> {
    loop {
        if let Some(result) = pending.poll() {
            return result;
        }
        std::thread::sleep(Duration::from_micros(100));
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
fn settle_tail(file: &mut dyn File, from: u64, tail: u64, size: u64) -> io::Result<()> {
    let mut last = vec![0u8; (tail - from) as usize];
    let mut got = 0;
    while got < last.len() {
        let n = file.read_at(from + got as u64, &mut last[got..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n;
    }
    file.write_at(from, &last)?;
    let zeros = vec![0u8; (1usize << 20).min((size - tail) as usize)];
    let mut at = tail;
    while at < size {
        let n = zeros.len().min((size - at) as usize);
        file.write_at(at, &zeros[..n])?;
        at += n as u64;
    }
    file.sync()
}

impl Wal {
    /// Opens the log in `dir`, creating it if the directory holds none.
    ///
    /// A torn last batch is cut off and what follows it is wiped. Damage
    /// anywhere else in the segment headers or in the last segment is an
    /// error, zeros included where a batch that goes on from them follows
    /// (D132); damage inside older segments is found when they are read. The
    /// last batch found is written and synced again, so that it is durable
    /// even if the sync that should have made it so had failed.
    pub fn open(dir: Arc<dyn Dir>, cfg: WalConfig) -> Result<Wal, LogError> {
        if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&cfg.segment_size) {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segment size out of range",
            )));
        }
        let mut seqs: Vec<u64> = dir
            .list()?
            .iter()
            .filter_map(|n| parse_segment_name(n))
            .collect();
        seqs.sort_unstable();

        let mut valid: Vec<SegInfo> = Vec::new();
        let mut blank: Vec<u64> = Vec::new();
        for seq in seqs {
            let file = dir.open(&segment_name(seq))?;
            let mut head = [0u8; SEG_HEADER];
            let mut got = 0;
            while got < SEG_HEADER {
                let n = file.read_at(got as u64, &mut head[got..])?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            let unwritten = if head[..got].iter().all(|b| *b == 0) {
                // Zeros where the header should be. The segment's first
                // write held the header and a batch whose header was in the
                // same sector, so a batch later in the file shows that the
                // segment was in use and its first sector was lost (D132).
                let len = file.len()?;
                if last_data(&*file, got as u64, len)?.is_some()
                    && batch_after(&*file, SEG_HEADER as u64, len, Lsn(1))?
                {
                    return Err(corrupt(
                        Lsn::ZERO,
                        format!("segment {seq} has lost its header but holds batches"),
                    ));
                }
                true
            } else {
                // A first write that stopped inside the header.
                got == SEG_HEADER
                    && head[SEG_HEADER - 1] == 0
                    && SegHeader::decode(&head).is_none()
                    && last_data(&*file, SEG_HEADER as u64, file.len()?)?.is_none()
            };
            if unwritten {
                // Prepared and never written, or its first write was lost.
                blank.push(seq);
                continue;
            }
            if let Some(b) = blank.first() {
                return Err(corrupt(
                    Lsn::ZERO,
                    format!("segment {b} has no header but segment {seq} follows it"),
                ));
            }
            let header = if got == SEG_HEADER {
                SegHeader::decode(&head)
            } else {
                None
            };
            let Some(header) = header else {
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
                    return Err(corrupt(
                        header.first,
                        format!("segment {seq} does not continue segment {}", prev.seq),
                    ));
                }
            }
            valid.push(SegInfo {
                seq,
                first: header.first,
                size: header.size,
            });
        }
        if valid.is_empty() && blank.iter().any(|s| *s > 2) {
            return Err(corrupt(Lsn::ZERO, "the segment written last is missing"));
        }
        for seq in &blank {
            dir.remove(&segment_name(*seq))?;
        }

        let (active, last) = match valid.last().copied() {
            Some(info) => {
                let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?);
                let mut offset = SEG_HEADER as u64;
                let mut next = info.first;
                // Where the last whole batch starts. The header counts as
                // part of the segment's first batch: they were one write.
                let mut last_start = 0;
                loop {
                    match reader.scan(offset, info.size)? {
                        Scan::Frame { first, count, end } => {
                            if first != next {
                                return Err(corrupt(
                                    next,
                                    format!("found a batch that starts at {first}"),
                                ));
                            }
                            last_start = if offset == SEG_HEADER as u64 {
                                0
                            } else {
                                offset
                            };
                            offset = end;
                            next = Lsn(next.0 + count as u64);
                        }
                        Scan::End => {
                            // Zeros where the next header would be. They are
                            // the end of the log unless a batch that goes on
                            // from it follows them: a crash leaves at most
                            // the one batch it was writing, and that batch's
                            // header is where the zeros are (D132).
                            let file = reader.file();
                            if last_data(file, offset, info.size)?.is_some()
                                && batch_after(file, offset, info.size, next)?
                            {
                                return Err(corrupt(
                                    next,
                                    "a batch is missing, and the log goes on after it",
                                ));
                            }
                            break;
                        }
                        Scan::Bad { why, torn } => {
                            // A batch that did not reach the disk whole
                            // before a crash is the end of the log. Anything
                            // else is damage to records that were
                            // acknowledged, and is never cut off quietly.
                            let is_tail = match torn {
                                Torn::No => false,
                                Torn::Maybe {
                                    zeros_from,
                                    batch_from,
                                } => {
                                    let file = reader.file();
                                    let zeros = match zeros_from {
                                        Some(at) => last_data(file, at, info.size)?.is_none(),
                                        None => true,
                                    };
                                    let no_batch = match batch_from {
                                        Some(at) => !batch_after(file, at, info.size, next)?,
                                        None => true,
                                    };
                                    zeros && no_batch
                                }
                            };
                            if !is_tail {
                                return Err(corrupt(next, why));
                            }
                            break;
                        }
                    }
                }
                let mut file = reader.into_file();
                settle_tail(&mut *file, last_start, offset, info.size)?;
                let active = Active {
                    file,
                    seq: info.seq,
                    size: info.size,
                    first: info.first,
                    offset,
                    headed: true,
                };
                (active, Lsn(next.0 - 1))
            }
            None => {
                wait(dir.begin_prepare(&segment_name(1), cfg.segment_size))?;
                let file = dir.open(&segment_name(1))?;
                valid.push(SegInfo {
                    seq: 1,
                    first: Lsn(1),
                    size: cfg.segment_size,
                });
                let active = Active {
                    file,
                    seq: 1,
                    size: cfg.segment_size,
                    first: Lsn(1),
                    offset: SEG_HEADER as u64,
                    headed: false,
                };
                (active, Lsn::ZERO)
            }
        };

        let shared = Arc::new(Shared {
            dir,
            durable: AtomicU64::new(last.0),
            headed: AtomicU64::new(if active.headed { active.seq } else { 0 }),
            segments: Mutex::new(valid),
        });
        let mut wal = Wal {
            shared,
            cfg,
            active,
            last,
            buf: IoBuf::new(),
            in_flight: None,
            spare: Spare::None,
            stopped: false,
        };
        wal.prepare_spare();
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

    fn prepare_spare(&mut self) {
        let name = segment_name(self.active.seq + 1);
        self.spare = Spare::Preparing(self.shared.dir.begin_prepare(&name, self.cfg.segment_size));
    }

    fn poll_spare(&mut self) {
        if let Spare::Preparing(p) = &mut self.spare {
            match p.poll() {
                None => {}
                Some(Ok(())) => self.spare = Spare::Ready,
                // Tried again, and reported, when the segment is needed.
                Some(Err(_)) => self.spare = Spare::None,
            }
        }
    }

    /// Moves on to the next segment.
    fn roll(&mut self) -> Result<(), LogError> {
        let seq = self.active.seq + 1;
        match std::mem::replace(&mut self.spare, Spare::None) {
            Spare::Ready => {}
            Spare::Preparing(p) => wait(p)?,
            Spare::None => wait(
                self.shared
                    .dir
                    .begin_prepare(&segment_name(seq), self.cfg.segment_size),
            )?,
        }
        let file = self.shared.dir.open(&segment_name(seq))?;
        let first = self.last.next();
        let size = self.cfg.segment_size;
        self.shared.segments().push(SegInfo { seq, first, size });
        self.active = Active {
            file,
            seq,
            size,
            first,
            offset: SEG_HEADER as u64,
            headed: false,
        };
        self.prepare_spare();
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

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        if self.in_flight.is_some() {
            return Err(LogError::Busy);
        }
        if records.is_empty() {
            self.in_flight = Some(InFlight {
                last: self.last,
                end: self.active.offset,
                empty: true,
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
        if self.active.offset + frame > self.active.size
            && let Err(e) = self.roll()
        {
            self.stopped = true;
            return Err(e);
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        let at = if self.active.headed {
            self.active.offset
        } else {
            // The header goes out with the first batch, in the same write.
            SegHeader {
                seq: self.active.seq,
                first: self.active.first,
                size: self.active.size,
            }
            .encode(&mut buf);
            0
        };
        encode_frame(&mut buf, self.last.next(), records);
        if let Err(e) = self.active.file.begin_write_sync(at, buf) {
            self.stopped = true;
            return Err(LogError::Io(e));
        }
        self.in_flight = Some(InFlight {
            last: Lsn(self.last.0 + records.len() as u64),
            end: self.active.offset + frame,
            empty: false,
        });
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        if self.in_flight.as_ref()?.empty {
            self.in_flight = None;
            return Some(Ok(self.last));
        }
        let (buf, result) = self.active.file.poll_write_sync()?;
        let flight = self.in_flight.take()?;
        self.buf = buf;
        match result {
            Ok(()) => {
                self.active.offset = flight.end;
                if !self.active.headed {
                    self.active.headed = true;
                    self.shared.headed.store(self.active.seq, Ordering::Release);
                }
                self.last = flight.last;
                self.shared.durable.store(self.last.0, Ordering::Release);
                self.poll_spare();
                Some(Ok(self.last))
            }
            Err(e) => {
                // The batch may or may not be on disk. Nothing more is
                // written, and above all nothing is synced again.
                self.stopped = true;
                Some(Err(LogError::Io(e)))
            }
        }
    }

    fn wait_append(&mut self, timeout: Duration) {
        match &self.in_flight {
            Some(flight) if !flight.empty => self.active.file.wait_write_sync(timeout),
            _ => std::thread::park_timeout(timeout),
        }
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
}
