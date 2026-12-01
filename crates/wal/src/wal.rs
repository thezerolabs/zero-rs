//! The writer, and opening a log after a crash.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Dir, File, IoBuf, Pending};

use crate::format::{
    CLOSED_LEN, CLOSED_NAME, Closed, FRAME_HEADER, Format, MAX_PAD, SEG_HEADER, Scan, SegHeader,
    SegReader, Torn, batch_after, encode_frame, frame_len, parse_segment_name, segment_name,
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
    pub format: Format,
    /// What its header names as the chain hash of the last batch before
    /// it: the anchor of its chain.
    pub prev_chain_hash: u64,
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
    /// Whether the segment's header is on disk as it is to stay. Until it
    /// is, it goes out with the first batch, in the same write.
    headed: bool,
    /// The format of the segment once it is headed. A segment of format 1
    /// takes no more batches (DX0404).
    format: Format,
    /// The chain hash its header names for the batch before its first.
    prev_chain_hash: u64,
    /// What its batches are padded to, so that each starts where the
    /// device can take a write directly; 1 for no padding (DX0601).
    align: u64,
}

/// What to pad the batches of `file` to: the alignment its direct writes
/// need, if it has one and a batch header can say how much padding that
/// takes; otherwise 1, for none.
fn pad_align(file: &dyn File) -> u64 {
    let align = file.direct_align() as u64;
    if align > 1 && align.is_power_of_two() && align - 1 <= MAX_PAD {
        align
    } else {
        1
    }
}

/// The zero bytes that take a batch ending at `end` to the next multiple of
/// `align`, but not past `size`, the end of its segment.
fn padding(end: u64, align: u64, size: u64) -> u64 {
    if align <= 1 {
        return 0;
    }
    end.next_multiple_of(align).min(size).saturating_sub(end)
}

struct InFlight {
    /// The last position once this append is durable.
    last: Lsn,
    /// Where the batch after this one goes.
    end: u64,
    /// An append of no records: nothing was written.
    empty: bool,
    /// A batch that opens the next segment and waits until it is prepared.
    rolling: Option<Rolling>,
    /// The chain hash of the last batch once this append is durable.
    chain: u64,
}

/// A batch waiting for the next segment (D202).
struct Rolling {
    /// The next segment's header and the batch, written together.
    buf: IoBuf,
    /// Whether a failed preparation of the segment has been tried again.
    retried: bool,
}

/// The segment after the active one.
enum Spare {
    None,
    Preparing(Box<dyn Pending>),
    Ready,
    /// Tried again when the segment is needed, and reported if that fails
    /// too.
    Failed(io::Error),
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
    /// Closed in order: nothing more is appended.
    closed: bool,
    /// The chain hash of the last batch, which the next batch names as its
    /// parent. Zero when there is none: in an empty log, and after a batch
    /// of format 1 (DX0403).
    chain: u64,
    /// The cluster the log belongs to, written into the header of each new
    /// segment: what its segments of format 2 carry, or 0 (DX0407).
    cluster_id: u64,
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
fn check_headless(file: &dyn File, seq: u64, from: u64) -> Result<(), LogError> {
    let len = file.len()?;
    // The format went with the header: batches of either are looked for.
    if last_data(file, from, len)?.is_some()
        && batch_after(file, SEG_HEADER as u64, len, Lsn(1), None)?
    {
        return Err(corrupt(
            Lsn::ZERO,
            format!("segment {seq} has lost its header but holds batches"),
        ));
    }
    Ok(())
}

/// Whether segment `info` holds nothing but zeros after its header.
fn holds_only_its_header(dir: &dyn Dir, info: SegInfo) -> Result<bool, LogError> {
    let file = dir.open(&segment_name(info.seq))?;
    Ok(last_data(&*file, SEG_HEADER as u64, info.size)?.is_none())
}

/// The chain hash of the last batch of segment `info`, whose records end
/// where `until`, the first position of the segment after it, starts.
///
/// The batch headers are read from the anchor in the segment's header on,
/// each checked against the one before. The bodies are not read: damage to
/// them is found when they are read, as in any segment before the last
/// (DX0406).
fn last_chain_of(dir: &dyn Dir, info: SegInfo, until: Lsn) -> Result<u64, LogError> {
    let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?, info.format);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    while next < until {
        let batch = match reader.skim(offset, info.size)? {
            Ok(batch) => batch,
            Err(why) => {
                return Err(corrupt(
                    next,
                    format!(
                        "{why}, in segment {} before position {until}, where segment {} starts",
                        info.seq,
                        info.seq + 1
                    ),
                ));
            }
        };
        if let Some(why) = batch.out_of_place(info.format, next, chain) {
            return Err(corrupt(next, why));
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
    Ok(chain)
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

/// Where the last segment ends.
struct End {
    file: Box<dyn File>,
    /// Just after the last whole batch: where the next one goes.
    offset: u64,
    /// Where the last whole batch starts, the segment's header counting as
    /// part of its first batch.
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
}

/// Reads the last segment through to its last whole batch, checking that
/// each batch continues the chain of the one before, from the anchor in the
/// segment's header on.
fn find_end(dir: &dyn Dir, info: SegInfo, closed: Option<Closed>) -> Result<End, LogError> {
    let mut reader = SegReader::new(dir.open(&segment_name(info.seq))?, info.format);
    let mut offset = SEG_HEADER as u64;
    let mut next = info.first;
    let mut chain = info.prev_chain_hash;
    // Where the last whole batch starts. The header counts as part of the
    // segment's first batch: they were one write.
    let mut last_start = 0;
    let mut trusted = false;
    loop {
        match reader.scan(offset, info.size)? {
            Scan::Frame(batch) => {
                // A batch whose checksums pass is whole, so no crash left
                // it: one that is out of place is damage (DX0406).
                if let Some(why) = batch.out_of_place(info.format, next, chain) {
                    return Err(corrupt(next, why));
                }
                last_start = if offset == SEG_HEADER as u64 {
                    0
                } else {
                    offset
                };
                offset = batch.end;
                next = Lsn(next.0 + batch.count as u64);
                chain = batch.hash;
            }
            Scan::End => {
                // A record naming the last position there is names no
                // position after it (DX0872).
                trusted = closed.is_some_and(|c| {
                    c.seq == info.seq && c.tail == offset && c.last.0.checked_add(1) == Some(next.0)
                });
                // Zeros where the next header would be. They are the end of
                // the log unless a batch that goes on from it follows them:
                // a crash leaves at most the one batch it was writing, and
                // that batch's header is where the zeros are (D132). After a
                // close in order nothing was being written.
                let file = reader.file();
                if !trusted
                    && last_data(file, offset, info.size)?.is_some()
                    && batch_after(file, offset, info.size, next, Some(info.format))?
                {
                    return Err(corrupt(
                        next,
                        "a batch is missing, and the log goes on after it",
                    ));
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
                    } => {
                        let file = reader.file();
                        let zeros = match zeros_from {
                            Some(at) => last_data(file, at, info.size)?.is_none(),
                            None => true,
                        };
                        let no_batch = match batch_from {
                            Some(at) => !batch_after(file, at, info.size, next, Some(info.format))?,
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
    Ok(End {
        file: reader.into_file(),
        offset,
        last_start,
        next,
        chain,
        trusted,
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
    /// when they are read (DX0406). The last batch found is written and
    /// synced again, so that it is durable even if the sync that should have
    /// made it so had failed.
    ///
    /// After a close in order none of that is needed, and none of it is
    /// done: the end of the log and the segment prepared after it are taken
    /// as the close left them (D201).
    ///
    /// A log that zero-rs 0.2 wrote opens as it is, and goes on in format 2
    /// from its next batch on (DX0403, DX0404).
    pub fn open(dir: Arc<dyn Dir>, cfg: WalConfig) -> Result<Wal, LogError> {
        if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&cfg.segment_size) {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segment size out of range",
            )));
        }
        let names = dir.list()?;
        // What a close in order recorded. It is trusted only if the log ends
        // exactly where it says, and it is gone before anything is written.
        let marked = names.iter().any(|n| n == CLOSED_NAME);
        let closed = if marked { read_closed(&*dir)? } else { None };
        let mut seqs: Vec<u64> = names.iter().filter_map(|n| parse_segment_name(n)).collect();
        seqs.sort_unstable();

        let mut valid: Vec<SegInfo> = Vec::new();
        // The first segment of format 2 and the cluster it names.
        let mut cluster: Option<(u64, u64)> = None;
        let mut blank: Vec<u64> = Vec::new();
        // Segments a close in order found prepared and unwritten, and how
        // much of their headers was read: they are read through only if the
        // close turns out not to describe the log.
        let mut unread: Vec<(u64, u64)> = Vec::new();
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
                if closed.is_some_and(|c| c.left_unwritten(seq)) {
                    unread.push((seq, got as u64));
                } else {
                    check_headless(&*file, seq, got as u64)?;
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
                    // The first append after zero-rs 0.2 starts a segment of
                    // format 2 even when the last segment, of format 1,
                    // holds no batch; then both start at the same position,
                    // and the older one holds nothing but its header
                    // (DX0404).
                    let after_empty = header.first == prev.first
                        && prev.format == Format::V1
                        && header.format == Format::V2
                        && holds_only_its_header(&*dir, *prev)?;
                    if !after_empty {
                        return Err(corrupt(
                            header.first,
                            format!("segment {seq} does not continue segment {}", prev.seq),
                        ));
                    }
                }
                // Format 2 only ever follows format 1, and then it has no
                // chain hash to name for the segment before (DX0403).
                match (prev.format, header.format) {
                    (Format::V2, Format::V1) => {
                        return Err(corrupt(
                            header.first,
                            format!(
                                "segment {seq} is of format 1 and follows segment {}, of format 2",
                                prev.seq
                            ),
                        ));
                    }
                    (Format::V1, Format::V2) if header.prev_chain_hash != 0 => {
                        return Err(corrupt(
                            header.first,
                            format!(
                                "segment {seq} names a chain hash for segment {}, of format 1",
                                prev.seq
                            ),
                        ));
                    }
                    _ => {}
                }
            }
            if header.format == Format::V2 {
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
                prev_chain_hash: header.prev_chain_hash,
            });
        }
        if valid.is_empty() && blank.iter().any(|s| *s > 2) {
            return Err(corrupt(Lsn::ZERO, "the segment written last is missing"));
        }
        // The last segment starts where the one before it ends, and goes on
        // from its chain. Segments of format 1 carry no chain, but where they
        // end is checked all the same (DX0878). The links between older
        // segments are checked when they are read (DX0406).
        if let [.., prev, last] = valid.as_slice() {
            let chain = last_chain_of(&*dir, *prev, last.first)?;
            if prev.format == Format::V2
                && last.format == Format::V2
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

        let end = match valid.last() {
            Some(info) => Some(find_end(&*dir, *info, closed)?),
            None => None,
        };
        // A log closed in order before anything was appended to it: its
        // first segment and the one after it are as their preparation left
        // them.
        let empty = valid.is_empty()
            && closed
                .is_some_and(|c| c.seq == 1 && c.last == Lsn::ZERO && c.tail == SEG_HEADER as u64);
        let trusted = empty || end.as_ref().is_some_and(|e| e.trusted);
        if !trusted {
            for (seq, from) in &unread {
                check_headless(&*dir.open(&segment_name(*seq))?, *seq, *from)?;
            }
        }
        // The segment after the one to be written next.
        let spare_seq = valid.last().map_or(2, |info| info.seq + 1);
        let mut spare = Spare::None;
        let mut kept_first = None;
        for seq in &blank {
            // Prepared and synced before the close, and untouched since: it
            // is as it was then.
            let kept = trusted
                && unread.iter().any(|(s, _)| s == seq)
                && dir.open(&segment_name(*seq))?.len()? == cfg.segment_size;
            if kept && empty && *seq == 1 {
                kept_first = Some(dir.open(&segment_name(1))?);
                continue;
            }
            if kept && *seq == spare_seq {
                spare = Spare::Ready;
                continue;
            }
            dir.remove(&segment_name(*seq))?;
        }

        // The last segment, the last record and the chain hash of the last
        // batch. A last segment of format 1 takes no more batches: the next
        // append starts a segment of format 2 (DX0404).
        let (active, last, chain, found) = match (valid.last().copied(), end) {
            (Some(info), Some(end)) => {
                let mut file = end.file;
                if !end.trusted {
                    settle_tail(&mut *file, end.last_start, end.offset, info.size)?;
                }
                let align = pad_align(&*file);
                // Nothing but a header, left so by a crash in the segment's
                // first write. In a log that pads its batches, the header
                // goes out again with the first batch, the same bytes in
                // one write from the start of the segment, rather than the
                // batch going into the sector the header is in (DX0602).
                let rewrite_header = align > 1 && end.offset == SEG_HEADER as u64;
                let active = Active {
                    file,
                    seq: info.seq,
                    size: info.size,
                    first: info.first,
                    offset: end.offset,
                    headed: !rewrite_header,
                    format: info.format,
                    prev_chain_hash: info.prev_chain_hash,
                    align,
                };
                (active, Lsn(end.next.0 - 1), end.chain, true)
            }
            _ => {
                let file = match kept_first {
                    Some(file) => file,
                    None => {
                        wait(dir.begin_prepare(&segment_name(1), cfg.segment_size))?;
                        dir.open(&segment_name(1))?
                    }
                };
                valid.push(SegInfo {
                    seq: 1,
                    first: Lsn(1),
                    size: cfg.segment_size,
                    format: Format::V2,
                    prev_chain_hash: 0,
                });
                let align = pad_align(&*file);
                let active = Active {
                    file,
                    seq: 1,
                    size: cfg.segment_size,
                    first: Lsn(1),
                    offset: SEG_HEADER as u64,
                    headed: false,
                    format: Format::V2,
                    prev_chain_hash: 0,
                    align,
                };
                (active, Lsn::ZERO, 0, false)
            }
        };
        if marked {
            // Gone, and durably, before the first append: a batch torn later
            // at the same place must not find it and be left unwiped (D201).
            dir.remove(CLOSED_NAME)?;
            dir.sync()?;
        }

        let shared = Arc::new(Shared {
            dir,
            durable: AtomicU64::new(last.0),
            // The header of a segment found on disk is durable, whether or
            // not the first append writes it again.
            headed: AtomicU64::new(if found { active.seq } else { 0 }),
            segments: Mutex::new(valid),
        });
        let mut wal = Wal {
            shared,
            cfg,
            active,
            last,
            buf: IoBuf::new(),
            in_flight: None,
            spare,
            stopped: false,
            closed: false,
            chain,
            cluster_id: cluster.map_or(0, |(_, id)| id),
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
    /// and a reader is told it ([`WalReader::read_batches`]) (DX0408).
    pub fn begin_append_in(&mut self, view: u64, records: &Records) -> Result<(), LogError> {
        self.append(view, records)
    }

    /// The chain hash of the last batch, which the next batch will name as
    /// the hash of the batch before it.
    ///
    /// Zero when there is no such batch: in an empty log, and when the last
    /// batch was written by zero-rs 0.2 (format 1), which carries no chain
    /// (DX0403).
    pub fn last_chain_hash(&self) -> u64 {
        self.chain
    }

    /// A reader of this log, as [`Log::reader`] gives, of the type that can
    /// also tell each batch's view and chain hash.
    pub fn wal_reader(&self) -> WalReader {
        WalReader::new(self.shared.clone())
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
                Some(Err(e)) => self.spare = Spare::Failed(e),
            }
        }
    }

    /// Moves a batch that waits for the next segment on: once the segment is
    /// prepared, the log rolls onto it and the batch is written. Until then
    /// the batch stays in flight and the caller's thread is free (D202). A
    /// preparation that fails is tried once more; a second failure is the
    /// error.
    fn roll_on(&mut self) -> Result<(), LogError> {
        loop {
            self.poll_spare();
            let retried = match self.in_flight.as_ref().and_then(|f| f.rolling.as_ref()) {
                Some(rolling) => rolling.retried,
                None => return Ok(()),
            };
            match std::mem::replace(&mut self.spare, Spare::None) {
                Spare::Ready => break,
                Spare::Preparing(p) => {
                    self.spare = Spare::Preparing(p);
                    return Ok(());
                }
                Spare::Failed(e) if retried => return Err(LogError::Io(e)),
                Spare::Failed(_) => {
                    if let Some(rolling) = self.in_flight.as_mut().and_then(|f| f.rolling.as_mut())
                    {
                        rolling.retried = true;
                    }
                    self.prepare_spare();
                }
                Spare::None => self.prepare_spare(),
            }
        }
        let Some(rolling) = self.in_flight.as_mut().and_then(|f| f.rolling.take()) else {
            return Ok(());
        };
        let seq = self.active.seq + 1;
        let file = self.shared.dir.open(&segment_name(seq))?;
        let first = self.last.next();
        let size = self.cfg.segment_size;
        self.shared.segments().push(SegInfo {
            seq,
            first,
            size,
            format: Format::V2,
            prev_chain_hash: self.chain,
        });
        let align = pad_align(&*file);
        self.active = Active {
            file,
            seq,
            size,
            first,
            offset: SEG_HEADER as u64,
            headed: false,
            format: Format::V2,
            prev_chain_hash: self.chain,
            align,
        };
        self.prepare_spare();
        self.active
            .file
            .begin_write_sync(0, rolling.buf)
            .map_err(LogError::Io)
    }

    fn append(&mut self, view: u64, records: &Records) -> Result<(), LogError> {
        if self.stopped || self.closed {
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
                rolling: None,
                chain: self.chain,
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
        // one too (DX0872).
        let first = self.last.next();
        let Some(after) = first.0.checked_add(records.len() as u64) else {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the log has no positions left for the batch",
            )));
        };
        let last = Lsn(after - 1);
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        // A segment of format 1 takes no more batches (DX0404). Nor does
        // one whose batches end off the alignment the log pads to, as one
        // written before the log padded them: the next batch would go into
        // the sector the last one ends in (DX0602).
        if self.active.format == Format::V1
            || self.active.offset + frame > self.active.size
            || (self.active.headed && !self.active.offset.is_multiple_of(self.active.align))
        {
            // The batch opens the next segment, whose header goes out with
            // it in the same write.
            SegHeader {
                format: Format::V2,
                seq: self.active.seq + 1,
                first,
                size: self.cfg.segment_size,
                cluster_id: self.cluster_id,
                prev_chain_hash: self.chain,
            }
            .encode(&mut buf);
            // Padded as this segment's batches are: the next one is in the
            // same directory. Were its alignment to differ, the append after
            // this one would open the segment after it.
            let end = SEG_HEADER as u64 + frame;
            let pad = padding(end, self.active.align, self.cfg.segment_size);
            let chain = encode_frame(&mut buf, first, view, self.chain, records, pad as usize);
            self.in_flight = Some(InFlight {
                last,
                end: end + pad,
                empty: false,
                rolling: Some(Rolling {
                    buf,
                    retried: false,
                }),
                chain,
            });
            if let Err(e) = self.roll_on() {
                self.stopped = true;
                self.in_flight = None;
                return Err(e);
            }
            return Ok(());
        }
        let at = if self.active.headed {
            self.active.offset
        } else {
            // The header goes out with the first batch, in the same write.
            SegHeader {
                format: self.active.format,
                seq: self.active.seq,
                first: self.active.first,
                size: self.active.size,
                cluster_id: self.cluster_id,
                prev_chain_hash: self.active.prev_chain_hash,
            }
            .encode(&mut buf);
            0
        };
        let end = self.active.offset + frame;
        let pad = padding(end, self.active.align, self.active.size);
        let chain = encode_frame(&mut buf, first, view, self.chain, records, pad as usize);
        if let Err(e) = self.active.file.begin_write_sync(at, buf) {
            self.stopped = true;
            return Err(LogError::Io(e));
        }
        self.in_flight = Some(InFlight {
            last,
            end: end + pad,
            empty: false,
            rolling: None,
            chain,
        });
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

    /// Appends in view 0, the view of a log on its own (DX0408).
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.append(0, records)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let (empty, rolling) = {
            let flight = self.in_flight.as_ref()?;
            (flight.empty, flight.rolling.is_some())
        };
        if empty {
            self.in_flight = None;
            return Some(Ok(self.last));
        }
        if rolling {
            if let Err(e) = self.roll_on() {
                self.stopped = true;
                self.in_flight = None;
                return Some(Err(e));
            }
            if self.in_flight.as_ref()?.rolling.is_some() {
                return None;
            }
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
                Some(Err(LogError::Io(e)))
            }
        }
    }

    fn wait_append(&mut self, timeout: Duration) {
        match &self.in_flight {
            Some(flight) if flight.rolling.is_some() => {
                // Waiting for the next segment. Once it is prepared, or its
                // preparation failed, the next poll moves on at once.
                if let Spare::Preparing(p) = &mut self.spare {
                    p.wait(timeout);
                }
            }
            Some(flight) if !flight.empty => self.active.file.wait_write_sync(timeout),
            _ => std::thread::park_timeout(timeout),
        }
    }

    fn wait_ends_on_bell(&self) -> bool {
        // Only a wait on the segment's write can; one for the next segment
        // to be prepared, or with nothing written, cannot.
        match &self.in_flight {
            Some(flight) if flight.rolling.is_none() && !flight.empty => {
                self.active.file.wait_ends_on_bell()
            }
            _ => false,
        }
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

    /// Records where the log ends, so that the next open can take the end of
    /// the last segment, and the segment prepared after it, as they are
    /// instead of wiping and preparing them again (D201). Everything
    /// appended is durable already, and nothing more is appended.
    fn close(&mut self) -> Result<(), LogError> {
        if self.stopped || self.closed {
            return Err(LogError::Stopped);
        }
        if self.in_flight.is_some() {
            return Err(LogError::Busy);
        }
        self.closed = true;
        self.poll_spare();
        let closed = Closed {
            seq: self.active.seq,
            tail: self.active.offset,
            last: self.last,
            spare: if matches!(self.spare, Spare::Ready) {
                self.cfg.segment_size
            } else {
                0
            },
        };
        let dir = &self.shared.dir;
        let mut file = dir.create(CLOSED_NAME)?;
        file.write_at(0, &closed.encode())?;
        file.sync()?;
        dir.sync()?;
        Ok(())
    }
}
