//! The scrub of a log: its sealed segments read back, oldest first, a
//! bounded step at a time, on another thread than the writer's.
//!
//! It reads each batch the way a reader does, with the same segment reader,
//! and checks it the same way: its header's seal, its body's checksum and
//! framing, its place in the segment and in the chain from the anchor in
//! the segment's header, and the chain across the boundary into the next
//! segment. What it finds it reports; it changes nothing.
//!
//! It keeps off the writer's path. It takes no lock: it finds the oldest
//! segment by opening files, not by asking the log, and reads only segments
//! below the one being written, through handles of its own, by position.
//! A segment released under it reads short or not at all, and is passed
//! over, not reported.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use zr_base::crc32c;
use zr_core::{Lsn, Scrub, ScrubDamage, ScrubStep};
use zr_io::File;

use crate::format::{
    Format, READ_AHEAD, SEG_HEADER, Scan, Seal, SegHeader, SegKind, SegReader, segment_name,
};
use crate::wal::Shared;

/// How many damaged segments a scrub remembers, so as not to read and report
/// them again. One more forgets the earliest found.
const REMEMBERED: usize = 64;

/// The scrub of a [`Wal`](crate::Wal).
pub(crate) struct WalScrub {
    shared: Arc<Shared>,
    /// The read buffer: made with the scrubber, and handed from the reader
    /// of one segment to the next. It grows only for a batch longer than
    /// [`READ_AHEAD`], and keeps that length.
    buf: Vec<u8>,
    /// The segment being read.
    at: Option<Segment>,
    /// The segment after the one being read, open, with its number.
    following: Option<(u64, Box<dyn File>)>,
    /// Whether a pass is under way.
    passing: bool,
    /// The segment to read next in the pass.
    seq: u64,
    /// The first segment the pass does not read: the one being written when
    /// it began.
    end: u64,
    /// The oldest segment there was when the last pass began.
    oldest: u64,
    /// Segments found damaged, which are not read again.
    damaged: Vec<u64>,
}

/// A segment being read.
struct Segment {
    seq: u64,
    format: Format,
    kind: SegKind,
    first: Lsn,
    size: u64,
    reader: SegReader,
    /// The offset of the next batch.
    offset: u64,
    /// The position that batch must start at.
    next: Lsn,
    /// The chain hash that batch must name.
    parent: u64,
    /// Where the next segment starts, and the format and anchor of its
    /// header; `None` when that header could not be read.
    until: Option<(Lsn, Format, u64)>,
}

/// What a step found of a segment it tried to open.
enum Opened {
    Segment(Segment),
    /// Released before or while it was opened.
    Gone,
    /// Not durable to its end yet.
    Undurable,
    Damaged(ScrubDamage),
}

/// Why a segment's header could not be had.
enum NoHeader {
    /// The segment was released.
    Gone,
    Damaged(ScrubDamage),
}

impl From<NoHeader> for Opened {
    fn from(no: NoHeader) -> Opened {
        match no {
            NoHeader::Gone => Opened::Gone,
            NoHeader::Damaged(damage) => Opened::Damaged(damage),
        }
    }
}

impl WalScrub {
    pub(crate) fn new(shared: Arc<Shared>) -> WalScrub {
        WalScrub {
            shared,
            buf: vec![0; READ_AHEAD],
            at: None,
            following: None,
            passing: false,
            seq: 0,
            end: 0,
            // The first segment of a log.
            oldest: 1,
            damaged: Vec::with_capacity(REMEMBERED),
        }
    }

    /// Begins a pass: from the oldest segment there is, to the one being
    /// written.
    fn begin_pass(&mut self) {
        let end = self.shared.headed.load(Ordering::Acquire);
        // Segments are released from the oldest on, and one emptied for a
        // release counts as gone, as one a crash brought back empty does:
        // so those there are, below `end`, are the ones from the oldest on.
        let mut lo = self.oldest.min(end);
        if !self.present(lo) {
            let mut hi = end;
            lo += 1;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if self.present(mid) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
        }
        self.oldest = lo;
        self.seq = lo;
        self.end = end;
        self.passing = true;
        self.damaged.retain(|seq| *seq >= lo);
    }

    /// Whether segment `seq` is there and holds anything. One that cannot be
    /// opened for another reason is there: its reading reports why.
    fn present(&self, seq: u64) -> bool {
        match self.shared.dir.open(&segment_name(seq)) {
            Ok(file) => !matches!(file.len(), Ok(0)),
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        }
    }

    /// Whether the file of segment `seq`, open as `file`, has been released:
    /// below the log's first live segment, removed, or emptied to be.
    fn released(&self, seq: u64, file: &dyn File) -> bool {
        self.shared.is_released(seq)
            || matches!(self.shared.dir.exists(&segment_name(seq)), Ok(false))
            || matches!(file.len(), Ok(0))
    }

    /// Opens segment `seq` and reads its header and the next one's.
    fn open(&mut self, seq: u64) -> Opened {
        let file = match self.following.take() {
            Some((at, file)) if at == seq => Ok(file),
            _ => self.shared.dir.open(&segment_name(seq)),
        };
        let file = match file {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Opened::Gone,
            Err(e) => return Opened::Damaged(could_not_read(seq, 0, &e)),
        };
        let header = match self.header(seq, &*file) {
            Ok(header) => header,
            Err(no) => return no.into(),
        };
        // The next segment's header says where this one ends and what its
        // last batch's chain hash must be.
        let mut until = None;
        let next = seq + 1;
        let opened = match self.following.take() {
            Some((at, file)) if at == next => Ok(file),
            _ => self.shared.dir.open(&segment_name(next)),
        };
        match opened {
            // The next one goes only after this one.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Opened::Gone,
            Err(e) => {
                if !self.damaged.contains(&next) {
                    self.remember(next);
                    return self.reading(seq, file, header, could_not_read(next, 0, &e));
                }
            }
            Ok(next_file) => match self.header(next, &*next_file) {
                Ok(h) => {
                    until = Some((h.first, h.format, h.prev_chain_hash));
                    self.following = Some((next, next_file));
                }
                Err(NoHeader::Damaged(damage)) if !self.damaged.contains(&next) => {
                    self.remember(next);
                    return self.reading(seq, file, header, damage);
                }
                Err(NoHeader::Gone) => return Opened::Gone,
                Err(NoHeader::Damaged(_)) => {}
            },
        }
        // Only what is durable is read: the records before the next
        // segment's first.
        if let Some((first, ..)) = until
            && first.0 > self.shared.durable.load(Ordering::Acquire) + 1
        {
            return Opened::Undurable;
        }
        Opened::Segment(self.segment(seq, file, header, until))
    }

    /// Opens segment `seq` for reading to its end, and reports `damage`
    /// found in the header of the one after it, which would have said where
    /// that end is.
    fn reading(
        &mut self,
        seq: u64,
        file: Box<dyn File>,
        header: SegHeader,
        damage: ScrubDamage,
    ) -> Opened {
        let segment = self.segment(seq, file, header, None);
        self.at = Some(segment);
        Opened::Damaged(damage)
    }

    fn segment(
        &mut self,
        seq: u64,
        file: Box<dyn File>,
        header: SegHeader,
        until: Option<(Lsn, Format, u64)>,
    ) -> Segment {
        let seal = Seal::of_segment(header.format, header.kind, self.shared.secret, seq);
        Segment {
            seq,
            format: header.format,
            kind: header.kind,
            first: header.first,
            size: header.size,
            reader: SegReader::with_buffer(file, seal, std::mem::take(&mut self.buf)),
            offset: SEG_HEADER as u64,
            next: header.first,
            parent: header.prev_chain_hash,
            until,
        }
    }

    /// Reads and checks the header of segment `seq`, open as `file`.
    fn header(&self, seq: u64, file: &dyn File) -> Result<SegHeader, NoHeader> {
        let mut raw = [0u8; SEG_HEADER];
        let mut got = 0;
        while got < SEG_HEADER {
            match file.read_at(got as u64, &mut raw[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(NoHeader::Damaged(could_not_read(seq, 0, &e))),
            }
        }
        if got < SEG_HEADER {
            if self.released(seq, file) {
                return Err(NoHeader::Gone);
            }
            return Err(NoHeader::Damaged(damage(
                seq,
                0,
                "segment is shorter than its header".to_string(),
                String::new(),
                String::new(),
            )));
        }
        let Some(header) = SegHeader::decode(&raw) else {
            if self.released(seq, file) {
                return Err(NoHeader::Gone);
            }
            let stored = u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]);
            let found = crc32c(&raw[..SEG_HEADER - 4]);
            return Err(NoHeader::Damaged(if stored != found {
                damage(
                    seq,
                    0,
                    "segment header fails its checksum".to_string(),
                    format!("{stored:08x}"),
                    format!("{found:08x}"),
                )
            } else {
                damage(
                    seq,
                    0,
                    "segment header is not one this version reads".to_string(),
                    String::new(),
                    String::new(),
                )
            }));
        };
        if header.seq != seq {
            if self.released(seq, file) {
                return Err(NoHeader::Gone);
            }
            return Err(NoHeader::Damaged(damage(
                seq,
                0,
                "segment header names another segment".to_string(),
                format!("{seq:016x}"),
                format!("{:016x}", header.seq),
            )));
        }
        Ok(header)
    }

    /// Keeps `seq` among the damaged segments, which a pass goes by: one
    /// this scrub found, or one whose damage the open of the log kept and
    /// whoever opened it reports.
    pub(crate) fn remember(&mut self, seq: u64) {
        if self.damaged.len() == REMEMBERED {
            self.damaged.remove(0);
        }
        self.damaged.push(seq);
    }

    /// Ends the reading of the segment being read, and moves on.
    fn done(&mut self) {
        if let Some(segment) = self.at.take() {
            let (_, buf) = segment.reader.into_parts();
            self.buf = buf;
            self.seq = segment.seq + 1;
        }
    }

    /// Reads the next batch of the segment being read. Returns the damage
    /// found, if any, and whether the segment was released under it.
    fn next_batch(&mut self, out: &mut ScrubStep) -> Option<ScrubDamage> {
        let segment = self.at.as_mut()?;
        let seq = segment.seq;
        if let Some((until, format, anchor)) = segment.until
            && segment.next == until
        {
            // Read to its end: the chain goes on into the next segment.
            let broken = segment.format.chained() && format.chained() && segment.parent != anchor;
            let parent = segment.parent;
            self.done();
            if broken && !self.damaged.contains(&(seq + 1)) {
                self.remember(seq + 1);
                return Some(damage(
                    seq + 1,
                    0,
                    "segment does not continue the chain of the segment before it".to_string(),
                    format!("{parent:016x}"),
                    format!("{anchor:016x}"),
                ));
            }
            return None;
        }
        let at = segment.offset;
        let scanned = segment.reader.scan(at, segment.size);
        if self.shared.is_released(seq) {
            out.skipped += 1;
            self.done();
            return None;
        }
        let segment = self.at.as_mut()?;
        let found = match scanned {
            Ok(Scan::Frame(batch)) => {
                if segment.until.is_none()
                    && segment.kind == SegKind::Reused
                    && batch.first < segment.first
                {
                    self.done();
                    return None;
                }
                out.checked += batch.end - at;
                let misplaced = batch.out_of_place(segment.format, segment.next, segment.parent);
                let (next, parent) = (segment.next, segment.parent);
                segment.offset = batch.end;
                segment.next = Lsn(batch.first.0 + u64::from(batch.count));
                segment.parent = batch.hash;
                match (misplaced, segment.until) {
                    (Some(why), _) if batch.first != next => Some(damage(
                        seq,
                        at,
                        why,
                        format!("{:016x}", next.0),
                        format!("{:016x}", batch.first.0),
                    )),
                    (Some(why), _) => Some(damage(
                        seq,
                        at,
                        why,
                        format!("{parent:016x}"),
                        format!("{:016x}", batch.parent),
                    )),
                    (None, Some((until, ..))) if segment.next > until => Some(damage(
                        seq,
                        at,
                        "batch runs past where the next segment starts".to_string(),
                        format!("{:016x}", until.0),
                        format!("{:016x}", segment.next.0),
                    )),
                    (None, _) => return None,
                }
            }
            Ok(Scan::End) => match segment.until {
                None => {
                    self.done();
                    return None;
                }
                Some((until, ..)) => {
                    let next = segment.next;
                    if self.released(seq, self.at.as_ref()?.reader.file()) {
                        out.skipped += 1;
                        self.done();
                        return None;
                    }
                    Some(damage(
                        seq,
                        at,
                        "segment ends before the next segment starts".to_string(),
                        format!("{:016x}", until.0),
                        format!("{:016x}", next.0),
                    ))
                }
            },
            Ok(Scan::Bad { why, .. }) => {
                if segment.until.is_none()
                    && segment.kind == SegKind::Reused
                    && why == "not a batch header"
                {
                    self.done();
                    return None;
                }
                let crcs = segment.reader.take_body_crcs();
                if self.released(seq, self.at.as_ref()?.reader.file()) {
                    out.skipped += 1;
                    self.done();
                    return None;
                }
                let (expected, found) = match crcs {
                    Some((stored, body)) => (format!("{stored:08x}"), format!("{body:08x}")),
                    None => (String::new(), String::new()),
                };
                Some(damage(seq, at, why.to_string(), expected, found))
            }
            // Whole but for its padding, which the batch wrote as zeros
            // (D401). Only an open takes such a batch for whole, at the end
            // of the log, and writes its zeros again (D512); in a sealed
            // segment it is damage, as for a reader.
            Ok(Scan::Padded { .. }) => {
                if self.released(seq, self.at.as_ref()?.reader.file()) {
                    out.skipped += 1;
                    self.done();
                    return None;
                }
                Some(damage(
                    seq,
                    at,
                    "batch padding is not zero".to_string(),
                    String::new(),
                    String::new(),
                ))
            }
            Err(e) => {
                if self.released(seq, self.at.as_ref()?.reader.file()) {
                    out.skipped += 1;
                    self.done();
                    return None;
                }
                Some(could_not_read(seq, at, &e))
            }
        };
        // Nothing after a damaged batch can be placed: the rest of the
        // segment is not read.
        self.remember(seq);
        self.done();
        found
    }
}

impl Scrub for WalScrub {
    fn step(&mut self, max_bytes: u64) -> ScrubStep {
        let mut out = ScrubStep::default();
        if !self.passing {
            self.begin_pass();
        }
        loop {
            if self.at.is_none() {
                if self.seq >= self.end {
                    self.passing = false;
                    self.following = None;
                    out.passed = true;
                    return out;
                }
                let seq = self.seq;
                if self.damaged.contains(&seq) {
                    self.seq += 1;
                    continue;
                }
                match self.open(seq) {
                    Opened::Segment(segment) => {
                        out.checked += SEG_HEADER as u64;
                        self.at = Some(segment);
                    }
                    Opened::Gone => {
                        out.skipped += 1;
                        self.seq += 1;
                        continue;
                    }
                    Opened::Undurable => {
                        // Neither it nor any after it is read in this pass.
                        self.end = seq;
                        continue;
                    }
                    Opened::Damaged(damage) => {
                        if self.at.is_some() {
                            // The next segment's header: this one is read on.
                            out.checked += SEG_HEADER as u64;
                        } else {
                            self.remember(seq);
                            self.seq += 1;
                        }
                        out.damage = Some(damage);
                        return out;
                    }
                }
            } else if let Some(damage) = self.next_batch(&mut out) {
                out.damage = Some(damage);
                return out;
            }
            if out.checked >= max_bytes {
                return out;
            }
        }
    }
}

fn damage(seq: u64, offset: u64, why: String, expected: String, found: String) -> ScrubDamage {
    ScrubDamage {
        unit: segment_name(seq),
        offset,
        why,
        expected,
        found,
    }
}

fn could_not_read(seq: u64, offset: u64, e: &io::Error) -> ScrubDamage {
    damage(
        seq,
        offset,
        format!("segment could not be read: {e}"),
        String::new(),
        String::new(),
    )
}
