//! The journal: every commit, in order, kept until the store behind the
//! table holds it durably.
//!
//! # Files
//!
//! The journal lives in `journal/` under the view's directory, in segments
//! of one size named by a number of twenty digits and `.jseg`, from 1 up. A
//! segment is made whole, of zeros and durable, before it is used, and the
//! next one is made ahead while the current one fills. Its layout is that of
//! a segment of a replica's log ([`zr_wal::segments`]): units of 4096 bytes
//! (of the device's alignment, where that is larger), the first of which is
//! the segment's header.
//!
//! * The header carries the segment's number and size, the size of a unit
//!   and the secret, and the epoch of the journal in the field a replica
//!   uses for its cluster. It is written alone and synced before anything
//!   else goes into the segment.
//! * A record is one frame: a batch header whose first position is the
//!   record's number, whose view is the epoch, whose count is 1 and whose
//!   parent is the chain hash of the record before; then the record's
//!   length and the record, and zeros to the end of the unit.
//! * A mark is one unit that says that every record up to the one it names
//!   had been written and synced when it was written.
//!
//! # Writing
//!
//! A commit is one write, a mark that vouches for the record before and
//! then the commit's own record, followed by one sync. Every write goes
//! after everything the segment holds: no unit that holds anything is
//! written a second time, and no zeros are written. What a crash tears is
//! therefore never anything written before, and a unit that reads as zero
//! was never written.
//!
//! # Reading
//!
//! Opening reads every segment and walks what lies on its units in order.
//! The store behind the table says which record it holds everything up to;
//! the journal answers for the records after that one, and nothing at or
//! before it is ever damage. A whole record is kept when it follows the
//! last one kept and names its chain hash. A unit that is nothing, and a
//! record whose body fails, is passed over as a write a crash cut short,
//! unless something written later shows that it was more than that: a mark
//! that vouches for a record that is not there, or a record further on.
//! The journal is then taken to end there.

use std::collections::VecDeque;
use std::io;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use zr_base::crc32c;
use zr_core::{Lsn, Records, StoreError};
use zr_io::{Dir, File, Pending};
use zr_wal::batch::BATCH_HEADER;
use zr_wal::segments::{
    Item, ItemKind, Layout, MIN_SEGMENT_UNITS, MIN_UNIT, Mark, ReplicaSegment, check_replica_frame,
    encode_replica_frame, scan_segment,
};
use zr_wal::{BatchHeader, LogSecret, encode_batch};

use super::back::{BackError, Damage, FoundBy};
use crate::segments::Shape;
use crate::util::{parse_number, read_full, remove_if_present};

/// The directory of the journal, under the view's.
const JOURNAL_DIR: &str = "journal";
/// What the name of a segment's file ends with.
const SEGMENT_SUFFIX: &str = ".jseg";
/// The largest segment there is.
const MAX_SEGMENT_BYTES: u64 = 1 << 40;
/// The most that is read ahead of the unit asked for while a segment is
/// read at open.
const READ_AHEAD: usize = 1 << 20;
/// A buffer one large record grew past this is given back after the
/// record.
const KEEP_BUFFER: usize = 1 << 20;
/// How long a commit that needs the next segment lets its making go on
/// between two looks at it.
const PREPARE_WAIT: Duration = Duration::from_micros(100);

/// The name of the file of segment `seq`.
fn segment_name(seq: u64) -> String {
    format!("{seq:020}{SEGMENT_SUFFIX}")
}

/// The number of the segment a file of this name holds, if it is one.
fn parse_segment_name(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(SEGMENT_SUFFIX)?).filter(|seq| *seq > 0)
}

/// The bytes of the batch that holds a record of `payload` bytes.
fn batch_len(payload: usize) -> usize {
    BATCH_HEADER + 4 + payload
}

/// What a journal is opened with.
pub(crate) struct JournalSettings {
    /// The secret its frames and marks are sealed under.
    pub secret: u64,
    /// The life of the view its records belong to.
    pub epoch: u64,
    /// The size of a segment.
    pub segment_bytes: u64,
    /// The largest record a commit may write.
    pub max_batch_bytes: usize,
}

/// Why a record was not written.
#[derive(Debug)]
pub(crate) enum AppendError {
    /// Nothing was written and the journal is as it was: the next record
    /// may be written.
    Refused(StoreError),
    /// A write or a sync failed. What the journal holds is in doubt until
    /// it is opened again, and it must not be written before that.
    Failed(StoreError),
}

/// A segment the journal holds.
#[derive(Clone, Copy, Debug)]
struct Segment {
    seq: u64,
    /// The highest number of a record in it, 0 if it has none.
    last: u64,
    /// The unit after everything it holds: where the next write goes.
    tail: u32,
}

/// The segment after the current one.
enum Ahead {
    /// Not begun.
    None,
    /// Its file is being made.
    Making(Box<dyn Pending>),
    /// Its file is made and its header is durable.
    Ready(Box<dyn File>),
}

/// The journal of one view, open for writing.
pub(crate) struct Journal {
    dir: Arc<dyn Dir>,
    layout: Layout,
    epoch: u64,
    segment_bytes: u64,
    segment_units: u32,
    /// The segment that takes the writes, and its file.
    current: Segment,
    file: Box<dyn File>,
    /// The segments before it that are still held, oldest first.
    behind: VecDeque<Segment>,
    ahead: Ahead,
    /// The number of the last record.
    last: u64,
    /// Its chain hash; 0 before the first record, and where the record is
    /// one the store behind holds and the journal no longer does.
    hash: u64,
    /// The units taken since the journal was opened, with those it held
    /// then.
    written: u64,
    records: Records,
    plain: Vec<u8>,
    out: Vec<u8>,
}

/// The layout of a journal on a device that aligns its writes to `align`
/// bytes.
fn layout_for(align: usize, secret: LogSecret) -> Result<Layout, StoreError> {
    Layout::new(Shape::unit_for(align), secret).ok_or_else(|| {
        StoreError::Invalid(format!(
            "the device aligns its writes to {align} bytes, which no unit of a journal can be"
        ))
    })
}

/// The units of a segment of `segment_bytes`, or why a journal cannot have
/// such segments.
fn segment_units(
    layout: Layout,
    segment_bytes: u64,
    max_batch_bytes: usize,
) -> Result<u32, StoreError> {
    let unit = layout.unit() as u64;
    let units = segment_bytes / unit;
    if !segment_bytes.is_multiple_of(unit)
        || units < u64::from(MIN_SEGMENT_UNITS)
        || segment_bytes > MAX_SEGMENT_BYTES
    {
        return Err(StoreError::Invalid(format!(
            "journal_segment_bytes of {segment_bytes} is not a whole number of units of {unit} \
             bytes, at least {MIN_SEGMENT_UNITS} of them and at most {MAX_SEGMENT_BYTES} bytes"
        )));
    }
    // The largest record takes a write of its own in a segment of its own:
    // the header, the mark at the head of the write, and the record.
    let needed = (2 + u64::from(layout.frame_units(batch_len(max_batch_bytes)))) * unit;
    if segment_bytes < needed {
        return Err(StoreError::Invalid(format!(
            "journal_segment_bytes of {segment_bytes} cannot hold a batch of max_batch_bytes \
             ({max_batch_bytes}): a segment must be of {needed} bytes or more"
        )));
    }
    Ok(units as u32)
}

/// Damage found in segment `file` at unit `unit`.
fn damage_at(file: u64, unit: u32, expected: u32, found: u32) -> Damage {
    Damage {
        found_by: FoundBy::Journal,
        file,
        unit: u64::from(unit),
        first: Lsn(0),
        last: Lsn(0),
        expected,
        found,
    }
}

/// Writes the header of segment `seq` and syncs it.
fn write_header(
    file: &mut dyn File,
    layout: Layout,
    seq: u64,
    settings: (u64, u64),
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let (segment_bytes, epoch) = settings;
    out.clear();
    // The position and the chain hash a replica keeps here mean nothing in
    // a journal; a header whose position is 0 is not read as one.
    let header = ReplicaSegment {
        seq,
        first: Lsn(1),
        size: segment_bytes,
        cluster_id: epoch,
        prev_chain_hash: 0,
    };
    header.encode(layout, out);
    file.write_at(0, out)?;
    file.sync()
}

/// Fills `out` from `offset` of `file`, or fails.
fn read_exact(file: &dyn File, offset: u64, out: &mut [u8]) -> io::Result<()> {
    if read_full(file, offset, out)? {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "a segment of the journal ended before its length",
    ))
}

/// A file read in order through a buffer, so that a walk over its units
/// does not make a call for each.
struct Window<'a> {
    file: &'a dyn File,
    len: u64,
    /// The offset of the first byte held.
    start: u64,
    held: Vec<u8>,
}

impl Window<'_> {
    fn read(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let want = out.len() as u64;
        let within = offset >= self.start && offset + want <= self.start + self.held.len() as u64;
        if !within {
            if out.len() >= READ_AHEAD {
                return read_exact(self.file, offset, out);
            }
            let ahead = self.len.saturating_sub(offset).min(READ_AHEAD as u64);
            if ahead < want {
                return read_exact(self.file, offset, out);
            }
            self.held.clear();
            self.held.resize(ahead as usize, 0);
            self.start = offset;
            if let Err(e) = read_exact(self.file, offset, &mut self.held) {
                self.held.clear();
                return Err(e);
            }
        }
        let from = (offset - self.start) as usize;
        out.copy_from_slice(&self.held[from..from + out.len()]);
        Ok(())
    }
}

/// What opening has made of the journal so far, as it walks what the
/// segments hold in the order it was written.
struct Walk {
    epoch: u64,
    /// The record the store behind holds everything up to.
    after: u64,
    /// The header of the last record kept.
    kept: Option<BatchHeader>,
    /// The chain hash of the last record kept.
    hash: u64,
    /// The first thing after the last record kept that is not whole. It is
    /// where damage is reported, once something later shows that it was
    /// not a write cut short.
    suspect: Option<Damage>,
    /// Whether something was met that a crash cannot have left: the journal
    /// is taken to end before it.
    ended: bool,
}

impl Walk {
    /// The number of the last record kept.
    fn pos(&self) -> Option<u64> {
        self.kept.map(|header| header.first.0)
    }

    /// The last record that is known to have been written: the last kept,
    /// or the one the store behind holds.
    fn top(&self) -> u64 {
        self.pos().unwrap_or(0).max(self.after)
    }

    /// Notes something that is not whole.
    fn doubt(&mut self, file: u64, unit: u32, expected: u32, found: u32) {
        if self.suspect.is_none() {
            self.suspect = Some(damage_at(file, unit, expected, found));
        }
    }

    /// What is found at `unit` of segment `file` cannot have been left by
    /// the journal's own writes and a crash: the journal is taken to end
    /// before it.
    fn broken(&mut self, file: u64, unit: u32) -> Result<bool, BackError> {
        self.doubt(file, unit, 0, 0);
        self.ended = true;
        Ok(false)
    }

    /// Takes the next thing a segment holds. `whole` says, of a frame,
    /// whether it passes its checks, and `found` the checksum of its body
    /// as read. Returns whether it is a record that is kept.
    fn item(&mut self, file: u64, item: &Item, whole: bool, found: u32) -> Result<bool, BackError> {
        if self.ended {
            return Ok(false);
        }
        match &item.kind {
            ItemKind::Zero => Ok(false),
            ItemKind::Other => {
                self.doubt(file, item.at, 0, 0);
                Ok(false)
            }
            ItemKind::Mark(mark) => {
                // A mark is written only after the sync of what it vouches
                // for has returned, so the record it names was there.
                let past = mark.through > self.top();
                let other = self.kept.is_some_and(|kept| {
                    mark.through == kept.first.0
                        && mark.through > self.after
                        && mark.hash != self.hash
                });
                if past || other {
                    return self.broken(file, item.at);
                }
                Ok(false)
            }
            ItemKind::Frame { header, .. } => self.frame(file, item.at, header, whole, found),
        }
    }

    fn frame(
        &mut self,
        file: u64,
        unit: u32,
        header: &BatchHeader,
        whole: bool,
        found: u32,
    ) -> Result<bool, BackError> {
        let seq = header.first.0;
        if header.view != self.epoch || header.count != 1 {
            return self.broken(file, unit);
        }
        if !whole {
            // The next record, or the last one written again, cut short by
            // a crash; or a record the store behind holds. A record further
            // on was written after others that are not here.
            if seq > self.top().saturating_add(1) {
                return self.broken(file, unit);
            }
            self.doubt(file, unit, header.body_crc, found);
            return Ok(false);
        }
        let pos = self.pos();
        let next = pos.is_some_and(|pos| pos.checked_add(1) == Some(seq));
        let keep = if next && header.parent == self.hash {
            true
        } else if self.kept.as_ref() == Some(header) {
            // The last record, written again.
            false
        } else if seq <= self.after {
            // A record the store behind holds: the chain up to it is not
            // the journal's to answer for. It is where the chain is taken
            // up, unless a later one already was.
            pos.is_none_or(|pos| seq > pos)
        } else if seq.checked_sub(1) == Some(self.after)
            && pos.is_none_or(|pos| pos < self.after)
            && (self.after > 0 || header.parent == 0)
        {
            // The first record the journal answers for, where the one
            // before it is gone from the journal.
            true
        } else {
            return self.broken(file, unit);
        };
        if keep {
            self.kept = Some(*header);
            self.hash = header.hash();
            self.suspect = None;
        }
        Ok(keep)
    }
}

/// What opening found a file of the journal to be.
enum Found {
    /// A segment with its header that holds something.
    Holds(Segment),
    /// A file with nothing the journal needs: a segment whose making did
    /// not finish, one made ahead and never written, or one whose every
    /// record the store behind holds.
    Spare,
}

/// The reading of the journal's files at open.
struct Reading<'a> {
    layout: Layout,
    segment_units: u32,
    settings: &'a JournalSettings,
    walk: Walk,
    /// The frame in hand.
    frame: Vec<u8>,
}

impl Journal {
    /// Opens the journal of the view kept in `view`, making it if the view
    /// has none.
    ///
    /// `after` is the record the store behind the table holds everything
    /// up to. `replay` is given each record after it that is kept, in
    /// order, with its number; it returns false for a record it cannot
    /// read, which is then damage.
    pub(crate) fn open(
        view: &dyn Dir,
        settings: &JournalSettings,
        after: u64,
        replay: &mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> Result<Journal, BackError> {
        let dir = view.subdir(JOURNAL_DIR)?;
        // Whether the directory was made just now, or by an open that died
        // before this line, cannot be told: its name is made durable every
        // time, before anything in it is relied on.
        view.sync()?;
        let mut numbers: Vec<u64> = dir
            .list()?
            .iter()
            .filter_map(|name| parse_segment_name(name.as_str()))
            .collect();
        numbers.sort_unstable();
        let secret = LogSecret::new(settings.secret);
        let Some(first) = numbers.first() else {
            return Journal::start(dir, settings, after);
        };
        let layout = layout_for(dir.open(&segment_name(*first))?.direct_align(), secret)?;
        let units = segment_units(layout, settings.segment_bytes, settings.max_batch_bytes)?;

        let mut reading = Reading {
            layout,
            segment_units: units,
            settings,
            walk: Walk {
                epoch: settings.epoch,
                after,
                kept: None,
                hash: 0,
                suspect: None,
                ended: false,
            },
            frame: Vec::new(),
        };
        let mut holding: Vec<Segment> = Vec::new();
        let mut spare: Vec<u64> = Vec::new();
        for seq in numbers {
            let file = dir.open(&segment_name(seq))?;
            match reading.segment(&*file, seq, replay)? {
                Found::Holds(segment) => holding.push(segment),
                Found::Spare => spare.push(seq),
            }
        }
        let walk = reading.walk;
        if holding.is_empty() && after > 0 {
            // The store behind holds records of this journal, and no
            // segment that holds anything is left of it.
            return Err(BackError::Damage(damage_at(0, 0, 0, 0)));
        }

        // Nothing is removed before the whole journal has been read and
        // found sound.
        for seq in &spare {
            dir.remove(&segment_name(*seq))?;
        }
        let Some(current) = holding.pop() else {
            if !spare.is_empty() {
                dir.sync()?;
            }
            return Journal::start(dir, settings, after);
        };
        let pos = walk.pos().unwrap_or(0);
        let (last, hash) = if pos >= after {
            (pos, walk.hash)
        } else {
            (after, 0)
        };
        let written: u64 = holding
            .iter()
            .chain([&current])
            .map(|segment| u64::from(segment.tail))
            .sum();
        let mut journal = Journal {
            file: dir.open(&segment_name(current.seq))?,
            dir,
            layout,
            epoch: settings.epoch,
            segment_bytes: settings.segment_bytes,
            segment_units: units,
            current,
            behind: holding.into(),
            ahead: Ahead::None,
            last,
            hash,
            written,
            records: Records::new(),
            plain: Vec::new(),
            out: Vec::new(),
        };
        let held = journal.behind.len();
        journal.release(after)?;
        if !spare.is_empty() || journal.behind.len() < held {
            journal.dir.sync()?;
        }
        journal.tend()?;
        Ok(journal)
    }

    /// Starts a journal that holds nothing: makes its first segment.
    fn start(
        dir: Arc<dyn Dir>,
        settings: &JournalSettings,
        after: u64,
    ) -> Result<Journal, BackError> {
        if after > 0 {
            // The store behind holds records of a journal, and there is no
            // journal: the records after those are gone with it.
            return Err(BackError::Damage(damage_at(0, 0, 0, 0)));
        }
        let secret = LogSecret::new(settings.secret);
        // Settings no device takes are refused before anything is made.
        if let Some(smallest) = Layout::new(MIN_UNIT, secret) {
            segment_units(smallest, settings.segment_bytes, settings.max_batch_bytes)?;
        }
        let name = segment_name(1);
        remove_if_present(&*dir, &name)?;
        let mut making = dir.begin_prepare(&name, settings.segment_bytes);
        let made = loop {
            match making.poll() {
                Some(made) => break made,
                None => making.wait(PREPARE_WAIT),
            }
        };
        made?;
        let mut file = dir.open(&name)?;
        let layout = layout_for(file.direct_align(), secret)?;
        let units = match segment_units(layout, settings.segment_bytes, settings.max_batch_bytes) {
            Ok(units) => units,
            Err(e) => {
                // The file holds nothing; if it stays, the next open
                // removes it.
                drop(file);
                let _ = dir.remove(&name);
                let _ = dir.sync();
                return Err(e.into());
            }
        };
        let mut out = Vec::new();
        write_header(
            &mut *file,
            layout,
            1,
            (settings.segment_bytes, settings.epoch),
            &mut out,
        )?;
        Ok(Journal {
            dir,
            layout,
            epoch: settings.epoch,
            segment_bytes: settings.segment_bytes,
            segment_units: units,
            current: Segment {
                seq: 1,
                last: 0,
                tail: 1,
            },
            file,
            behind: VecDeque::new(),
            ahead: Ahead::None,
            last: 0,
            hash: 0,
            written: 1,
            records: Records::new(),
            plain: Vec::new(),
            out,
        })
    }

    /// The number of the last record: 0 before the first.
    pub(crate) fn last(&self) -> u64 {
        self.last
    }

    /// The bytes of the segments held, up to the end of what each holds.
    pub(crate) fn bytes(&self) -> u64 {
        let behind: u64 = self.behind.iter().map(|s| u64::from(s.tail)).sum();
        (behind + u64::from(self.current.tail)) * self.layout.unit() as u64
    }

    /// The bytes the journal has taken since it was opened, with those it
    /// held then. It only grows: the difference between two readings is
    /// what was written between them.
    pub(crate) fn written_bytes(&self) -> u64 {
        self.written * self.layout.unit() as u64
    }

    /// The bytes the journal takes for a record of `payload` bytes.
    pub(crate) fn record_bytes(&self, payload: usize) -> u64 {
        let units = 1 + u64::from(self.layout.frame_units(batch_len(payload)));
        units * self.layout.unit() as u64
    }

    /// Writes the next record, whose bytes `fill` appends, and syncs it.
    /// Returns its number.
    pub(crate) fn append(&mut self, fill: impl FnOnce(&mut Vec<u8>)) -> Result<u64, AppendError> {
        let seq = self.last + 1;
        self.records.clear();
        self.records.push_with(fill);
        self.plain.clear();
        let hash = encode_batch(
            &mut self.plain,
            Lsn(seq),
            self.epoch,
            self.hash,
            &self.records,
        );
        let frame_units = self.layout.frame_units(self.plain.len());
        let written = self.write(seq, hash, 1 + frame_units);
        if self.records.byte_len() > KEEP_BUFFER {
            self.records = Records::new();
            self.plain = Vec::new();
            self.out = Vec::new();
        }
        written.map(|()| seq)
    }

    /// Writes the mark and the frame of record `seq`, which is in
    /// `self.plain`, as one write of `units` units, and syncs it.
    fn write(&mut self, seq: u64, hash: u64, units: u32) -> Result<(), AppendError> {
        self.room(units)?;
        let unit = self.layout.unit() as u64;
        let at = u64::from(self.current.tail) * unit;
        self.out.clear();
        let mark = Mark {
            through: self.last,
            hash: self.hash,
            open: false,
            seq: self.current.seq,
            at,
            end: at + u64::from(units) * unit,
            copies: Vec::new(),
        };
        mark.encode(self.layout, &mut self.out);
        if let Err(e) = encode_replica_frame(&mut self.out, self.layout, &self.plain) {
            return Err(AppendError::Refused(StoreError::Invalid(e.0.into())));
        }
        self.file
            .write_at(at, &self.out)
            .and_then(|()| self.file.sync())
            .map_err(|e| AppendError::Failed(e.into()))?;
        self.current.tail += units;
        self.current.last = seq;
        self.written += u64::from(units);
        self.last = seq;
        self.hash = hash;
        Ok(())
    }

    /// Makes sure the current segment has `units` free units after what it
    /// holds, going on to the next segment if it has not.
    fn room(&mut self, units: u32) -> Result<(), AppendError> {
        let segment = u64::from(self.segment_units);
        if u64::from(self.current.tail) + u64::from(units) <= segment {
            return Ok(());
        }
        if 1 + u64::from(units) > segment {
            return Err(AppendError::Refused(StoreError::Invalid(format!(
                "a record of {units} units does not fit a segment of the journal, of {segment} units"
            ))));
        }
        let file = loop {
            if let Err(full) = self.advance(true).map_err(AppendError::Failed)? {
                // No room on the disk for the segment: nothing was written.
                return Err(AppendError::Refused(StoreError::Io(full)));
            }
            match mem::replace(&mut self.ahead, Ahead::None) {
                Ahead::Ready(file) => break file,
                Ahead::Making(mut making) => {
                    making.wait(PREPARE_WAIT);
                    self.ahead = Ahead::Making(making);
                }
                Ahead::None => {}
            }
        };
        self.behind.push_back(self.current);
        self.current = Segment {
            seq: self.current.seq + 1,
            last: 0,
            tail: 1,
        };
        self.file = file;
        self.written += 1;
        Ok(())
    }

    /// Takes the making of the next segment one step on without waiting:
    /// begins it if `begin` says so, and writes the segment's header once
    /// its file is there. The inner error is a disk with no room for the
    /// segment, after which nothing of it is left and it may be begun
    /// again; any other failure is the outer one.
    fn advance(&mut self, begin: bool) -> Result<io::Result<()>, StoreError> {
        let seq = self.current.seq + 1;
        match mem::replace(&mut self.ahead, Ahead::None) {
            Ahead::Ready(file) => self.ahead = Ahead::Ready(file),
            Ahead::None => {
                if begin {
                    let name = segment_name(seq);
                    remove_if_present(&*self.dir, &name)?;
                    self.ahead = Ahead::Making(self.dir.begin_prepare(&name, self.segment_bytes));
                }
            }
            Ahead::Making(mut making) => match making.poll() {
                None => self.ahead = Ahead::Making(making),
                Some(Err(e)) if e.kind() == io::ErrorKind::StorageFull => return Ok(Err(e)),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(())) => {
                    let mut file = self.dir.open(&segment_name(seq))?;
                    write_header(
                        &mut *file,
                        self.layout,
                        seq,
                        (self.segment_bytes, self.epoch),
                        &mut self.out,
                    )?;
                    self.ahead = Ahead::Ready(file);
                }
            },
        }
        Ok(Ok(()))
    }

    /// Looks after the segment made ahead: begins it once the current one
    /// is half full, and finishes it when its file is there. Called after
    /// a commit, it never waits.
    pub(crate) fn tend(&mut self) -> Result<(), StoreError> {
        let due = u64::from(self.current.tail) * 2 >= u64::from(self.segment_units);
        // A disk with no room is met again by the commit that needs the
        // segment, which is refused.
        let _no_room = self.advance(due)?;
        Ok(())
    }

    /// Lets go of the segments whose every record is numbered `through` or
    /// lower, oldest first. The current segment is never let go of.
    pub(crate) fn release(&mut self, through: u64) -> Result<(), StoreError> {
        while let Some(oldest) = self.behind.front() {
            if oldest.last > through {
                break;
            }
            self.dir.remove(&segment_name(oldest.seq))?;
            self.behind.pop_front();
        }
        Ok(())
    }
}

impl Reading<'_> {
    /// Reads the file of segment `seq` and walks what it holds.
    fn segment(
        &mut self,
        file: &dyn File,
        seq: u64,
        replay: &mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> Result<Found, BackError> {
        let layout = self.layout;
        let unit = layout.unit();
        let len = file.len()?;
        let mut window = Window {
            file,
            len,
            start: 0,
            held: Vec::new(),
        };
        if len >= unit as u64 {
            let mut head = vec![0u8; unit];
            window.read(0, &mut head)?;
            if ReplicaSegment::foreign(&head, layout) {
                return Err(StoreError::Invalid(format!(
                    "segment {seq} of the journal was written under another secret or with \
                     another size of unit"
                ))
                .into());
            }
        }
        // Bodies are checked below, as each frame is read for its record.
        let scanned = scan_segment(
            layout,
            self.segment_units,
            seq,
            len,
            u64::MAX,
            |offset, out| window.read(offset, out),
        )?;

        let Some(header) = scanned.header else {
            // No header of this journal. A file with nothing in it is a
            // segment whose making did not finish. One that holds something
            // had a header, which was durable before anything else went in.
            let mut holds = false;
            let mut top = None;
            for item in &scanned.items {
                match &item.kind {
                    ItemKind::Zero => {}
                    ItemKind::Other => holds = true,
                    ItemKind::Mark(mark) => top = top.max(Some(mark.through)),
                    ItemKind::Frame { header, .. } => top = top.max(Some(header.first.0)),
                }
            }
            return match top {
                None if !holds => Ok(Found::Spare),
                // Everything in it is the store's behind by now.
                Some(top) if top <= self.walk.after => Ok(Found::Spare),
                _ => Err(BackError::Damage(damage_at(seq, 0, 0, 0))),
            };
        };
        if header.size != self.settings.segment_bytes {
            return Err(StoreError::Invalid(format!(
                "the journal has segments of {} bytes and journal_segment_bytes is {}",
                header.size, self.settings.segment_bytes
            ))
            .into());
        }
        if header.cluster_id != self.settings.epoch || len != self.settings.segment_bytes {
            return Err(BackError::Damage(damage_at(seq, 0, 0, 0)));
        }

        let mut segment = Segment {
            seq,
            last: 0,
            tail: 1,
        };
        let mut holds = false;
        for item in &scanned.items {
            let (mut whole, mut found) = (true, 0);
            if let ItemKind::Frame { header, .. } = &item.kind {
                self.frame.clear();
                self.frame.resize(item.units as usize * unit, 0);
                window.read(u64::from(item.at) * unit as u64, &mut self.frame)?;
                whole = check_replica_frame(&self.frame, layout).as_ref() == Some(header);
                if !whole {
                    let end = BATCH_HEADER + header.body_len as usize;
                    found = self.frame.get(BATCH_HEADER..end).map_or(0, crc32c);
                }
            }
            let kept = self.walk.item(seq, item, whole, found)?;
            if let ItemKind::Frame { header, .. } = &item.kind {
                segment.last = segment.last.max(header.first.0);
                if kept && header.first.0 > self.walk.after {
                    // A frame that is kept passed its checks: its body is
                    // one record behind its length.
                    let end = BATCH_HEADER + header.body_len as usize;
                    let read = self
                        .frame
                        .get(BATCH_HEADER + 4..end)
                        .is_some_and(|record| replay(header.first.0, record));
                    if !read {
                        return Err(BackError::Damage(damage_at(seq, item.at, 0, 0)));
                    }
                }
            }
            if !matches!(item.kind, ItemKind::Zero) {
                holds = true;
                segment.tail = item.at + item.units;
            }
        }
        if holds {
            Ok(Found::Holds(segment))
        } else {
            // Its header is there and nothing else. Whether that header is
            // durable cannot be told, so nothing is written after it.
            Ok(Found::Spare)
        }
    }
}
