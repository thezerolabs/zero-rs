//! `fuzz_replica_segment`: the bytes of a segment of a replica's log,
//! [`zr_wal::segments`].
//!
//! Any bytes, taken for a file of the log: the scan must account for every
//! unit after the first, once and in order, whatever the file's length,
//! must read nothing larger than a segment and find no frame that reaches
//! past the segment's end; what it takes for zeros must be zeros, a mark
//! it reads must write back to the bytes it was read from, and so must a
//! frame it finds whole. What a start makes of the scan must come without
//! a panic, and when the start does not give up, the batches it keeps are
//! in order, its steps name files and units there are, and every mark it
//! would write is a mark at the place it would be written.
//!
//! A segment header built from the input's fields must read back exactly
//! when the fields are ones a header can hold, must be told apart from
//! damage under another secret, and must be refused with any one byte of
//! its unit changed.
//!
//! A mark built from the input's fields must read back as it was written
//! exactly when the fields are ones a mark can hold, at the place it was
//! written for and at no other, and not at all with one byte changed. A
//! mark whose bytes the input changes before it is sealed again, under the
//! key the format documents, must be read only if writing what was read
//! gives the same bytes.
//!
//! Logs of up to three files built from the input with the log's own
//! encoders: headers present, lost or damaged, runs of zeros, frames whole,
//! with a byte of the body changed or with the header's sector lost, marks
//! with and without copies of headers, marks of another place, bytes of
//! the input's own, and files left short, filled or cut at any byte. Up to
//! the first thing whose reading is not known here, the scan must see each
//! unit as it was built, and the start must take the whole log without a
//! panic.

use std::convert::Infallible;

use zr_base::chain::siphash24;
use zr_core::{Lsn, Records};
use zr_wal::segments::{
    BatchMark, HeaderCopy, ItemKind, Layout, MIN_SEGMENT_UNITS, Mark, ReplicaSegment, Scanned,
    Step, check_replica_frame, check_replica_frame_with_mark, class_log, encode_replica_frame,
    encode_replica_frame_with_mark, replica_frame_batch, scan_segment,
};
use zr_wal::{BatchHeader, LogSecret, encode_batch};

use crate::input::{Input, Script};

/// The secret of the logs here. The input can read none of it.
const SECRET: u64 = 0x6d1f_93a4_0c5b_e827;

/// The cluster the segments here say they belong to.
const CLUSTER: u64 = 0x00c1_0573;

/// The sizes of a unit the logs here have.
const UNITS: [u32; 2] = [4096, 8192];

/// The bytes of a batch header: what a frame starts with.
const HEADER: usize = 48;

/// The sector a frame's header lies in.
const SECTOR: usize = 512;

/// The second half of the key a mark is sealed under; the first half is
/// the log's secret.
const MARK_KEY: [u8; 8] = *b"ZRM4seal";

/// The seal a mark ends in.
const MARK_SEAL: usize = 8;

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let kind = input.byte() % 5;
    let unit = UNITS[usize::from(input.byte() % 2)];
    let layout = Layout::new(unit, LogSecret::new(SECRET)).expect("a size a unit can have");
    match kind {
        0 => any_bytes(&mut input, layout),
        1 => segment_header(&mut input, layout),
        2 => mark_fields(&mut input, layout),
        3 => mark_bytes(&mut input, layout),
        _ => built_log(&mut input, layout),
    }
}

/// `part` followed by zeros up to `len` bytes: what a read past the end of
/// a file gives.
fn padded(part: &[u8], len: usize) -> Vec<u8> {
    let mut out = part.to_vec();
    out.resize(len, 0);
    out
}

/// Scans `bytes` as file `seq` of a log of segments of `segment_units`
/// units, and checks what the scan says against the bytes.
fn scan(layout: Layout, segment_units: u32, seq: u64, bodies_from: u64, bytes: &[u8]) -> Scanned {
    let unit = layout.unit();
    let segment = segment_units as usize * unit;
    let read = |at: u64, buf: &mut [u8]| -> Result<(), Infallible> {
        assert!(buf.len() <= segment, "a read larger than a segment");
        let at = at as usize;
        buf.copy_from_slice(&bytes[at..at + buf.len()]);
        Ok(())
    };
    let seen = match scan_segment(
        layout,
        segment_units,
        seq,
        bytes.len() as u64,
        bodies_from,
        read,
    ) {
        Ok(seen) => seen,
        Err(never) => match never {},
    };
    assert_eq!(seen.seq, seq);
    assert_eq!(seen.len, bytes.len() as u64);
    assert_eq!(seen.units as usize, bytes.len().div_ceil(unit));
    let first = padded(&bytes[..bytes.len().min(unit)], unit);
    assert_eq!(seen.blank, first.iter().all(|b| *b == 0));
    if let Some(header) = &seen.header {
        let mut again = Vec::new();
        header.encode(layout, &mut again);
        assert_eq!(again, first, "a segment header does not write back");
        assert_eq!(header.seq, seq, "a header of another file was taken");
    }
    let mut next = 1u32;
    for item in &seen.items {
        assert_eq!(item.at, next, "the scan left a unit out or took one twice");
        assert!(item.units >= 1);
        next = item.at + item.units;
        let from = (item.at as usize * unit).min(bytes.len());
        let upto = (next as usize * unit).min(bytes.len());
        let part = &bytes[from..upto];
        match &item.kind {
            ItemKind::Zero => assert!(part.iter().all(|b| *b == 0), "zeros that are not"),
            ItemKind::Mark(mark) => {
                assert_eq!(item.units, 1);
                let mut again = Vec::new();
                mark.encode(layout, &mut again);
                assert_eq!(again, padded(part, unit), "a mark does not write back");
            }
            ItemKind::Frame {
                header,
                mark,
                whole,
            } => {
                assert_eq!(item.units, layout.frame_units(header.len()));
                assert!(next <= segment_units, "a frame past the end of the segment");
                let frame = padded(part, item.units as usize * unit);
                let checked = check_replica_frame_with_mark(&frame, layout);
                assert!(checked.is_none_or(|(h, m)| h == *header && m == *mark));
                let read = header.first.0 >= bodies_from;
                assert_eq!(*whole, !read || checked.is_some(), "a body misjudged");
                if let Some(batch) = replica_frame_batch(&frame, layout) {
                    let mut again = Vec::new();
                    let made = encode_replica_frame_with_mark(&mut again, layout, &batch);
                    assert_eq!(made.ok(), Some((*header, *mark)));
                    assert_eq!(again, frame, "a frame does not write back");
                }
            }
            ItemKind::Other => {
                assert_eq!(item.units, 1);
                assert!(part.iter().any(|b| *b != 0), "zeros taken for something");
            }
        }
    }
    assert_eq!(next, seen.units.max(1), "the scan stopped before the end");
    seen
}

/// What a start makes of the files scanned: no panic, and when it does not
/// give up, an answer that holds together.
fn class(layout: Layout, segment_units: u32, seen: &[Scanned]) {
    let Ok(classed) = class_log(layout, segment_units, seen) else {
        return;
    };
    let unit = layout.unit() as u64;
    let mut before = None;
    for batch in &classed.batches {
        assert!(
            before.is_none_or(|b| batch.first > b),
            "the batches kept are out of order"
        );
        before = Some(batch.first);
        assert!(batch.seg < seen.len() && batch.at >= 1);
        assert!(!batch.intact || batch.header.is_some());
        assert!(batch.header.is_none_or(|h| h.first.0 == batch.first));
    }
    assert!(!classed.open || classed.hash.is_none());
    for step in &classed.steps {
        match step {
            Step::Remove { seg } => assert!(*seg < seen.len()),
            Step::Shorten { seg, units } => {
                assert!(*seg < seen.len() && (1..=segment_units).contains(units));
            }
            Step::Marks { seg, at, marks } => {
                assert!(*seg < seen.len() && !marks.is_empty());
                assert!(u64::from(*at) + marks.len() as u64 <= u64::from(segment_units));
                for (i, mark) in marks.iter().enumerate() {
                    let place = (u64::from(*at) + i as u64) * unit;
                    let mut bytes = Vec::new();
                    mark.encode(layout, &mut bytes);
                    let read = Mark::decode(&bytes, layout, seen[*seg].seq, place);
                    assert_eq!(read.as_ref(), Some(mark), "a start would write no mark");
                }
            }
            Step::Fill { seg, from } => assert!(*seg < seen.len() && *from <= segment_units),
            Step::Header { seg, first, .. } => assert!(*seg < seen.len() && *first >= 1),
        }
    }
    if let Some((seg, at)) = classed.tail {
        assert!(seg < seen.len() && (1..segment_units).contains(&at));
    }
    assert!(classed.prepared.is_none_or(|seg| seg < seen.len()));
}

// Any bytes.

fn any_bytes(input: &mut Input<'_>, layout: Layout) {
    let seq = u64::from(input.byte());
    let bodies_from = u64::from(input.byte());
    let segment_units = MIN_SEGMENT_UNITS + u32::from(input.byte() % 8);
    let seen = scan(layout, segment_units, seq, bodies_from, input.rest());
    class(layout, segment_units, &[seen]);
}

// The segment header.

fn segment_header(input: &mut Input<'_>, layout: Layout) {
    let unit = layout.unit() as u64;
    let units = u64::from(input.byte());
    let (size, fits) = match input.byte() % 4 {
        // Too few units, a length off a boundary, and a size a segment has.
        0 => (units % u64::from(MIN_SEGMENT_UNITS) * unit, false),
        1 => (
            (u64::from(MIN_SEGMENT_UNITS) + units) * unit + 1 + u64::from(input.u16()) % (unit - 1),
            false,
        ),
        _ => ((u64::from(MIN_SEGMENT_UNITS) + units) * unit, true),
    };
    let written = ReplicaSegment {
        seq: input.u64(),
        first: Lsn(input.u64()),
        size,
        cluster_id: input.u64(),
        prev_chain_hash: input.u64(),
    };
    let sound = fits && written.first.0 >= 1;
    let mut bytes = Vec::new();
    written.encode(layout, &mut bytes);
    assert_eq!(bytes.len(), layout.unit());
    assert_eq!(
        ReplicaSegment::decode(&bytes, layout),
        sound.then_some(written),
        "a segment header does not read back"
    );
    assert!(!ReplicaSegment::foreign(&bytes, layout));
    // Under another secret it is another log's, not damage.
    let other = LogSecret::new(SECRET ^ (1 + u64::from(input.byte())));
    let other = Layout::new(layout.unit() as u32, other).expect("the same size of unit");
    assert_eq!(ReplicaSegment::decode(&bytes, other), None);
    assert_eq!(ReplicaSegment::foreign(&bytes, other), sound);
    // One byte changed, anywhere in its unit.
    let at = input.below(bytes.len());
    bytes[at] ^= 1 + input.byte() % 255;
    assert_eq!(
        ReplicaSegment::decode(&bytes, layout),
        None,
        "a damaged segment header was read"
    );
    assert!(!ReplicaSegment::foreign(&bytes, layout));
    assert!(!ReplicaSegment::foreign(&bytes, other));
}

// The mark.

/// A batch header whose fields are the input's.
fn any_header(input: &mut Input<'_>) -> BatchHeader {
    BatchHeader {
        first: Lsn(input.u64()),
        count: input.u32(),
        view: input.u64(),
        parent: input.u64(),
        body_len: input.u32() % (1 << 20),
        body_crc: input.u32(),
    }
}

/// A mark whose fields are the input's, the segment it is for, the offset
/// it is for, and whether its fields are ones a mark can hold.
fn any_mark(input: &mut Input<'_>, layout: Layout) -> (Mark, u64, u64, bool) {
    let unit = layout.unit() as u64;
    let seq = input.u64();
    let at = u64::from(input.u16()) * unit;
    let through = match input.byte() % 4 {
        0 => u64::MAX - u64::from(input.byte() % 2),
        _ => input.u64(),
    };
    let open = input.byte().is_multiple_of(4);
    let hash = match (open, input.byte() % 4) {
        (true, 1..) => 0,
        _ => input.u64(),
    };
    let end = match input.byte() % 4 {
        0 => at,
        1 => input.u64(),
        2 => at + (1 + u64::from(input.u16())) * unit,
        _ => at + unit,
    };
    let mut sound =
        end > at && end.is_multiple_of(unit) && (!open || hash == 0) && through != u64::MAX;
    let mut copies = Vec::new();
    // The frames a mark copies lie before it, in order, after the header.
    let mut from = 1u64;
    for _ in 0..input.below(4) {
        let place = u32::from(input.u16());
        let header = any_header(input);
        let mark = match input.byte() % 3 {
            0 => BatchMark::Plain,
            1 => BatchMark::Group,
            _ => BatchMark::Incarnation,
        };
        let units = header.len().div_ceil(layout.unit()) as u64;
        let frame = header.first.0 >= 1
            && header.count >= 1
            && (!mark.is_control() || header.count == 1)
            && header
                .first
                .0
                .checked_add(u64::from(header.count))
                .is_some();
        let after = u64::from(place) + units;
        sound &= frame && u64::from(place) >= from && after * unit <= at;
        from = after;
        copies.push(HeaderCopy {
            unit: place,
            header,
            mark,
        });
    }
    let mark = Mark {
        through,
        hash,
        open,
        seq,
        at,
        end,
        copies,
    };
    (mark, seq, at, sound)
}

fn mark_fields(input: &mut Input<'_>, layout: Layout) {
    let unit = layout.unit() as u64;
    let (written, seq, at, sound) = any_mark(input, layout);
    let mut bytes = Vec::new();
    written.encode(layout, &mut bytes);
    assert_eq!(bytes.len(), layout.unit());
    assert_eq!(
        Mark::decode(&bytes, layout, seq, at),
        sound.then_some(written),
        "a mark does not read back"
    );
    // A mark is one only where it was written for.
    assert_eq!(Mark::decode(&bytes, layout, seq.wrapping_add(1), at), None);
    assert_eq!(Mark::decode(&bytes, layout, seq, at + unit), None);
    assert_eq!(Mark::decode(&bytes[1..], layout, seq, at), None);
    // One byte changed.
    let changed = input.below(bytes.len());
    bytes[changed] ^= 1 + input.byte() % 255;
    assert_eq!(
        Mark::decode(&bytes, layout, seq, at),
        None,
        "a damaged mark was read"
    );
}

/// Seals the bytes of a mark as the format documents it: the last eight
/// bytes are the SipHash-2-4 of the rest under the log's secret followed by
/// [`MARK_KEY`].
fn seal_mark(bytes: &mut [u8]) {
    let at = bytes.len() - MARK_SEAL;
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&SECRET.to_le_bytes());
    key[8..].copy_from_slice(&MARK_KEY);
    let seal = siphash24(&key, &bytes[..at]);
    bytes[at..].copy_from_slice(&seal.to_le_bytes());
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

fn mark_bytes(input: &mut Input<'_>, layout: Layout) {
    let (written, seq, at, sound) = any_mark(input, layout);
    let mut bytes = Vec::new();
    written.encode(layout, &mut bytes);
    // The seal is the one the format documents.
    let mut sealed = bytes.clone();
    seal_mark(&mut sealed);
    assert_eq!(sealed, bytes, "a mark is not sealed as documented");
    assert_eq!(Mark::decode(&bytes, layout, seq, at).is_some(), sound);
    // Bytes of the input's choosing, sealed again: whatever is read from
    // them must be what writes them.
    let body = bytes.len() - MARK_SEAL;
    for _ in 0..input.below(9) {
        let changed = input.below(body);
        bytes[changed] = input.byte();
    }
    seal_mark(&mut bytes);
    let (seq, at) = (u64_at(&bytes, 24), u64_at(&bytes, 32));
    if let Some(read) = Mark::decode(&bytes, layout, seq, at) {
        let mut again = Vec::new();
        read.encode(layout, &mut again);
        assert_eq!(again, bytes, "a mark was read from bytes it does not write");
    }
}

// Logs built from the input.

/// What a unit of a file built here holds, as the scan must see it.
#[derive(Clone, Debug, PartialEq)]
enum Built {
    Zero,
    Mark(Mark),
    /// The first unit of a frame of this many units, and whether its body
    /// was left as written.
    Frame {
        header: BatchHeader,
        units: u32,
        sound: bool,
    },
    /// A later unit of a frame, or the segment's first unit.
    Inside,
    /// What is not zero and is no frame and no mark.
    Other,
}

/// The end of the log as built so far.
struct End {
    pos: u64,
    hash: u64,
}

/// What is known of the first unit of a file built here.
enum Head {
    Holds(ReplicaSegment),
    Zero,
    Unknown,
}

/// A file built here: its bytes, its first unit, and the units after it
/// up to the first whose reading is not known here.
struct BuiltFile {
    bytes: Vec<u8>,
    head: Head,
    units: Vec<Built>,
}

fn build_file(
    input: &mut Input<'_>,
    layout: Layout,
    segment_units: u32,
    seq: u64,
    end: &mut End,
) -> BuiltFile {
    let unit = layout.unit();
    let size = u64::from(segment_units) * unit as u64;
    let named = ReplicaSegment {
        seq,
        first: Lsn(end.pos.saturating_add(1)),
        size,
        cluster_id: CLUSTER,
        prev_chain_hash: end.hash,
    };
    let mut bytes = Vec::new();
    let mut head = match input.byte() % 4 {
        0 | 1 => {
            named.encode(layout, &mut bytes);
            Head::Holds(named)
        }
        2 => {
            bytes.resize(unit, 0);
            Head::Zero
        }
        _ => {
            // A header that says something else, with a byte changed.
            let other = ReplicaSegment {
                seq: seq.wrapping_add(u64::from(input.byte() % 2)),
                first: Lsn(input.u64().max(1)),
                ..named
            };
            other.encode(layout, &mut bytes);
            let at = input.below(unit);
            bytes[at] ^= input.byte();
            Head::Unknown
        }
    };
    let mut units = vec![Built::Inside];
    // How many units are known: all of them until something is written
    // whose reading is not known here.
    let mut known: Option<usize> = None;
    // The frames written since the last mark: what the next may copy.
    let mut frames: Vec<HeaderCopy> = Vec::new();
    while !input.is_empty() {
        let at = (bytes.len() / unit) as u32;
        if at >= segment_units {
            break;
        }
        let room = (segment_units - at) as usize;
        let place = u64::from(at) * unit as u64;
        match input.byte() % 9 {
            0 => {
                let run = 1 + input.below(room);
                bytes.resize(bytes.len() + run * unit, 0);
                units.extend(std::iter::repeat_n(Built::Zero, run));
            }
            1 => {
                // Bytes of the input's own.
                known.get_or_insert(units.len());
                let noise = input.piece();
                let noise = &noise[..noise.len().min(unit)];
                let start = bytes.len();
                bytes.resize(start + unit, 0);
                bytes[start..start + noise.len()].copy_from_slice(noise);
                units.push(Built::Other);
            }
            2..=4 => {
                let mut records = Records::new();
                for _ in 0..1 + input.below(3) {
                    records.push(input.piece());
                }
                let first = match input.byte() % 4 {
                    0 => input.u64(),
                    _ => end.pos.saturating_add(1),
                };
                let parent = match input.byte() % 4 {
                    0 => input.u64(),
                    _ => end.hash,
                };
                let view = u64::from(input.byte());
                if first == 0 || first.checked_add(records.len() as u64).is_none() {
                    continue;
                }
                let mut batch = Vec::new();
                encode_batch(&mut batch, Lsn(first), view, parent, &records);
                let mut frame = Vec::new();
                let header = encode_replica_frame(&mut frame, layout, &batch)
                    .expect("a batch the log wrote makes a frame");
                assert!(frame.len().is_multiple_of(unit) && !frame.is_empty());
                let taken = frame.len() / unit;
                if taken > room {
                    continue;
                }
                assert_eq!(check_replica_frame(&frame, layout), Some(header));
                assert_eq!(replica_frame_batch(&frame, layout), Some(batch));
                let sound = match input.byte() % 4 {
                    0 => {
                        // One byte of the body or of the padding changed.
                        let changed = HEADER + input.below(frame.len() - HEADER);
                        frame[changed] ^= 1 + input.byte() % 255;
                        false
                    }
                    1 => {
                        // The header's sector lost.
                        known.get_or_insert(units.len());
                        frame[..SECTOR].fill(0);
                        false
                    }
                    _ => true,
                };
                units.push(Built::Frame {
                    header,
                    units: taken as u32,
                    sound,
                });
                units.extend(std::iter::repeat_n(Built::Inside, taken - 1));
                frames.push(HeaderCopy {
                    unit: at,
                    header,
                    mark: BatchMark::Plain,
                });
                bytes.extend_from_slice(&frame);
                end.pos = header.last().0;
                end.hash = header.hash();
            }
            5 | 6 => {
                let open = input.byte().is_multiple_of(8);
                let through = match input.byte() % 4 {
                    0 => input.u64().min(u64::MAX - 1),
                    _ => end.pos,
                };
                let ends = match input.byte() % 4 {
                    0 => size,
                    1 => place + (1 + input.below(room) as u64) * unit as u64,
                    _ => place + unit as u64,
                };
                let copies = std::mem::take(&mut frames);
                let mark = Mark {
                    through,
                    hash: if open { 0 } else { end.hash },
                    open,
                    seq,
                    at: place,
                    end: ends,
                    copies: if input.bool() { copies } else { Vec::new() },
                };
                mark.encode(layout, &mut bytes);
                units.push(Built::Mark(mark));
            }
            7 => {
                // A whole mark of another place.
                let (seq, at) = if input.bool() {
                    (seq.wrapping_add(1), place)
                } else {
                    (seq, place + unit as u64)
                };
                let mark = Mark {
                    through: end.pos,
                    hash: end.hash,
                    open: false,
                    seq,
                    at,
                    end: at + unit as u64,
                    copies: Vec::new(),
                };
                mark.encode(layout, &mut bytes);
                units.push(Built::Other);
            }
            _ => break,
        }
    }
    // The file's length: as built, a whole segment, or cut at any byte.
    match input.byte() % 4 {
        0 => {}
        1 | 2 => {
            let whole = segment_units as usize;
            if units.len() < whole {
                units.resize(whole, Built::Zero);
            }
            bytes.resize(whole * unit, 0);
        }
        _ => {
            let cut = input.below(bytes.len() + 1);
            bytes.truncate(cut);
        }
    }
    let mut known = known
        .unwrap_or(units.len())
        .min(units.len())
        .min(bytes.len() / unit);
    // A frame the end of the file cuts is not known either.
    let last = (0..known)
        .rev()
        .find(|i| units[*i] != Built::Inside)
        .unwrap_or(0);
    if let Built::Frame { units: taken, .. } = units[last]
        && last + taken as usize > known
    {
        known = last;
    }
    units.truncate(known);
    if bytes.len() < unit {
        head = Head::Unknown;
    }
    BuiltFile { bytes, head, units }
}

/// Checks that the scan saw each unit known here as it was built.
fn agree(seen: &Scanned, file: &BuiltFile, bodies_from: u64) {
    match &file.head {
        Head::Holds(header) => assert_eq!(seen.header.as_ref(), Some(header)),
        Head::Zero => assert!(seen.header.is_none() && seen.blank),
        Head::Unknown => {}
    }
    for item in &seen.items {
        let at = item.at as usize;
        if item.kind == ItemKind::Zero {
            for unit in at..at + item.units as usize {
                let built = file.units.get(unit);
                assert!(
                    built.is_none_or(|b| *b == Built::Zero),
                    "unit {unit} was built as {built:?} and is taken for zero"
                );
            }
            continue;
        }
        let Some(built) = file.units.get(at) else {
            continue;
        };
        let same = match (&item.kind, built) {
            (ItemKind::Mark(read), Built::Mark(written)) => read == written,
            (
                ItemKind::Frame { header, whole, .. },
                Built::Frame {
                    header: written,
                    units,
                    sound,
                },
            ) => {
                header == written
                    && item.units == *units
                    && *whole == (*sound || written.first.0 < bodies_from)
            }
            (ItemKind::Other, Built::Other) => true,
            _ => false,
        };
        assert!(
            same,
            "unit {at} was built as {built:?} and is taken for {:?}",
            item.kind
        );
    }
}

fn built_log(input: &mut Input<'_>, layout: Layout) {
    let segment_units = MIN_SEGMENT_UNITS + input.below(7) as u32;
    let files = 1 + input.below(3);
    let first_seq = u64::from(input.byte() % 4);
    let bodies_from = u64::from(input.byte() % 8);
    let mut end = End {
        pos: u64::from(input.byte() % 4),
        hash: u64::from(input.byte()),
    };
    let mut seen = Vec::new();
    for i in 0..files {
        let seq = first_seq + i as u64;
        let file = build_file(input, layout, segment_units, seq, &mut end);
        let scanned = scan(layout, segment_units, seq, bodies_from, &file.bytes);
        agree(&scanned, &file, bodies_from);
        seen.push(scanned);
    }
    class(layout, segment_units, &seen);
}

// Seeds.

/// The start of the script of a log built here: its unit, the units of a
/// segment, its files, and a log that starts at position 1 in file 1.
fn log_script(unit: u8, segment_units: u8, files: u8) -> Script {
    let mut s = Script::new();
    s.byte(4).byte(unit);
    s.byte(segment_units - MIN_SEGMENT_UNITS as u8)
        .byte(files - 1);
    s.byte(1).byte(0).byte(0).byte(0);
    s
}

/// A frame of one record after the log's end. `damage` is the choice
/// [`build_file`] reads: 2 leaves the frame as written.
fn frame_script<'a>(s: &'a mut Script, payload: &[u8], damage: u8) -> &'a mut Script {
    s.byte(2).byte(0).piece(payload).byte(1).byte(1).byte(3);
    s.byte(damage)
}

/// A mark for the log's end whose `end` is `ahead` units after it, with or
/// without the copies of the frames before it.
fn mark_script(s: &mut Script, ahead: u8, copies: bool) -> &mut Script {
    s.byte(5).byte(1).byte(1).byte(1).byte(ahead - 1);
    s.byte(u8::from(copies))
}

/// The inputs the corpus starts from.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let small = vec![0x5a; 900];
    let large = vec![0xa5; 5000];

    // A log as a store writes it: the header, and for each batch a mark at
    // the head of its write, the frame, and a mark alone with the copy of
    // its header; the rest of the segment is zero.
    let mut s = log_script(0, 10, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    mark_script(&mut s, 1, true);
    mark_script(&mut s, 3, false);
    frame_script(&mut s, &large, 2);
    mark_script(&mut s, 1, true);
    s.byte(8).byte(1);
    seeds.push(s.build());

    // The same with the last write torn: its frame fails and no mark
    // follows it, and the file is left as long as it was written.
    let mut s = log_script(1, 9, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    mark_script(&mut s, 1, true);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 0).u16(700).byte(3);
    s.byte(8).byte(0);
    seeds.push(s.build());

    // A frame whose header is lost and whose mark holds the copy, bytes
    // that are nothing, a mark of another place, and a cut at a byte.
    let mut s = log_script(0, 12, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 1);
    mark_script(&mut s, 1, true);
    s.byte(1).piece(b"what a torn zero-fill leaves");
    s.byte(7).byte(1);
    s.byte(0).byte(1);
    s.byte(8).byte(3).u16(21_000);
    seeds.push(s.build());

    // Two files: the first ends in the mark that ends its segment, the
    // second has lost its header.
    let mut s = log_script(0, 6, 2);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    mark_script(&mut s, 1, true);
    s.byte(5).byte(1).byte(1).byte(0).byte(0);
    s.byte(8).byte(1);
    s.byte(2);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    s.byte(8).byte(1);
    seeds.push(s.build());

    // A file that is a header cut short, one that is a header and noise,
    // and one of an odd length that is nothing.
    let layout = Layout::new(UNITS[0], LogSecret::new(SECRET)).expect("a size a unit can have");
    let header = ReplicaSegment {
        seq: 1,
        first: Lsn(1),
        size: 8 * u64::from(UNITS[0]),
        cluster_id: CLUSTER,
        prev_chain_hash: 0,
    };
    let mut unit = Vec::new();
    header.encode(layout, &mut unit);
    let mut s = Script::new();
    s.byte(0).byte(0).byte(1).byte(0).byte(2).raw(&unit[..64]);
    seeds.push(s.build());
    let mut s = Script::new();
    s.byte(0).byte(0).byte(1).byte(0).byte(2).raw(&unit);
    s.raw(b"ZRM4 and then nothing a mark holds");
    seeds.push(s.build());
    let mut s = Script::new();
    s.byte(0).byte(1).byte(7).byte(3).byte(0).raw(&[0x33; 777]);
    seeds.push(s.build());

    // Segment headers: one a segment has, one off a boundary, one too
    // small.
    for (kind, first) in [(2u8, 1u64), (1, 9), (0, 4), (3, 0)] {
        let mut s = Script::new();
        s.byte(1).byte(0).byte(2).byte(kind);
        if kind == 1 {
            s.u16(100);
        }
        s.u64(3).u64(first).u64(CLUSTER).u64(0xfeed);
        s.byte(5).u16(40).byte(1);
        seeds.push(s.build());
    }

    // Marks: one for a log's end with two copies, one that is open, one
    // whose end is not after it, and one changed before it is sealed.
    let copy = |s: &mut Script, unit: u16, first: u64, body: u32| {
        s.u16(unit).u64(first).u32(1).u64(3).u64(0x1234);
        s.u32(body).u32(0xc0de);
    };
    for kind in [2u8, 3] {
        let mut s = Script::new();
        s.byte(kind).byte(0).u64(4).u16(9);
        s.byte(1).u64(7).byte(1).byte(0).u64(0xabcd).byte(3).byte(2);
        copy(&mut s, 2, 6, 900);
        copy(&mut s, 4, 7, 6000);
        if kind == 3 {
            s.byte(2).u16(10).byte(1).u16(48).byte(3);
        } else {
            s.u16(300).byte(1);
        }
        seeds.push(s.build());
    }
    let mut s = Script::new();
    s.byte(2).byte(1).u64(1).u16(3);
    s.byte(1).u64(2).byte(0).byte(1).byte(3).byte(0);
    s.u16(5000).byte(7);
    seeds.push(s.build());
    let mut s = Script::new();
    s.byte(2).byte(0).u64(1).u16(3);
    s.byte(0).byte(0).byte(1).byte(0).u64(5).byte(0).byte(0);
    s.u16(9).byte(1);
    seeds.push(s.build());

    // A file longer than a segment of six units, whose second unit holds
    // the header of a frame of ten: more than a segment holds.
    let mut records = Records::new();
    records.push(&[0x5a; 38_000]);
    let mut batch = Vec::new();
    encode_batch(&mut batch, Lsn(1), 1, 0, &records);
    let mut file = vec![0u8; layout.unit()];
    let header = encode_replica_frame(&mut file, layout, &batch).expect("a batch makes a frame");
    assert!(layout.frame_units(header.len()) > MIN_SEGMENT_UNITS);
    let mut s = Script::new();
    s.byte(0).byte(0).byte(1).byte(0).byte(0).raw(&file);
    seeds.push(s.build());
    seeds
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_seed_runs_and_the_seeds_reach_every_kind_of_input() {
        let seeds = super::seeds();
        for kind in 0..5u8 {
            assert!(
                seeds
                    .iter()
                    .any(|s| s.first().is_some_and(|b| b % 5 == kind))
            );
        }
        for seed in &seeds {
            super::run(seed);
        }
    }
}
