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
    Anchor, BatchMark, Classed, HeaderCopy, ItemKind, Layout, MIN_SEGMENT_UNITS, Mark,
    ReplicaSegment, Scanned, Step, check_replica_frame, check_replica_frame_with_mark, class_log,
    class_log_with, encode_replica_frame, encode_replica_frame_with_mark, replica_frame_batch,
    scan_segment,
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

/// Whether `classed.batches` covers every position in `(base + 1)..=commit_lsn`.
fn covers_range(classed: &Classed, base: u64, commit_lsn: u64) -> bool {
    if commit_lsn <= base {
        return true;
    }
    let mut next = base.saturating_add(1);
    for (i, batch) in classed.batches.iter().enumerate() {
        let last = match batch.header {
            Some(h) => h.last().0,
            None => classed
                .batches
                .get(i + 1)
                .map(|b| b.first - 1)
                .unwrap_or_else(|| classed.last.unwrap_or(batch.first)),
        };
        if last < next {
            continue;
        }
        if batch.first > next {
            return false;
        }
        next = last.saturating_add(1);
        if next > commit_lsn {
            return true;
        }
    }
    false
}

/// What a start makes of the files scanned: no panic, and when it does not
/// give up, an answer that holds together.
fn class(
    layout: Layout,
    segment_units: u32,
    seen: &[Scanned],
    anchor: &Anchor,
    sound_commit: Option<u64>,
) {
    let result = if *anchor == Anchor::default() {
        class_log(layout, segment_units, seen)
    } else {
        class_log_with(layout, segment_units, seen, anchor)
    };
    let Ok(classed) = result else {
        return;
    };
    let unit = layout.unit() as u64;
    let mut before = None;
    for (i, batch) in classed.batches.iter().enumerate() {
        assert!(
            before.is_none_or(|b| batch.first > b),
            "the batches kept are out of order"
        );
        before = Some(batch.first);
        assert!(batch.seg < seen.len() && batch.at >= 1);
        assert!(!batch.intact || batch.header.is_some());
        assert!(batch.header.is_none_or(|h| h.first.0 == batch.first));
        // A batch without a header whose end reaches past `anchor.base` is
        // relabeled to start above the floor.
        if batch.header.is_none() {
            let end = classed
                .batches
                .get(i + 1)
                .map(|next| next.first - 1)
                .unwrap_or_else(|| {
                    if classed.open {
                        u64::MAX
                    } else {
                        classed.last.unwrap_or(0)
                    }
                });
            assert!(
                end <= anchor.base || batch.first > anchor.base,
                "headerless batch {batch:?} reaching {end} starts at or below base {}",
                anchor.base
            );
        }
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
    assert!(classed.beyond.iter().all(|seg| *seg < seen.len()));
    if let Some(commit_lsn) = sound_commit {
        assert!(
            classed.last.is_some_and(|last| last >= commit_lsn),
            "classed log ended at {:?}, below sound commit {commit_lsn} (base {})",
            classed.last,
            anchor.base
        );
        assert!(
            covers_range(&classed, anchor.base, commit_lsn),
            "kept batches {:?} do not cover {}..={commit_lsn}",
            classed.batches,
            anchor.base.saturating_add(1)
        );
    }
}

// Any bytes.

fn any_bytes(input: &mut Input<'_>, layout: Layout) {
    let seq = u64::from(input.byte());
    let bodies_from = u64::from(input.byte());
    let segment_units = MIN_SEGMENT_UNITS + u32::from(input.byte() % 8);
    let rest = input.rest();
    let seen = scan(layout, segment_units, seq, bodies_from, rest);
    class(
        layout,
        segment_units,
        std::slice::from_ref(&seen),
        &Anchor::default(),
        None,
    );
    // Also exercise `class_log_with` using an anchor derived from the prefix
    // without shifting the bytes scanned above.
    let base = seq % 5;
    let base_hash = (bodies_from & 1 == 0).then_some(bodies_from);
    let commit = (bodies_from & 2 != 0)
        .then_some((base.saturating_add(1 + u64::from(segment_units % 4)), seq));
    let anchor = Anchor {
        base,
        base_hash,
        commit,
    };
    class(layout, segment_units, &[seen], &anchor, None);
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

/// A frame recorded while building a synthetic log, used to construct sound
/// [`Anchor`] values from the actual chain.
#[derive(Copy, Clone)]
struct BuiltChainFrame {
    seg: usize,
    at: u32,
    first: u64,
    last: u64,
    hash: u64,
}

/// A file built here: its bytes, its first unit, and the units after it
/// up to the first whose reading is not known here.
struct BuiltFile {
    bytes: Vec<u8>,
    head: Head,
    units: Vec<Built>,
    frames: Vec<BuiltChainFrame>,
    /// Whether every header, mark, and non-frame unit written into this file
    /// stays consistent with the log chain built so far.
    consistent: bool,
    /// Whether this file ended with a segment-closing mark (`open == false`
    /// and `end >= size`).
    closed_by_mark: bool,
}

fn build_file(
    input: &mut Input<'_>,
    layout: Layout,
    segment_units: u32,
    seq: u64,
    seg_idx: usize,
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
    let mut consistent = true;
    let mut seen_zero_run = false;
    let mut closed_seg = false;
    let mut closed_by_mark = false;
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
            consistent = false;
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
    let mut chain_frames = Vec::new();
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
                seen_zero_run = true;
            }
            1 => {
                // Bytes of the input's own.
                consistent = false;
                closed_by_mark = false;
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
                let first_choice = input.byte() % 4;
                let first = match first_choice {
                    0 => input.u64(),
                    _ => end.pos.saturating_add(1),
                };
                let parent_choice = input.byte() % 4;
                let parent = match parent_choice {
                    0 => input.u64(),
                    _ => end.hash,
                };
                if first_choice == 0 || parent_choice == 0 {
                    consistent = false;
                }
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
                chain_frames.push(BuiltChainFrame {
                    seg: seg_idx,
                    at,
                    first: header.first.0,
                    last: header.last().0,
                    hash: header.hash(),
                });
                if seen_zero_run || closed_seg {
                    consistent = false;
                }
                closed_by_mark = false;
                bytes.extend_from_slice(&frame);
                end.pos = header.last().0;
                end.hash = header.hash();
            }
            5 | 6 => {
                let open = input.byte().is_multiple_of(8);
                let through_choice = input.byte() % 4;
                let through = match through_choice {
                    0 => input.u64().min(u64::MAX - 1),
                    _ => end.pos,
                };
                if through_choice == 0 {
                    consistent = false;
                }
                let ends = match input.byte() % 4 {
                    0 => size,
                    1 => place + (1 + input.below(room) as u64) * unit as u64,
                    _ => place + unit as u64,
                };
                if seen_zero_run || closed_seg || open {
                    consistent = false;
                }
                if ends >= size {
                    closed_seg = true;
                    closed_by_mark = !open;
                } else {
                    closed_by_mark = false;
                }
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
                consistent = false;
                closed_by_mark = false;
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
            consistent = false;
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
        consistent = false;
    }
    if bytes.len() != segment_units as usize * unit {
        consistent = false;
    }
    BuiltFile {
        bytes,
        head,
        units,
        frames: chain_frames,
        consistent,
        closed_by_mark,
    }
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
    let start_pos = u64::from(input.byte() % 4);
    let start_hash = u64::from(input.byte());
    let mut end = End {
        pos: start_pos,
        hash: start_hash,
    };
    let mut seen = Vec::new();
    let mut chain = Vec::new();
    let mut consistent = true;
    let mut prev_closed_by_mark = true;
    for i in 0..files {
        let seq = first_seq + i as u64;
        let file = build_file(input, layout, segment_units, seq, i, &mut end);
        let scanned = scan(layout, segment_units, seq, bodies_from, &file.bytes);
        agree(&scanned, &file, bodies_from);
        if i > 0 && !file.frames.is_empty() && !prev_closed_by_mark {
            consistent = false;
        }
        prev_closed_by_mark = file.closed_by_mark;
        consistent &= file.consistent;
        chain.extend(file.frames);
        seen.push(scanned);
    }
    // Always keep `class_log` (`Anchor::default()`) exercised.
    class(layout, segment_units, &seen, &Anchor::default(), None);

    // Build an extra `Anchor` from trailing bytes so existing seeds stay valid.
    if input.is_empty() {
        return;
    }
    let mode = input.byte() % 5;
    let is_whole_in_seen = |f: &BuiltChainFrame| {
        seen[f.seg].items.iter().any(|item| {
            item.at == f.at
                && matches!(
                    item.kind,
                    ItemKind::Frame {
                        header,
                        whole: true,
                        ..
                    } if header.last().0 == f.last && header.hash() == f.hash
                )
        })
    };
    let is_present_in_seen = |f: &BuiltChainFrame| {
        seen[f.seg].items.iter().any(|item| {
            item.at <= f.at && f.at < item.at + item.units && item.kind != ItemKind::Zero
        })
    };
    let (anchor, sound_commit) = match mode {
        0 => (Anchor::default(), None),
        1 => {
            let base = 1 + u64::from(input.byte());
            let base_hash = input.bool().then(|| input.u64());
            (
                Anchor {
                    base,
                    base_hash,
                    commit: None,
                },
                None,
            )
        }
        2 => {
            let base = 1 + u64::from(input.byte());
            let base_hash = input.bool().then(|| input.u64());
            let c = input.u64();
            let hc = input.u64();
            (
                Anchor {
                    base,
                    base_hash,
                    commit: Some((c, hc)),
                },
                None,
            )
        }
        3 | 4 => {
            let whole_frames: Vec<&BuiltChainFrame> =
                chain.iter().filter(|f| is_whole_in_seen(f)).collect();
            let Some(commit_frame) = whole_frames
                .get(input.below(whole_frames.len().max(1)))
                .copied()
            else {
                return;
            };
            let (base, base_hash, base_aligned) = if mode == 4 && input.bool() {
                // Non-zero base from an earlier chain frame strictly below commit.
                let earlier: Vec<&BuiltChainFrame> = chain
                    .iter()
                    .filter(|f| f.last < commit_frame.last)
                    .collect();
                if let Some(b) = earlier.get(input.below(earlier.len().max(1))).copied() {
                    (b.last, Some(b.hash), true)
                } else {
                    (start_pos, Some(start_hash), true)
                }
            } else if mode == 4 {
                let b = 1 + u64::from(input.byte());
                (b, input.bool().then(|| input.u64()), false)
            } else {
                (start_pos, Some(start_hash), true)
            };
            let anchor = Anchor {
                base,
                base_hash,
                commit: Some((commit_frame.last, commit_frame.hash)),
            };
            let no_zero_hole = chain
                .iter()
                .filter(|f| f.last > base && f.first <= commit_frame.first)
                .all(is_present_in_seen);
            let sound = (consistent && base_aligned && commit_frame.last > base && no_zero_hole)
                .then_some(commit_frame.last);
            (anchor, sound)
        }
        _ => unreachable!(),
    };
    class(layout, segment_units, &seen, &anchor, sound_commit);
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

    // Anchor seed: non-zero `base` with `base_hash` on a valid two-frame log.
    let mut s = log_script(0, 10, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    mark_script(&mut s, 1, true);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2);
    mark_script(&mut s, 1, true);
    s.byte(8).byte(1);
    // mode = 1, base = 2 (1 + 1), base_hash = Some(0x1234)
    s.byte(1).byte(1).byte(1).u64(0x1234);
    seeds.push(s.build());

    // Anchor seed: `commit_claim` tail where frame 3 is whole past a damaged
    // frame 2 and zero unit U, so `class_log` stops open at pos 2 while
    // `anchor.commit` recovers through frame 3.
    let mut s = log_script(0, 10, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2); // unit 2: pos 1 (whole)
    mark_script(&mut s, 2, true); // unit 3: through=1, end=unit 5 (so U=unit 5)
    frame_script(&mut s, &small, 0).u16(700).byte(3); // unit 4: pos 2 (body damaged)
    s.byte(0).byte(0); // unit 5: zero run of length 1 (U is zero)
    frame_script(&mut s, &small, 2); // unit 6: pos 3 (whole, beyond U)
    s.byte(8).byte(1);
    // mode = 3, commit_idx = 1 (second whole frame: pos 3)
    s.byte(3).byte(1);
    seeds.push(s.build());

    // Anchor seed: open mark at/below a trusted `base` with `anchor.commit`
    // set and non-zero bytes after it (exercises the base-floor clear path).
    let mut s = log_script(0, 10, 1);
    s.byte(0);
    mark_script(&mut s, 2, false);
    frame_script(&mut s, &small, 2); // unit 2: pos 1 (whole)
    // unit 3: open mark (through=1, end=unit 4)
    s.byte(5).byte(0).byte(1).byte(1).byte(0).byte(0);
    // unit 4: non-zero bytes after the open mark
    s.byte(1).piece(b"stray bytes after open mark");
    s.byte(8).byte(1);
    // mode = 2, base = 1 (1 + 0), base_hash = Some(0x55), commit = Some((1, 0x999))
    s.byte(2).byte(0).byte(1).u64(0x55).u64(1).u64(0x999);
    seeds.push(s.build());
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn anchor_seeds_reach_commit_claim_and_open_mark_below_base() {
        let layout = Layout::new(UNITS[0], LogSecret::new(SECRET)).expect("valid unit");
        let small = vec![0x5a; 900];
        let mut records = Records::new();
        records.push(&small);
        let mut b1 = Vec::new();
        encode_batch(&mut b1, Lsn(1), 1, 0, &records);
        let mut f1 = Vec::new();
        let h1 = encode_replica_frame(&mut f1, layout, &b1).expect("frame 1");
        let mut b2 = Vec::new();
        encode_batch(&mut b2, Lsn(2), 1, h1.hash(), &records);
        let mut f2 = Vec::new();
        let h2 = encode_replica_frame(&mut f2, layout, &b2).expect("frame 2");
        let mut b3 = Vec::new();
        encode_batch(&mut b3, Lsn(3), 1, h2.hash(), &records);
        let mut f3 = Vec::new();
        let h3 = encode_replica_frame(&mut f3, layout, &b3).expect("frame 3");

        // Verify commit_claim recovers frame 3 past damaged frame 2 and zero U.
        let unit = layout.unit() as u64;
        let seg_units = 10u32;
        let mut bytes = Vec::new();
        ReplicaSegment {
            seq: 1,
            first: Lsn(1),
            size: u64::from(seg_units) * unit,
            cluster_id: CLUSTER,
            prev_chain_hash: 0,
        }
        .encode(layout, &mut bytes);
        Mark {
            through: 0,
            hash: 0,
            open: false,
            seq: 1,
            at: unit,
            end: 3 * unit,
            copies: Vec::new(),
        }
        .encode(layout, &mut bytes);
        bytes.extend_from_slice(&f1);
        Mark {
            through: 1,
            hash: h1.hash(),
            open: false,
            seq: 1,
            at: 3 * unit,
            end: 5 * unit,
            copies: Vec::new(),
        }
        .encode(layout, &mut bytes);
        f2[700] ^= 0xff;
        bytes.extend_from_slice(&f2);
        bytes.resize(bytes.len() + layout.unit(), 0); // zero U at unit 5
        bytes.extend_from_slice(&f3);
        bytes.resize(seg_units as usize * layout.unit(), 0);
        let scanned = scan(layout, seg_units, 1, 0, &bytes);
        let without = class_log(layout, seg_units, std::slice::from_ref(&scanned)).expect("ok");
        assert_eq!(without.last, Some(2));
        assert!(without.open);
        let anchor = Anchor {
            base: 0,
            base_hash: Some(0),
            commit: Some((3, h3.hash())),
        };
        let with = class_log_with(layout, seg_units, &[scanned], &anchor).expect("ok");
        assert_eq!(with.last, Some(3));
        assert!(!with.open);
        assert!(covers_range(&with, 0, 3));

        // Verify open mark at/below trusted base with non-zero bytes clears from mark.
        let mut bytes2 = Vec::new();
        ReplicaSegment {
            seq: 1,
            first: Lsn(1),
            size: u64::from(seg_units) * unit,
            cluster_id: CLUSTER,
            prev_chain_hash: 0,
        }
        .encode(layout, &mut bytes2);
        Mark {
            through: 0,
            hash: 0,
            open: false,
            seq: 1,
            at: unit,
            end: 3 * unit,
            copies: Vec::new(),
        }
        .encode(layout, &mut bytes2);
        bytes2.extend_from_slice(&f1);
        Mark {
            through: 1,
            hash: 0,
            open: true,
            seq: 1,
            at: 3 * unit,
            end: 4 * unit,
            copies: Vec::new(),
        }
        .encode(layout, &mut bytes2);
        let stray_at = bytes2.len();
        bytes2.resize(stray_at + layout.unit(), 0);
        bytes2[stray_at] = 0x7e;
        bytes2.resize(seg_units as usize * layout.unit(), 0);
        let scanned2 = scan(layout, seg_units, 1, 0, &bytes2);
        let anchor2 = Anchor {
            base: 1,
            base_hash: Some(h1.hash()),
            commit: Some((1, h1.hash())),
        };
        let with2 = class_log_with(layout, seg_units, &[scanned2], &anchor2).expect("ok");
        assert_eq!(with2.last, Some(1));
        assert!(
            with2
                .steps
                .iter()
                .any(|s| matches!(s, Step::Shorten { seg: 0, units: 3 }))
        );
    }

    #[test]
    fn open_after_stray_frame_relabels_past_trusted_base() {
        fn decode_rle(runs: &[(u8, u16)]) -> Vec<u8> {
            let mut out = Vec::new();
            for &(byte, count) in runs {
                out.resize(out.len() + usize::from(count), byte);
            }
            out
        }

        // Replays all four inputs found by fuzz_replica_segment where a
        // headerless open batch added by `open_after` after `walk.relabel()`
        // started at or below `anchor.base`.
        const CRASHES: &[&[(u8, u16)]] = &[
            // crash-3df139b521bc970c92e9c9c6a9b5dc8760065b42 (1032 bytes)
            &[
                (0x04, 1),
                (0x00, 1),
                (0x04, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 4),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x84, 1),
                (0x03, 1),
                (0x5a, 890),
                (0x00, 2),
                (0x01, 1),
                (0x00, 11),
                (0x5a, 10),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x00, 1),
                (0x01, 2),
                (0x00, 2),
                (0x3d, 1),
                (0x01, 1),
                (0x1b, 1),
                (0x73, 1),
                (0x74, 1),
                (0x72, 1),
                (0x61, 1),
                (0x79, 1),
                (0x20, 1),
                (0x62, 1),
                (0x79, 1),
                (0x74, 1),
                (0x65, 1),
                (0x73, 1),
                (0x20, 1),
                (0x61, 1),
                (0x66, 1),
                (0x74, 1),
                (0x65, 1),
                (0x72, 1),
                (0x20, 1),
                (0x6f, 1),
                (0x70, 1),
                (0x65, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x6d, 1),
                (0x61, 1),
                (0x72, 1),
                (0x6b, 1),
                (0x08, 1),
                (0x00, 5),
                (0x01, 1),
                (0x02, 1),
                (0x00, 1),
                (0x01, 1),
                (0x55, 1),
                (0x00, 7),
                (0x04, 1),
                (0x00, 20),
                (0x99, 1),
                (0x09, 1),
                (0x00, 10),
                (0x80, 1),
                (0x73, 1),
                (0x05, 1),
                (0xc2, 1),
                (0xcc, 1),
                (0x06, 1),
                (0x00, 1),
            ],
            // crash-c8cd2e752c53d2e6c8d9f2fcd84bc3082ec5ba45 (6469 bytes)
            &[
                (0x04, 1),
                (0x00, 1),
                (0x04, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 4),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x84, 1),
                (0x03, 1),
                (0x5a, 900),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x01, 3),
                (0x00, 1),
                (0x01, 1),
                (0x05, 1),
                (0x01, 3),
                (0x02, 1),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x88, 1),
                (0x13, 1),
                (0xa5, 1271),
                (0x5a, 117),
                (0xd5, 1),
                (0x5a, 684),
                (0x2a, 1),
                (0x5a, 355),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x01, 3),
                (0x00, 1),
                (0x01, 1),
                (0x05, 1),
                (0x01, 3),
                (0x02, 1),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x88, 1),
                (0x13, 1),
                (0xa5, 419),
                (0xa3, 1),
                (0xa5, 851),
                (0x5a, 117),
                (0xd5, 1),
                (0x5a, 321),
                (0x7f, 1),
                (0x5a, 69),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x00, 1),
                (0x01, 2),
                (0x00, 2),
                (0x01, 1),
                (0x1b, 1),
                (0x73, 1),
                (0x74, 1),
                (0x72, 1),
                (0x61, 1),
                (0x79, 1),
                (0x20, 1),
                (0x62, 1),
                (0x79, 1),
                (0x74, 1),
                (0x65, 1),
                (0x73, 1),
                (0x20, 1),
                (0x61, 1),
                (0x66, 1),
                (0x74, 1),
                (0x65, 1),
                (0x72, 1),
                (0x20, 1),
                (0x6f, 1),
                (0x70, 1),
                (0x65, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x6d, 1),
                (0x61, 1),
                (0x72, 1),
                (0x6b, 1),
                (0xa5, 127),
                (0xc1, 27),
                (0xa5, 22),
                (0x2e, 1),
                (0xa5, 1010),
                (0xaa, 1),
                (0xa5, 59),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x01, 3),
                (0x00, 1),
                (0x01, 1),
                (0x08, 1),
                (0x01, 1),
            ],
            // crash-d20fda0775c00e82ef1a8ff83358a1e80445da26 (1937 bytes)
            &[
                (0x04, 1),
                (0x00, 1),
                (0x04, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 4),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x84, 1),
                (0x03, 1),
                (0x5a, 20),
                (0x58, 1),
                (0x5a, 189),
                (0x00, 20),
                (0x5a, 98),
                (0x00, 4),
                (0x5a, 112),
                (0xa2, 1),
                (0x5a, 109),
                (0x1a, 1),
                (0x5a, 176),
                (0xff, 5),
                (0x5a, 132),
                (0x84, 34),
                (0x5a, 13),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x00, 1),
                (0x01, 2),
                (0x00, 2),
                (0x01, 1),
                (0x1b, 1),
                (0x73, 1),
                (0x74, 1),
                (0x72, 1),
                (0x61, 1),
                (0x79, 1),
                (0x20, 1),
                (0x62, 1),
                (0x79, 1),
                (0x74, 1),
                (0x65, 1),
                (0x73, 1),
                (0x20, 1),
                (0x61, 1),
                (0x66, 1),
                (0x74, 1),
                (0x65, 1),
                (0x72, 1),
                (0x20, 1),
                (0x6f, 1),
                (0x70, 1),
                (0x65, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x6d, 1),
                (0x61, 1),
                (0x72, 1),
                (0x6b, 1),
                (0x08, 1),
                (0x01, 1),
                (0x02, 1),
                (0x00, 1),
                (0x01, 1),
                (0x55, 1),
                (0x00, 7),
                (0x01, 1),
                (0x5a, 176),
                (0x00, 20),
                (0x5a, 98),
                (0x00, 4),
                (0x5a, 112),
                (0xa2, 1),
                (0x5a, 109),
                (0x1a, 1),
                (0x5a, 176),
                (0xff, 5),
                (0x5a, 132),
                (0x84, 34),
                (0x5a, 13),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x00, 1),
                (0x01, 2),
                (0x00, 2),
                (0x01, 1),
                (0x1b, 1),
                (0x73, 1),
                (0x74, 1),
                (0x72, 1),
                (0x61, 1),
                (0x79, 1),
                (0x20, 1),
                (0x62, 1),
                (0x79, 1),
                (0x74, 1),
                (0x65, 1),
                (0x73, 1),
                (0x20, 1),
                (0x61, 1),
                (0x66, 1),
                (0x74, 1),
                (0x65, 1),
                (0x72, 1),
                (0x20, 1),
                (0x6f, 1),
                (0x70, 1),
                (0x65, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x6d, 1),
                (0x61, 1),
                (0x72, 1),
                (0x6b, 1),
                (0x08, 1),
                (0x01, 1),
                (0x02, 1),
                (0x00, 1),
                (0x01, 1),
                (0x55, 1),
                (0x00, 7),
                (0x01, 1),
                (0x00, 7),
                (0x99, 1),
                (0x09, 1),
                (0x00, 6),
            ],
            // crash-e480109fb8fe75b085e94f9e13be3b1cf6bc27a5 (1012 bytes)
            &[
                (0x04, 1),
                (0x00, 1),
                (0x04, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 4),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x84, 1),
                (0x03, 1),
                (0x5a, 20),
                (0x58, 1),
                (0x5a, 15),
                (0x41, 1),
                (0x5a, 261),
                (0x00, 1),
                (0x0a, 1),
                (0x5a, 285),
                (0x00, 1),
                (0x5a, 29),
                (0x02, 1),
                (0x00, 3),
                (0x5a, 40),
                (0x00, 9),
                (0x5a, 208),
                (0x84, 34),
                (0x5a, 13),
                (0x01, 2),
                (0x03, 1),
                (0x02, 1),
                (0x05, 1),
                (0x00, 1),
                (0x01, 2),
                (0x00, 2),
                (0x01, 1),
                (0x1b, 1),
                (0x73, 1),
                (0x74, 1),
                (0x72, 1),
                (0x61, 1),
                (0x79, 1),
                (0x20, 1),
                (0x28, 1),
                (0x62, 1),
                (0x79, 1),
                (0x74, 1),
                (0x65, 1),
                (0x73, 1),
                (0x20, 1),
                (0x61, 1),
                (0x66, 1),
                (0x74, 1),
                (0x65, 1),
                (0x72, 1),
                (0x20, 1),
                (0x6f, 1),
                (0x70, 1),
                (0x65, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x6d, 1),
                (0x61, 1),
                (0x72, 1),
                (0x6b, 1),
                (0x08, 1),
                (0x01, 1),
                (0x02, 1),
                (0x00, 1),
                (0x01, 1),
                (0x55, 1),
                (0x00, 7),
                (0x01, 1),
                (0x00, 7),
                (0x99, 1),
                (0x09, 1),
                (0x00, 6),
            ],
        ];
        for runs in CRASHES {
            super::run(&decode_rle(runs));
        }
    }

    #[test]
    fn open_tail_at_trusted_base_clears_hash() {
        // crash-d1ba71cff3936186f1cc92c8df9ce9cf6ceed73b (206 bytes)
        const INPUT: [u8; 206] = [
            0x09, 0x00, 0x06, 0xd4, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x2a, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0x29, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5,
            0xd5, 0xd5, 0xd5, 0xd5, 0xc5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0x00,
            0xff, 0xff, 0xff, 0xfa, 0xd7, 0x24, 0x3f, 0x00, 0x00, 0x01,
        ];
        super::run(&INPUT);
    }

    #[test]
    fn post_close_and_post_zero_frames_are_not_sound_commits() {
        fn decode_rle(runs: &[(u8, u16)]) -> Vec<u8> {
            let mut out = Vec::new();
            for &(byte, count) in runs {
                out.resize(out.len() + usize::from(count), byte);
            }
            out
        }

        const CRASHES: &[&[(u8, u16)]] = &[
            // crash-5f1c1d7c37b42da5f8da91e2244a91e549fb825b (272 bytes)
            &[
                (0x81, 1),
                (0xff, 2),
                (0xed, 7),
                (0x4a, 22),
                (0xda, 1),
                (0x4a, 49),
                (0x00, 2),
                (0x01, 1),
                (0xb5, 1),
                (0x00, 1),
                (0x23, 1),
                (0x02, 1),
                (0x01, 2),
                (0x00, 7),
                (0x03, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 2),
                (0x03, 1),
                (0x00, 1),
                (0x01, 1),
                (0x02, 1),
                (0x00, 2),
                (0xed, 15),
                (0xff, 2),
                (0x75, 1),
                (0xb1, 1),
                (0xa1, 1),
                (0xed, 1),
                (0x80, 1),
                (0xc5, 1),
                (0xed, 2),
                (0x7e, 1),
                (0xed, 14),
                (0x00, 4),
                (0x03, 1),
                (0x00, 3),
                (0x01, 1),
                (0x00, 1),
                (0x05, 1),
                (0x00, 8),
                (0xed, 5),
                (0x00, 9),
                (0xed, 4),
                (0xc7, 1),
                (0x6b, 1),
                (0x00, 2),
                (0xca, 1),
                (0x9a, 1),
                (0x3b, 1),
                (0x4a, 2),
                (0x00, 2),
                (0x01, 1),
                (0xb5, 1),
                (0x00, 2),
                (0x02, 1),
                (0x01, 2),
                (0x00, 1),
                (0x40, 1),
                (0x00, 5),
                (0x03, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0xed, 4),
                (0xc7, 1),
                (0x6b, 1),
                (0x7a, 1),
                (0x00, 1),
                (0x03, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x03, 1),
                (0x00, 2),
                (0xf8, 1),
                (0x01, 1),
                (0x00, 1),
                (0x05, 1),
                (0x00, 5),
                (0x03, 1),
                (0x01, 1),
                (0x28, 1),
                (0x00, 1),
                (0x09, 1),
                (0x00, 1),
                (0x01, 1),
                (0x02, 1),
                (0x00, 4),
                (0x2e, 1),
                (0x00, 3),
                (0x01, 1),
                (0xca, 1),
                (0x01, 1),
                (0x03, 1),
                (0x00, 1),
                (0x9a, 1),
                (0x4a, 2),
                (0x88, 1),
                (0x13, 1),
                (0x27, 1),
            ],
            // crash-ce9b40c6f7cbd4eba53a8f8c49cb7a380fb5aa43 (230 bytes)
            &[
                (0xd6, 3),
                (0xd3, 1),
                (0x8e, 1),
                (0x0d, 1),
                (0x00, 1),
                (0xd6, 1),
                (0x02, 1),
                (0x00, 6),
                (0x80, 1),
                (0x03, 5),
                (0xaa, 7),
                (0x03, 45),
                (0x1e, 9),
                (0xb8, 1),
                (0x82, 1),
                (0xff, 1),
                (0xfc, 1),
                (0xcc, 1),
                (0x1e, 2),
                (0xcc, 2),
                (0x33, 1),
                (0x99, 32),
                (0x33, 2),
                (0x00, 1),
                (0x09, 1),
                (0x02, 1),
                (0x00, 5),
                (0xc0, 1),
                (0xff, 1),
                (0x12, 1),
                (0x03, 1),
                (0x00, 1),
                (0x09, 1),
                (0x10, 1),
                (0x00, 2),
                (0x03, 17),
                (0x07, 1),
                (0x03, 35),
                (0x13, 1),
                (0x03, 5),
                (0x84, 5),
                (0x03, 3),
                (0x01, 3),
                (0x09, 1),
                (0x01, 3),
                (0x03, 1),
                (0x00, 3),
                (0xf8, 1),
                (0x00, 1),
                (0xed, 1),
                (0x00, 1),
                (0x10, 1),
                (0x00, 3),
                (0x01, 1),
            ],
            // crash-cf86f336802fa83bacd29a189d6ad0513aadea37 (563 bytes)
            &[
                (0x04, 1),
                (0x00, 1),
                (0xf6, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 2),
                (0x80, 1),
                (0x01, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 1),
                (0x87, 1),
                (0xb7, 1),
                (0x03, 1),
                (0x5a, 96),
                (0x04, 1),
                (0x00, 1),
                (0x04, 1),
                (0x00, 1),
                (0x01, 1),
                (0x00, 4),
                (0x05, 1),
                (0x01, 4),
                (0x00, 1),
                (0x02, 1),
                (0x00, 1),
                (0xff, 1),
                (0x84, 1),
                (0x03, 1),
                (0x5a, 8),
                (0x21, 1),
                (0x5a, 42),
                (0xf5, 1),
                (0x5a, 78),
                (0x28, 1),
                (0x5a, 79),
                (0x58, 1),
                (0x5a, 122),
                (0x8c, 1),
                (0x5a, 12),
                (0x00, 1),
                (0x5a, 32),
                (0x01, 2),
                (0x03, 1),
                (0x01, 1),
                (0x05, 1),
                (0x01, 3),
                (0x00, 1),
                (0x01, 2),
                (0x1c, 1),
                (0x77, 1),
                (0x68, 1),
                (0x61, 1),
                (0x74, 1),
                (0x20, 1),
                (0x61, 1),
                (0x20, 1),
                (0x74, 1),
                (0x6f, 1),
                (0x72, 1),
                (0x6e, 1),
                (0x20, 1),
                (0x7a, 1),
                (0x65, 1),
                (0x72, 1),
                (0x6f, 1),
                (0x2d, 1),
                (0x66, 1),
                (0x69, 1),
                (0x6c, 2),
                (0x20, 1),
                (0x6c, 1),
                (0x65, 1),
                (0x61, 1),
                (0x76, 1),
                (0x65, 1),
                (0x73, 1),
                (0x07, 1),
                (0x01, 1),
                (0x00, 1),
                (0x01, 1),
                (0x08, 1),
                (0x03, 1),
                (0x08, 1),
                (0x52, 1),
            ],
            // crash-f4e7629b4473a89d6f35c4df38ac9fee93f60c9a (92 bytes)
            &[
                (0x81, 1),
                (0x00, 1),
                (0x02, 2),
                (0x03, 1),
                (0x00, 6),
                (0xcb, 1),
                (0x85, 1),
                (0x07, 1),
                (0x00, 1),
                (0x03, 1),
                (0x00, 4),
                (0x04, 1),
                (0x00, 1),
                (0x12, 52),
                (0x00, 4),
                (0xff, 1),
                (0x00, 10),
                (0x28, 1),
                (0x00, 1),
                (0x01, 1),
            ],
        ];
        for runs in CRASHES {
            super::run(&decode_rle(runs));
        }
    }
}
