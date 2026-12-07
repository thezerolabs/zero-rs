//! The encodings of a replica's log in segments: the segment header, the
//! frame, the mark, and what a scan makes of a segment's bytes.

use zr_core::{Lsn, Records};

use zero_rs_wal::batch::{
    BatchMark, batch_header_hash_for, decode_batch_header, encode_incarnation_batch,
};
use zero_rs_wal::segments::{
    HeaderCopy, Item, ItemKind, Layout, MAX_UNIT, MIN_SEGMENT_UNITS, MIN_UNIT, Mark,
    ReplicaSegment, Scanned, Step, check_replica_frame, check_replica_frame_with_mark, class_log,
    encode_replica_frame, encode_replica_frame_with_mark, frame_fits, replica_frame_batch,
    scan_segment,
};
use zero_rs_wal::{BatchHeader, LogSecret, encode_batch};

const UNIT: usize = 4096;
const SEGMENT_UNITS: u32 = 12;

fn secret() -> LogSecret {
    LogSecret::new(0x0bad_5eed_cafe_f00d)
}

fn layout() -> Layout {
    Layout::new(UNIT as u32, secret()).expect("a unit of 4096 bytes")
}

/// A batch of format 2 with one record of `len` bytes.
fn batch(first: u64, parent: u64, len: usize) -> Vec<u8> {
    let payload: Vec<u8> = (0..len).map(|i| (i as u8) | 1).collect();
    let mut records = Records::new();
    records.push(&payload);
    let mut out = Vec::new();
    encode_batch(&mut out, Lsn(first), 3, parent, &records);
    out
}

fn frame(first: u64, parent: u64, len: usize) -> (Vec<u8>, BatchHeader) {
    let mut out = Vec::new();
    let header = encode_replica_frame(&mut out, layout(), &batch(first, parent, len)).unwrap();
    (out, header)
}

fn segment_header(seq: u64, first: u64, prev_chain_hash: u64) -> ReplicaSegment {
    ReplicaSegment {
        seq,
        first: Lsn(first),
        size: u64::from(SEGMENT_UNITS) * UNIT as u64,
        cluster_id: 77,
        prev_chain_hash,
    }
}

fn mark(through: u64, hash: u64, at: u32, end: u32) -> Mark {
    Mark {
        through,
        hash,
        open: false,
        seq: 1,
        at: u64::from(at) * UNIT as u64,
        end: u64::from(end) * UNIT as u64,
        copies: Vec::new(),
    }
}

/// Scans file `seq` of a log of segments of [`SEGMENT_UNITS`] units, `len`
/// bytes long, through `read`.
fn scan_file<E>(
    seq: u64,
    len: u64,
    bodies_from: u64,
    read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Scanned, E> {
    scan_segment(layout(), SEGMENT_UNITS, seq, len, bodies_from, read)
}

fn scan(bytes: &[u8], bodies_from: u64) -> Scanned {
    let read = |at: u64, buf: &mut [u8]| -> Result<(), ()> {
        let at = at as usize;
        buf.copy_from_slice(&bytes[at..at + buf.len()]);
        Ok(())
    };
    scan_file(1, bytes.len() as u64, bodies_from, read).unwrap()
}

/// A segment of two frames, written as a store writes them: the header
/// with the first write, a mark at the head of each write, a mark alone
/// after each. Returns the bytes and the two headers.
fn two_frames() -> (Vec<u8>, BatchHeader, BatchHeader) {
    let (first, a) = frame(1, 0, 900);
    let (second, b) = frame(2, a.hash(), 6000);
    let mut bytes = Vec::new();
    segment_header(1, 1, 0).encode(layout(), &mut bytes);
    mark(0, 0, 1, 3).encode(layout(), &mut bytes);
    bytes.extend_from_slice(&first);
    let mut alone = mark(1, a.hash(), 3, 4);
    alone.copies.push(HeaderCopy {
        unit: 2,
        header: a,
        mark: BatchMark::Plain,
    });
    alone.encode(layout(), &mut bytes);
    mark(1, a.hash(), 4, 7).encode(layout(), &mut bytes);
    bytes.extend_from_slice(&second);
    let mut alone = mark(2, b.hash(), 7, 8);
    alone.copies.push(HeaderCopy {
        unit: 5,
        header: b,
        mark: BatchMark::Plain,
    });
    alone.encode(layout(), &mut bytes);
    bytes.resize(SEGMENT_UNITS as usize * UNIT, 0);
    (bytes, a, b)
}

#[test]
fn a_unit_is_a_power_of_two_from_4096_to_65536() {
    assert_eq!((MIN_UNIT, MAX_UNIT), (4096, 65536));
    for unit in [4096u32, 8192, 16384, 32768, 65536] {
        assert_eq!(Layout::new(unit, secret()).unwrap().unit(), unit as usize);
    }
    for unit in [0u32, 512, 2048, 4095, 4097, 6144, 131_072] {
        assert!(Layout::new(unit, secret()).is_none(), "{unit}");
    }
    assert_eq!(layout().copies(), 77);
    assert_eq!(layout().frame_units(1), 1);
    assert_eq!(layout().frame_units(4096), 1);
    assert_eq!(layout().frame_units(4097), 2);
}

#[test]
fn a_frame_fits_only_with_its_mark_before_it_and_three_units_after_it() {
    assert_eq!(MIN_SEGMENT_UNITS, 6);
    assert!(frame_fits(1, 1, 6));
    assert!(!frame_fits(1, 2, 6));
    assert!(!frame_fits(2, 1, 6));
    assert!(frame_fits(7, 1, 12));
    assert!(!frame_fits(8, 1, 12));
    assert!(!frame_fits(u32::MAX, u32::MAX, u32::MAX));
}

#[test]
fn a_segment_header_owns_its_unit_and_reads_back() {
    let header = segment_header(9, 41, 0x1234_5678_9abc_def0);
    let mut unit = Vec::new();
    header.encode(layout(), &mut unit);
    assert_eq!(unit.len(), UNIT);
    assert_eq!(&unit[..8], b"ZRWAL\0\0\x04");
    assert_eq!(&unit[56..60], &4096u32.to_le_bytes());
    assert!(unit[64..].iter().all(|b| *b == 0));
    assert_eq!(ReplicaSegment::decode(&unit, layout()), Some(header));
    assert!(!ReplicaSegment::foreign(&unit, layout()));
}

#[test]
fn a_segment_header_with_any_bit_changed_is_no_header() {
    let mut unit = Vec::new();
    segment_header(9, 41, 5).encode(layout(), &mut unit);
    for at in [0, 7, 8, 16, 24, 32, 40, 48, 56, 60, 63, 64, 2000, UNIT - 1] {
        let mut changed = unit.clone();
        changed[at] ^= 0x10;
        assert_eq!(ReplicaSegment::decode(&changed, layout()), None, "{at}");
        assert!(!ReplicaSegment::foreign(&changed, layout()), "{at}");
    }
    assert_eq!(ReplicaSegment::decode(&unit[..UNIT - 1], layout()), None);
    assert_eq!(ReplicaSegment::decode(&[], layout()), None);
}

#[test]
fn a_segment_header_of_another_log_or_another_unit_is_told_apart_from_damage() {
    let mut unit = Vec::new();
    segment_header(1, 1, 0).encode(layout(), &mut unit);
    let other_secret = Layout::new(UNIT as u32, LogSecret::new(1)).unwrap();
    assert_eq!(ReplicaSegment::decode(&unit, other_secret), None);
    assert!(ReplicaSegment::foreign(&unit, other_secret));

    // The same log read with units of 8192 bytes, and one written so.
    let wider = Layout::new(8192, secret()).unwrap();
    let mut two = unit.clone();
    two.resize(8192, 0);
    assert_eq!(ReplicaSegment::decode(&two, wider), None);
    assert!(ReplicaSegment::foreign(&two, wider));
    let mut wide = Vec::new();
    segment_header(1, 1, 0).encode(wider, &mut wide);
    assert!(ReplicaSegment::foreign(&wide[..UNIT], layout()));

    // A segment that is too small, or not a whole number of units.
    for size in [5 * UNIT as u64, 12 * UNIT as u64 + 512] {
        let mut small = Vec::new();
        let header = ReplicaSegment {
            size,
            ..segment_header(1, 1, 0)
        };
        header.encode(layout(), &mut small);
        assert_eq!(ReplicaSegment::decode(&small, layout()), None, "{size}");
        assert!(!ReplicaSegment::foreign(&small, layout()), "{size}");
    }
}

#[test]
fn a_frame_is_the_batch_padded_to_a_unit_and_gives_the_batch_back() {
    for len in [1, 900, 4040, 4044, 4045, 6000, 20_000] {
        let batch = batch(7, 0xfeed, len);
        let sent = decode_batch_header(&batch).unwrap();
        let mut frame = vec![0xee; 3];
        let header = encode_replica_frame(&mut frame, layout(), &batch).unwrap();
        let frame = &frame[3..];
        assert_eq!(header, sent);
        assert_eq!(frame.len() % UNIT, 0, "{len}");
        assert_eq!(frame.len(), batch.len().div_ceil(UNIT) * UNIT, "{len}");
        assert_eq!(&frame[..4], b"ZRB3");
        // The body is the batch's, byte for byte, and zeros follow it.
        assert_eq!(&frame[48..batch.len()], &batch[48..]);
        assert!(frame[batch.len()..].iter().all(|b| *b == 0));
        assert_eq!(check_replica_frame(frame, layout()), Some(header));
        assert_eq!(replica_frame_batch(frame, layout()), Some(batch));
    }
}

#[test]
fn a_frame_that_is_not_whole_is_refused() {
    let (frame, _) = frame(7, 0xfeed, 6000);
    assert_eq!(frame.len(), 2 * UNIT);
    for at in [0, 5, 20, 44, 47, 48, 3000, UNIT, 6000, 2 * UNIT - 1] {
        let mut changed = frame.clone();
        changed[at] ^= 1;
        assert_eq!(check_replica_frame(&changed, layout()), None, "{at}");
        assert_eq!(replica_frame_batch(&changed, layout()), None, "{at}");
    }
    assert_eq!(check_replica_frame(&frame[..UNIT], layout()), None);
    let mut longer = frame.clone();
    longer.resize(3 * UNIT, 0);
    assert_eq!(check_replica_frame(&longer, layout()), None);
    let other = Layout::new(UNIT as u32, LogSecret::new(1)).unwrap();
    assert_eq!(check_replica_frame(&frame, other), None);
    assert_eq!(check_replica_frame(&[], layout()), None);
}

#[test]
fn what_is_no_batch_makes_no_frame() {
    let batch = batch(7, 0, 100);
    let mut out = Vec::new();
    assert!(encode_replica_frame(&mut out, layout(), &batch[..batch.len() - 1]).is_err());
    let mut longer = batch.clone();
    longer.push(0);
    assert!(encode_replica_frame(&mut out, layout(), &longer).is_err());
    assert!(encode_replica_frame(&mut out, layout(), &[]).is_err());
}

#[test]
fn a_mark_reads_back_with_its_copies() {
    let (_, a) = frame(4, 9, 900);
    let (_, b) = frame(5, a.hash(), 6000);
    let mut written = mark(5, b.hash(), 6, 7);
    written.copies = vec![
        HeaderCopy {
            unit: 2,
            header: a,
            mark: BatchMark::Plain,
        },
        HeaderCopy {
            unit: 4,
            header: b,
            mark: BatchMark::Plain,
        },
    ];
    let mut unit = Vec::new();
    written.encode(layout(), &mut unit);
    assert_eq!(unit.len(), UNIT);
    assert_eq!(&unit[..4], b"ZRM4");
    let at = 6 * UNIT as u64;
    assert_eq!(Mark::decode(&unit, layout(), 1, at), Some(written.clone()));

    let open = Mark {
        open: true,
        hash: 0,
        copies: Vec::new(),
        ..written.clone()
    };
    let mut unit = Vec::new();
    open.encode(layout(), &mut unit);
    assert_eq!(unit[6], 1);
    assert_eq!(Mark::decode(&unit, layout(), 1, at), Some(open));
}

#[test]
fn a_mark_is_a_mark_only_where_it_was_written_and_only_whole() {
    let (_, a) = frame(4, 9, 900);
    let mut written = mark(4, a.hash(), 3, 4);
    written.copies.push(HeaderCopy {
        unit: 2,
        header: a,
        mark: BatchMark::Plain,
    });
    let mut unit = Vec::new();
    written.encode(layout(), &mut unit);
    let at = 3 * UNIT as u64;
    assert!(Mark::decode(&unit, layout(), 1, at).is_some());
    // Another segment, another unit, another log.
    assert_eq!(Mark::decode(&unit, layout(), 2, at), None);
    assert_eq!(Mark::decode(&unit, layout(), 1, at + UNIT as u64), None);
    let other = Layout::new(UNIT as u32, LogSecret::new(1)).unwrap();
    assert_eq!(Mark::decode(&unit, other, 1, at), None);
    for byte in [
        0,
        4,
        6,
        7,
        8,
        16,
        24,
        32,
        40,
        48,
        60,
        99,
        2000,
        UNIT - 8,
        UNIT - 1,
    ] {
        let mut changed = unit.clone();
        changed[byte] ^= 0x04;
        assert_eq!(Mark::decode(&changed, layout(), 1, at), None, "{byte}");
    }
    assert_eq!(Mark::decode(&unit[..UNIT - 1], layout(), 1, at), None);
    assert_eq!(Mark::decode(&[], layout(), 1, at), None);
}

#[test]
fn a_mark_that_seals_and_says_what_no_mark_says_is_refused() {
    let (_, a) = frame(4, 9, 900);
    let (_, b) = frame(5, a.hash(), 6000);
    let at = 6 * UNIT as u64;
    let refused = |mark: Mark| {
        let mut unit = Vec::new();
        mark.encode(layout(), &mut unit);
        Mark::decode(&unit, layout(), 1, at).is_none()
    };
    let good = mark(5, 1, 6, 7);
    assert!(!refused(good.clone()));
    // An end at the mark or before it, or off a boundary.
    assert!(refused(Mark {
        end: at,
        ..good.clone()
    }));
    assert!(refused(Mark {
        end: at + 100,
        ..good.clone()
    }));
    // An open mark that names a chain hash.
    assert!(refused(Mark {
        open: true,
        ..good.clone()
    }));
    // The last position there is, which no batch holds.
    assert!(refused(Mark {
        through: u64::MAX,
        ..good.clone()
    }));
    assert!(!refused(Mark {
        through: u64::MAX - 1,
        ..good.clone()
    }));
    // A copy of a frame that would reach into the mark, one of the
    // segment's header unit, and copies out of order.
    let copy = |unit: u32, header: BatchHeader| HeaderCopy {
        unit,
        header,
        mark: BatchMark::Plain,
    };
    let with = |copies: Vec<HeaderCopy>| Mark {
        copies,
        ..good.clone()
    };
    assert!(!refused(with(vec![copy(2, a), copy(4, b)])));
    assert!(refused(with(vec![copy(5, b)])));
    assert!(refused(with(vec![copy(0, a)])));
    assert!(refused(with(vec![copy(4, b), copy(2, a)])));
    assert!(refused(with(vec![copy(2, b), copy(3, a)])));
}

#[test]
fn a_scan_tells_what_lies_on_every_boundary() {
    let (bytes, a, b) = two_frames();
    let seen = scan(&bytes, 0);
    assert_eq!(seen.seq, 1);
    assert_eq!(seen.units, SEGMENT_UNITS);
    assert_eq!(seen.header, Some(segment_header(1, 1, 0)));
    assert!(!seen.blank && !seen.is_zero());
    let shape: Vec<(u32, u32, &str)> = seen
        .items
        .iter()
        .map(|i| {
            let kind = match &i.kind {
                ItemKind::Zero => "zero",
                ItemKind::Mark(_) => "mark",
                ItemKind::Frame { whole: true, .. } => "frame",
                ItemKind::Frame { whole: false, .. } => "failing",
                ItemKind::Other => "other",
            };
            (i.at, i.units, kind)
        })
        .collect();
    assert_eq!(
        shape,
        [
            (1, 1, "mark"),
            (2, 1, "frame"),
            (3, 1, "mark"),
            (4, 1, "mark"),
            (5, 2, "frame"),
            (7, 1, "mark"),
            (8, 4, "zero"),
        ]
    );
    let headers: Vec<BatchHeader> = seen
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::Frame { header, .. } => Some(*header),
            _ => None,
        })
        .collect();
    assert_eq!(headers, [a, b]);
}

#[test]
fn a_scan_goes_on_after_zeros_and_after_what_does_not_seal() {
    let (mut bytes, _, _) = two_frames();
    // The second frame loses its body, noise lies after zeros, and a
    // frame's header stands where the frame does not fit.
    bytes[6 * UNIT + 9] ^= 1;
    bytes[9 * UNIT..10 * UNIT].fill(0x5a);
    let (late, _) = frame(3, 0, 6000);
    bytes[11 * UNIT..].copy_from_slice(&late[..UNIT]);
    let seen = scan(&bytes, 0);
    let kinds: Vec<(u32, u32)> = seen.items.iter().map(|i| (i.at, i.units)).collect();
    assert_eq!(
        kinds,
        [
            (1, 1),
            (2, 1),
            (3, 1),
            (4, 1),
            (5, 2),
            (7, 1),
            (8, 1),
            (9, 1),
            (10, 1),
            (11, 1)
        ]
    );
    assert!(matches!(
        seen.items[4].kind,
        ItemKind::Frame { whole: false, .. }
    ));
    assert_eq!(seen.items[6].kind, ItemKind::Zero);
    assert_eq!(seen.items[7].kind, ItemKind::Other);
    assert_eq!(seen.items[8].kind, ItemKind::Zero);
    assert_eq!(seen.items[9].kind, ItemKind::Other);

    // A body below `bodies_from` is not read: the frame counts as whole.
    let unread = scan(&bytes, 3);
    assert!(matches!(
        unread.items[4].kind,
        ItemKind::Frame { whole: true, .. }
    ));
    let read = scan(&bytes, 2);
    assert!(matches!(
        read.items[4].kind,
        ItemKind::Frame { whole: false, .. }
    ));
}

#[test]
fn a_scan_takes_a_file_of_any_length() {
    let (bytes, _, _) = two_frames();
    // Cut inside the second frame: its header stands and the frame does
    // not fit what is left, so it is a unit that does not seal.
    let cut = &bytes[..5 * UNIT + 700];
    let seen = scan(cut, 0);
    assert_eq!(seen.len, 5 * UNIT as u64 + 700);
    assert_eq!(seen.units, 6);
    assert_eq!(seen.items.len(), 5);
    assert_eq!(seen.items[4].kind, ItemKind::Other);

    // Cut inside the header: no header, and not blank.
    let seen = scan(&bytes[..40], 0);
    assert_eq!((seen.units, seen.header, seen.blank), (1, None, false));
    assert!(seen.items.is_empty());

    let seen = scan(&[], 0);
    assert_eq!((seen.units, seen.header, seen.blank), (0, None, true));
    assert!(seen.is_zero());

    let zeros = vec![0u8; 3 * UNIT + 1];
    let seen = scan(&zeros, 0);
    assert_eq!(seen.units, 4);
    assert!(seen.blank && seen.is_zero());
    assert_eq!(seen.items.len(), 1);
}

#[test]
fn a_frame_that_claims_more_than_a_segment_holds_is_not_read() {
    // A file longer than a segment, whose second unit holds the sealed
    // header of a frame of twenty units: more than a segment of twelve
    // holds, and all of it within the file.
    let (big, header) = frame(1, 0, 19 * UNIT + 100);
    assert_eq!(layout().frame_units(header.len()), 20);
    let mut bytes = Vec::new();
    segment_header(1, 1, 0).encode(layout(), &mut bytes);
    bytes.extend_from_slice(&big);
    bytes.resize(24 * UNIT, 0);
    let mut largest = 0;
    let read = |at: u64, buf: &mut [u8]| -> Result<(), ()> {
        largest = largest.max(buf.len());
        let at = at as usize;
        buf.copy_from_slice(&bytes[at..at + buf.len()]);
        Ok(())
    };
    let seen = scan_file(1, bytes.len() as u64, 0, read).unwrap();
    // Nothing read from the file asks for more than a segment holds.
    let segment = SEGMENT_UNITS as usize * UNIT;
    assert!(largest <= segment, "a read of {largest} bytes");
    // The unit is one that does not seal, and the scan goes on after it.
    let other = Item {
        at: 1,
        units: 1,
        kind: ItemKind::Other,
    };
    assert_eq!(seen.items[0], other);
    assert_eq!(seen.units, 24);
    // A start takes no file longer than a segment.
    assert!(class_log(layout(), SEGMENT_UNITS, &[seen]).is_err());
}

#[test]
fn a_header_that_reached_another_file_is_no_header_there() {
    let (bytes, _, _) = two_frames();
    let read = |at: u64, buf: &mut [u8]| -> Result<(), ()> {
        let at = at as usize;
        buf.copy_from_slice(&bytes[at..at + buf.len()]);
        Ok(())
    };
    let seen = scan_file(2, bytes.len() as u64, 0, read).unwrap();
    assert_eq!(seen.header, None);
    assert!(!seen.blank);
    // Its marks name segment 1, so none of them is a mark in segment 2.
    assert!(
        seen.items
            .iter()
            .all(|i| !matches!(i.kind, ItemKind::Mark(_)))
    );
}

#[test]
fn a_read_that_fails_fails_the_scan() {
    let read = |at: u64, _: &mut [u8]| -> Result<(), u64> { Err(at) };
    let failed = scan_file(1, 3 * UNIT as u64, 0, read);
    assert_eq!(failed.unwrap_err(), 0);
}

#[test]
fn a_log_stopped_in_order_is_kept_whole_with_nothing_to_do() {
    let (bytes, a, b) = two_frames();
    let zeros = vec![0u8; SEGMENT_UNITS as usize * UNIT];
    let read = |at: u64, buf: &mut [u8]| -> Result<(), ()> {
        let at = at as usize;
        buf.copy_from_slice(&zeros[at..at + buf.len()]);
        Ok(())
    };
    let next = scan_file(2, zeros.len() as u64, 0, read).unwrap();
    let classed = class_log(layout(), SEGMENT_UNITS, &[scan(&bytes, 0), next]).unwrap();
    assert_eq!(classed.steps, Vec::<Step>::new());
    let kept: Vec<(u64, Option<BatchHeader>, bool, usize, u32, u32)> = classed
        .batches
        .iter()
        .map(|k| (k.first, k.header, k.intact, k.seg, k.at, k.units))
        .collect();
    assert_eq!(
        kept,
        [(1, Some(a), true, 0, 2, 1), (2, Some(b), true, 0, 5, 2)]
    );
    assert_eq!(classed.last, Some(2));
    assert_eq!(classed.hash, Some(b.hash()));
    assert!(!classed.open);
    assert_eq!(classed.tail, Some((0, 8)));
    assert_eq!(classed.prepared, Some(1));

    let none = class_log(layout(), SEGMENT_UNITS, &[]).unwrap();
    assert!(none.batches.is_empty() && none.steps.is_empty());
    assert_eq!((none.last, none.tail, none.prepared), (None, None, None));
}

#[test]
fn files_no_crash_leaves_are_not_guessed_at() {
    let (bytes, _, _) = two_frames();
    let first = scan(&bytes, 0);
    let mut third = first.clone();
    third.seq = 3;
    assert!(class_log(layout(), SEGMENT_UNITS, &[first.clone(), third]).is_err());
    assert!(class_log(layout(), SEGMENT_UNITS - 1, &[first]).is_err());
}

#[test]
fn incarnation_frame_and_mark_copy_survive_scan_and_class_log() {
    let raw1 = batch(1, 0, 24);
    let mut bytes = Vec::new();
    ReplicaSegment {
        cluster_id: 7,
        partition: 0,
        seq: 1,
        first: Lsn(1),
        prev_chain_hash: 0,
    }
    .encode(layout(), &mut bytes);

    // Head mark for frame 1 (Plain) and frame 2 (Incarnation).
    let mut f1 = Vec::new();
    let (h1, m1) = encode_replica_frame_with_mark(&mut f1, layout(), &raw1).unwrap();
    assert_eq!(m1, BatchMark::Plain);
    let hash1 = batch_header_hash_for(&h1, m1);

    let mut raw2 = Vec::new();
    let inc_record = [0xABu8; 40];
    let hash2 = encode_incarnation_batch(&mut raw2, Lsn(2), 2, hash1, &inc_record);
    let mut f2 = Vec::new();
    let (h2, m2) = encode_replica_frame_with_mark(&mut f2, layout(), &raw2).unwrap();
    assert_eq!(m2, BatchMark::Incarnation);
    assert_eq!(batch_header_hash_for(&h2, m2), hash2);
    assert_eq!(check_replica_frame_with_mark(&f2, layout()), Some((h2, m2)));
    assert_eq!(
        replica_frame_batch(&f2, layout()).as_deref(),
        Some(raw2.as_slice())
    );

    let raw3 = batch(3, hash2, 16);
    let mut f3 = Vec::new();
    let (h3, m3) = encode_replica_frame_with_mark(&mut f3, layout(), &raw3).unwrap();
    assert_eq!(m3, BatchMark::Plain);
    let hash3 = batch_header_hash_for(&h3, m3);

    // Layout: unit 0 seg header, unit 1 mark(0), unit 2 f1, unit 3 f2 (Inc), unit 4 f3, unit 5 mark(3).
    Mark {
        through: 0,
        hash: 0,
        open: false,
        seq: 1,
        at: UNIT as u64,
        end: (5 * UNIT) as u64,
        copies: Vec::new(),
    }
    .encode(layout(), &mut bytes);
    bytes.extend_from_slice(&f1);
    bytes.extend_from_slice(&f2);
    bytes.extend_from_slice(&f3);
    Mark {
        through: 3,
        hash: hash3,
        open: false,
        seq: 1,
        at: (5 * UNIT) as u64,
        end: (6 * UNIT) as u64,
        copies: vec![
            HeaderCopy {
                unit: 2,
                header: h1,
                mark: m1,
            },
            HeaderCopy {
                unit: 3,
                header: h2,
                mark: m2,
            },
            HeaderCopy {
                unit: 4,
                header: h3,
                mark: m3,
            },
        ],
    }
    .encode(layout(), &mut bytes);
    bytes.resize(SEGMENT_UNITS as usize * UNIT, 0);

    let scanned = scan(&bytes, 0);
    let classed = class_log(layout(), SEGMENT_UNITS, &[scanned]).unwrap();
    assert_eq!(classed.batches.len(), 3);
    assert_eq!(classed.batches[0].mark, BatchMark::Plain);
    assert_eq!(classed.batches[1].mark, BatchMark::Incarnation);
    assert!(classed.batches[1].intact);
    assert_eq!(classed.batches[2].mark, BatchMark::Plain);
    assert_eq!(classed.hash, Some(hash3));

    // Damage the incarnation frame's unit completely: the trailing mark's HeaderCopy
    // restores `mark == BatchMark::Incarnation` and `intact == false` with hash preserved.
    let mut damaged = bytes;
    damaged[3 * UNIT..4 * UNIT].fill(0xEE);
    let scanned_dmg = scan(&damaged, 0);
    let classed_dmg = class_log(layout(), SEGMENT_UNITS, &[scanned_dmg]).unwrap();
    assert_eq!(classed_dmg.batches.len(), 3);
    assert_eq!(classed_dmg.batches[1].header, Some(h2));
    assert_eq!(classed_dmg.batches[1].mark, BatchMark::Incarnation);
    assert!(!classed_dmg.batches[1].intact);
    assert_eq!(classed_dmg.hash, Some(hash3));
}
