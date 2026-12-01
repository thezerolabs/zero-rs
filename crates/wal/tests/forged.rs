//! Records whose bytes are batch headers: what a client can write into the
//! log must never be taken for the log's own.

use zr_base::crc32c;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

const FIRST_SEGMENT: &str = "0000000001.seg";
const SECOND_SEGMENT: &str = "0000000002.seg";

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open(disk.dir("wal"), WalConfig { segment_size: 4096 })
}

/// Appends and waits for the outcome, letting simulated time pass.
fn append(wal: &mut Wal, clock: &SimClock, payloads: &[Vec<u8>]) -> Result<Lsn, LogError> {
    let mut records = Records::new();
    for p in payloads {
        records.push(p);
    }
    wal.begin_append(&records)?;
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

fn replay(wal: &mut Wal, from: Lsn) -> Vec<(Lsn, Vec<u8>)> {
    let mut out = Vec::new();
    wal.replay(from, &mut |lsn, p| {
        out.push((lsn, p.to_vec()));
        Ok(())
    })
    .unwrap();
    out
}

/// Sets bytes of the first segment to zero, as a sector a write never
/// reached would be.
fn zero(disk: &SimDisk, range: std::ops::Range<u64>) {
    zero_in(disk, FIRST_SEGMENT, range);
}

/// Sets bytes of the segment in the file `name` to zero.
fn zero_in(disk: &SimDisk, name: &str, range: std::ops::Range<u64>) {
    let content = disk.read_file("wal", name).unwrap();
    for at in range {
        let byte = content[at as usize];
        if byte != 0 {
            assert!(disk.corrupt("wal", name, at, byte));
        }
    }
}

/// The 48 bytes of a batch header of format 2 that passes every check the
/// format makes of a header on its own: one record at `first`, an empty
/// body, and the header's CRC-32C.
fn header_of_format_2(first: u64) -> Vec<u8> {
    let mut h = vec![0u8; 48];
    h[0..4].copy_from_slice(b"ZRB2");
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..16].copy_from_slice(&first.to_le_bytes());
    let crc = crc32c(&h[..44]);
    h[44..48].copy_from_slice(&crc.to_le_bytes());
    h
}

/// The log of the tests of a header torn at a sector boundary, with a
/// second batch whose one record is `payload`: 64 bytes of segment header,
/// 48 of batch header and 4 of length leave 395 bytes for a record that ends
/// the first batch at offset 511, so the second batch's header starts on the
/// last byte of the first sector.
fn across_a_boundary(disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    let mut wal = open(disk).unwrap();
    append(&mut wal, clock, &[vec![7u8; 395]]).unwrap();
    assert_eq!(
        append(&mut wal, clock, &[payload.to_vec()]).unwrap(),
        Lsn(2)
    );
    drop(wal);
    let content = disk.read_file("wal", FIRST_SEGMENT).unwrap();
    assert_eq!(&content[511..514], b"ZRB");
    // The record's bytes follow the batch header and the record's length.
    assert_eq!(&content[563..563 + payload.len()], payload);
}

#[test]
fn a_record_that_holds_a_batch_header_of_format_2_does_not_stop_a_torn_tail_from_being_cut_off() {
    // The record names the position it is itself written at, which a client
    // can learn, and the one after it.
    for first in [2, 3] {
        // The first sector of the last write was not written, or the second
        // was.
        for unwritten in [511..512, 512..611] {
            let (disk, clock) = sim(7);
            across_a_boundary(&disk, &clock, &header_of_format_2(first));
            zero(&disk, unwritten.clone());
            let mut wal =
                open(&disk).unwrap_or_else(|e| panic!("first {first}, {unwritten:?}: {e:?}"));
            assert_eq!(wal.last(), Lsn(1), "first {first}, {unwritten:?}");
            assert_eq!(replay(&mut wal, Lsn(1)), vec![(Lsn(1), vec![7u8; 395])]);
            assert_eq!(
                append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
                Lsn(2)
            );
        }
    }
}

/// A log whose second batch starts at offset 512, the start of the second
/// sector, and whose one record holds `payload` from offset 1024 on, the
/// start of the third: 48 bytes of batch header and 4 of length, then 460
/// bytes that fill the second sector.
fn at_a_boundary(disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    let mut wal = open(disk).unwrap();
    append(&mut wal, clock, &[vec![7u8; 396]]).unwrap();
    let mut record = vec![9u8; 460];
    record.extend_from_slice(payload);
    assert_eq!(append(&mut wal, clock, &[record]).unwrap(), Lsn(2));
    drop(wal);
    let content = disk.read_file("wal", FIRST_SEGMENT).unwrap();
    assert_eq!(&content[512..515], b"ZRB");
    assert_eq!(&content[1024..1024 + payload.len()], payload);
}

#[test]
fn a_record_that_holds_a_batch_header_of_format_2_is_not_taken_for_a_batch_after_a_missing_one() {
    for first in [2, 3] {
        let (disk, clock) = sim(7);
        at_a_boundary(&disk, &clock, &header_of_format_2(first));
        // The first sector of the last write, which holds the batch's own
        // header, was not written; the one after it was.
        zero(&disk, 512..1024);
        let mut wal = open(&disk).unwrap_or_else(|e| panic!("first {first}: {e:?}"));
        assert_eq!(wal.last(), Lsn(1), "first {first}");
        assert_eq!(replay(&mut wal, Lsn(1)), vec![(Lsn(1), vec![7u8; 396])]);
        assert_eq!(
            append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
            Lsn(2)
        );
    }
}

/// A log whose second batch opened the second segment, in one write with
/// the segment's header, and whose one record holds `payload` from offset
/// 512 of that segment on, the start of its second sector: 64 bytes of
/// segment header, 48 of batch header and 4 of length, then 396 bytes that
/// fill the first sector.
fn into_a_second_segment(disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    let mut wal = open(disk).unwrap();
    // The first batch leaves 980 bytes of the first segment, which the
    // second, of 1052, does not fit in.
    append(&mut wal, clock, &[vec![7u8; 3000]]).unwrap();
    let mut record = vec![9u8; 396];
    record.extend_from_slice(payload);
    record.resize(1000, 9);
    assert_eq!(append(&mut wal, clock, &[record]).unwrap(), Lsn(2));
    assert_eq!(wal.segments(), 2);
    drop(wal);
    let content = disk.read_file("wal", SECOND_SEGMENT).unwrap();
    assert_eq!(&content[64..67], b"ZRB");
    assert_eq!(&content[512..512 + payload.len()], payload);
}

#[test]
fn a_record_that_holds_a_batch_header_does_not_make_a_torn_first_write_a_lost_header() {
    for first in [1, 2, 3] {
        let (disk, clock) = sim(7);
        into_a_second_segment(&disk, &clock, &header_of_format_2(first));
        // The first sector of the write that opened the second segment,
        // which holds the segment's header and the batch's, was not written;
        // the ones after it were.
        zero_in(&disk, SECOND_SEGMENT, 0..512);
        let mut wal = open(&disk).unwrap_or_else(|e| panic!("first {first}: {e:?}"));
        assert_eq!(wal.last(), Lsn(1), "first {first}");
        assert_eq!(replay(&mut wal, Lsn(1)), vec![(Lsn(1), vec![7u8; 3000])]);
        assert_eq!(
            append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
            Lsn(2)
        );
    }
}
