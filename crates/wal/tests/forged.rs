//! Records whose bytes are batch headers: what a client can write into the
//! log must never be taken for the log's own.
//!
//! A client is taken to know the format, the positions of the log and the
//! offsets its records land at, and the secret of every log that was made
//! without one. It does not know the secret of a log that was made with one.

use zr_base::chain::siphash24;
use zr_base::{Rng, crc32c};
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const FIRST_SEGMENT: &str = "0000000001.seg";
const SECOND_SEGMENT: &str = "0000000002.seg";

/// The secret of the logs here that are made with one.
const SECRET: u64 = 0x6b1d_5ec2_e7a1_90f3;

/// How a test opens its log.
type Open = fn(&SimDisk) -> Result<Wal, LogError>;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

/// Opens the log, made without a secret of its own if it is new.
fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
    )
}

/// Opens the log, made with [`SECRET`] if it is new.
fn open_with_secret(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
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

/// The 32 bytes of a batch header of format 1 that passes every check the
/// format makes of a header on its own, as [`header_of_format_2`] does.
fn header_of_format_1(first: u64) -> Vec<u8> {
    let mut h = vec![0u8; 32];
    h[0..4].copy_from_slice(b"ZRB1");
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..16].copy_from_slice(&first.to_le_bytes());
    let crc = crc32c(&h[..28]);
    h[28..32].copy_from_slice(&crc.to_le_bytes());
    h
}

/// The 48 bytes of a batch header of format 3, as [`header_of_format_2`]
/// gives one of format 2, sealed as a log whose secret is `secret` seals its
/// own: with the low 32 bits of the SipHash-2-4 of its first 44 bytes under
/// the secret followed by `ZRB3seal`.
fn header_of_format_3(first: u64, secret: u64) -> Vec<u8> {
    let mut h = vec![0u8; 48];
    h[0..4].copy_from_slice(b"ZRB3");
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..16].copy_from_slice(&first.to_le_bytes());
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB3seal");
    let seal = siphash24(&key, &h[..44]) as u32;
    h[44..48].copy_from_slice(&seal.to_le_bytes());
    h
}

/// The headers a client can write that pass every check that can be made of
/// them without the secret of the log: of formats 1 and 2, and of format 3
/// sealed with the secret of a log made without one and with a guess.
fn forgeries(first: u64) -> Vec<Vec<u8>> {
    vec![
        header_of_format_1(first),
        header_of_format_2(first),
        header_of_format_3(first, 0),
        header_of_format_3(first, SECRET ^ 1),
    ]
}

/// The log of the tests of a header torn at a sector boundary, with a
/// second batch whose one record is `payload`: 64 bytes of segment header,
/// 48 of batch header and 4 of length leave 395 bytes for a record that ends
/// the first batch at offset 511, so the second batch's header starts on the
/// last byte of the first sector.
fn across_a_boundary(disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    across_a_boundary_in(open, disk, clock, payload);
}

/// [`across_a_boundary`], in a log that `open` opens. The log is written
/// unpadded, as logs were before their batches were padded to the write
/// unit (D502), which is the layout these tests damage; such a log is
/// still read.
fn across_a_boundary_in(open: Open, disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    disk.set_write_unit(1);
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
    at_a_boundary_in(open, disk, clock, payload);
}

/// [`at_a_boundary`], in a log that `open` opens, written unpadded as in
/// [`across_a_boundary_in`].
fn at_a_boundary_in(open: Open, disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
    disk.set_write_unit(1);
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
    into_a_second_segment_in(open, disk, clock, payload);
}

/// [`into_a_second_segment`], in a log that `open` opens.
fn into_a_second_segment_in(open: Open, disk: &SimDisk, clock: &SimClock, payload: &[u8]) {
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

/// Checks that the log opens holding its first batch alone, a record of
/// `len` bytes of 7, and goes on from there.
fn assert_cut_off(open: Open, disk: &SimDisk, clock: &SimClock, len: usize, what: &str) {
    let mut wal = open(disk).unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert_eq!(wal.last(), Lsn(1), "{what}");
    assert_eq!(
        replay(&mut wal, Lsn(1)),
        vec![(Lsn(1), vec![7u8; len])],
        "{what}"
    );
    assert_eq!(
        append(&mut wal, clock, &[b"again".to_vec()]).unwrap(),
        Lsn(2),
        "{what}"
    );
    drop(wal);
    let wal = open(disk).unwrap_or_else(|e| panic!("{what}, opened again: {e:?}"));
    assert_eq!(wal.last(), Lsn(2), "{what}");
}

#[test]
fn a_record_that_holds_a_batch_header_sealed_without_the_secret_is_never_taken_for_a_batch() {
    for first in [1, 2, 3] {
        for (i, forged) in forgeries(first).iter().enumerate() {
            let what = format!("forgery {i} at {first}");
            // The last write torn in its header, at a sector boundary.
            let (disk, clock) = sim(7);
            across_a_boundary_in(open_with_secret, &disk, &clock, forged);
            zero(&disk, 511..512);
            assert_cut_off(open_with_secret, &disk, &clock, 395, &what);
            // The sector that holds its header lost, and the next one kept.
            let (disk, clock) = sim(7);
            at_a_boundary_in(open_with_secret, &disk, &clock, forged);
            zero(&disk, 512..1024);
            assert_cut_off(open_with_secret, &disk, &clock, 396, &what);
            // The same in the write that opens a segment.
            let (disk, clock) = sim(7);
            into_a_second_segment_in(open_with_secret, &disk, &clock, forged);
            zero_in(&disk, SECOND_SEGMENT, 0..512);
            assert_cut_off(open_with_secret, &disk, &clock, 3000, &what);
        }
    }
}

#[test]
fn a_record_that_holds_a_batch_header_sealed_with_the_secret_of_the_log_is_taken_for_a_batch() {
    // What the seal cannot do, and why the secret is kept from clients: a
    // header sealed with it is one of the log's, wherever it lies. A log
    // made without a secret is sealed with one that everyone knows, and so
    // is open to this from any client that can write a record's bytes.
    let logs: [(Open, u64); 2] = [(open, 0), (open_with_secret, SECRET)];
    for (open, secret) in logs {
        let forged = header_of_format_3(2, secret);
        let (disk, clock) = sim(7);
        across_a_boundary_in(open, &disk, &clock, &forged);
        zero(&disk, 511..512);
        assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));

        let (disk, clock) = sim(7);
        at_a_boundary_in(open, &disk, &clock, &forged);
        zero(&disk, 512..1024);
        assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));

        let (disk, clock) = sim(7);
        into_a_second_segment_in(open, &disk, &clock, &forged);
        zero_in(&disk, SECOND_SEGMENT, 0..512);
        assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
    }
}

/// A record of at least `len` bytes that is nothing but forged batch
/// headers, one after another, for positions from `next` on.
fn poison(rng: &mut Rng, next: u64, len: usize) -> Vec<u8> {
    let mut record = Vec::new();
    while record.len() < len {
        let mut all = forgeries(next + rng.below(3));
        all.push(header_of_format_3(next, rng.next_u64()));
        record.extend_from_slice(&all[rng.below(all.len() as u64) as usize]);
    }
    record
}

#[test]
fn a_crash_in_a_write_of_records_that_hold_batch_headers_leaves_a_log_that_opens() {
    let mut cut_off = 0;
    for seed in 0..600 {
        let (disk, clock) = sim(seed);
        let mut rng = Rng::new(seed ^ 0x0f02_9e2d);
        let mut wal = open_with_secret(&disk).unwrap();
        let mut model: Vec<Vec<u8>> = Vec::new();
        for _ in 0..rng.below(5) {
            let len = rng.range(100, 1500) as usize;
            let record = poison(&mut rng, model.len() as u64 + 1, len);
            append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
            model.push(record);
        }
        // The batch the crash comes in, which may open a segment.
        let len = rng.range(500, 3000) as usize;
        let doubt = poison(&mut rng, model.len() as u64 + 1, len);
        let mut records = Records::new();
        records.push(&doubt);
        wal.begin_append(&records).unwrap();
        let mut acknowledged = false;
        for _ in 0..rng.below(4) {
            if let Some(result) = wal.poll_append() {
                result.unwrap();
                acknowledged = true;
                break;
            }
            clock.advance(rng.below(40_000));
        }
        disk.crash();
        drop(wal);

        let mut wal = open_with_secret(&disk).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        if wal.last() == Lsn(model.len() as u64 + 1) {
            model.push(doubt);
        } else {
            assert!(!acknowledged, "seed {seed}: an acknowledged batch is gone");
            cut_off += 1;
        }
        assert_eq!(wal.last(), Lsn(model.len() as u64), "seed {seed}");
        let held = replay(&mut wal, Lsn(1));
        assert_eq!(held.len(), model.len(), "seed {seed}");
        for (lsn, record) in held {
            assert_eq!(record, model[lsn.0 as usize - 1], "seed {seed}: {lsn}");
        }
        assert_eq!(
            append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
            Lsn(model.len() as u64 + 1),
            "seed {seed}"
        );
        drop(wal);
        let wal = open_with_secret(&disk).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(wal.last(), Lsn(model.len() as u64 + 1), "seed {seed}");
    }
    assert!(
        cut_off > 50,
        "the crash must often cut the batch off: {cut_off} of 600"
    );
}
