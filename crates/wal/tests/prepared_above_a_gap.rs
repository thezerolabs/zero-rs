//! A prepared segment above a missing one, as zero-rs 0.2 can leave it.
//!
//! zero-rs 0.2 prepares the segment after the next one before it writes the
//! first batch into the next. A crash in that write leaves both without a
//! record, and the next open of 0.2 removes them, the lower first, with no
//! sync between the two removals. Stopped between them, by a kill, a failed
//! removal or a power failure, it leaves the last written segment, no file
//! after it, and the prepared one above the gap, whole and blank.
//!
//! The files cannot tell that from a written segment whose file was lost
//! below the one prepared after it, and a log that ends early without a word
//! is the worse of the two errors. So the open refuses, names both
//! readings, and changes nothing. When the node last ran the earlier build
//! and was stopped while it opened the log, removing the prepared segment's
//! file is the step that recovers it: the log then opens with every record,
//! and the next append starts the missing segment afresh.

use std::collections::BTreeMap;

use zr_base::crc32c;
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 4096;

const SECRET: u64 = 0x9b05_688c_2b3e_6c1f;

const DIR: &str = "wal";

/// Records in each segment of format 1 below, each in a batch of its own:
/// together they fill the segment to its last byte.
const PER_SEGMENT: u64 = 4;

/// The length of each record: a batch header of 32 bytes, the record's
/// length in 4, and the record fill a quarter of what follows the segment
/// header.
const RECORD: usize = ((SEGMENT as usize - 64) / PER_SEGMENT as usize) - 32 - 4;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// The record at `lsn`, which tells its own position.
fn record(lsn: u64) -> Vec<u8> {
    let mut r = format!("record {lsn} ").into_bytes();
    r.resize(RECORD, lsn as u8);
    r
}

/// Appends one record in a batch of its own.
fn append(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Lsn {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            return result.unwrap();
        }
        clock.advance(25_000);
    }
}

/// Every record of the log, from its first.
fn read_all(wal: &Wal) -> Vec<Vec<u8>> {
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    let mut out = Vec::new();
    let mut at = wal.first();
    while at <= wal.last() {
        let next = reader
            .read(at, 3, &mut |_, payload| {
                out.push(payload.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(next > at, "nothing read at {at:?}");
        at = next;
    }
    out
}

/// A segment of format 1, as zero-rs 0.2 writes it, with sequence number
/// `seq`, whose first record is at `first`, holding only its header.
fn old_segment(seq: u64, first: u64) -> Vec<u8> {
    let mut b = vec![0u8; SEGMENT as usize];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    b[8..16].copy_from_slice(&seq.to_le_bytes());
    b[16..24].copy_from_slice(&first.to_le_bytes());
    b[24..32].copy_from_slice(&SEGMENT.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// A batch of format 1 that holds the one record `payload`, at `lsn`.
fn old_batch(lsn: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = (payload.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(payload);
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"ZRB1");
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..16].copy_from_slice(&lsn.to_le_bytes());
    b[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
    let crc = crc32c(&b[..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(&body);
    b
}

/// Makes segment `seq` hold `bytes`, durably.
fn put(disk: &SimDisk, seq: u64, bytes: &[u8]) {
    let dir = disk.dir(DIR);
    let mut file = dir.create(&name(seq)).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
}

/// Prepares segment `seq` as zero-rs 0.2 does, durably: a file of the
/// segment's size, of zeros.
fn prepare(disk: &SimDisk, seq: u64) {
    let dir = disk.dir(DIR);
    let mut file = dir.create(&name(seq)).unwrap();
    file.set_len(SEGMENT).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
}

/// Every file of the log's directory, with what it holds.
fn files(disk: &SimDisk) -> BTreeMap<String, Vec<u8>> {
    disk.dir(DIR)
        .list()
        .unwrap()
        .into_iter()
        .map(|n| {
            let bytes = disk.read_file(DIR, &n).unwrap();
            (n, bytes)
        })
        .collect()
}

#[test]
fn a_prepared_segment_left_above_one_an_earlier_build_removed_is_refused_with_both_readings_and_opens_once_it_is_removed()
 {
    let (disk, clock) = sim(1);
    // Segments 1 and 2 of format 1, written whole and full: the next batch
    // went into segment 3, prepared before segment 4 was. Segment 3 is
    // gone, and segment 4 is as its preparation left it.
    let mut model = Vec::new();
    for seq in 1..=2 {
        let first = model.len() as u64 + 1;
        let mut segment = old_segment(seq, first);
        let mut at = 64;
        for lsn in first..first + PER_SEGMENT {
            let payload = record(lsn);
            let batch = old_batch(lsn, &payload);
            segment[at..at + batch.len()].copy_from_slice(&batch);
            at += batch.len();
            model.push(payload);
        }
        assert_eq!(at as u64, SEGMENT, "segment {seq} is full");
        put(&disk, seq, &segment);
    }
    prepare(&disk, 4);
    let before = files(&disk);
    assert!(before[&name(4)].iter().all(|b| *b == 0));
    assert_eq!(before[&name(4)].len() as u64, SEGMENT);
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        [&name(1), &name(2), &name(4)]
    );

    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert_eq!(
            detail,
            "segment 3 is missing below segment 4, which is prepared and holds no record: \
             either a written segment was lost, or a build before this one was stopped while \
             it removed prepared segments"
        ),
        Err(e) => panic!("{e:?}"),
        Ok(wal) => panic!("the log opened, ending at {:?}", wal.last()),
    }
    assert!(files(&disk) == before, "the refusal changed the files");
    // And so does every open after it.
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));

    // The step that recovers it: the prepared segment's file goes.
    let dir = disk.dir(DIR);
    dir.remove(&name(4)).unwrap();
    dir.sync().unwrap();
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2 * PER_SEGMENT));
    assert_eq!(read_all(&wal), model);
    // The next append starts segment 3, of the format this build writes,
    // at the position after the last record.
    let next = b"next".to_vec();
    assert_eq!(append(&mut wal, &clock, &next), Lsn(2 * PER_SEGMENT + 1));
    model.push(next);
    let third = disk.read_file(DIR, &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 8), 3);
    assert_eq!(u64_at(&third, 16), 2 * PER_SEGMENT + 1);
    assert_eq!(read_all(&wal), model);
    drop(wal);
    disk.crash();
    let wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal), model);
}
