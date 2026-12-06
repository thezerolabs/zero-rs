//! The secret of a log: that it is on disk before any record is, that the
//! log keeps the one it was created with, that every batch header is sealed
//! with it, and that nothing shows it.

use zr_base::chain::siphash24;
use zr_base::crc32c;
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 4096;

/// The secret the logs here are created with.
const SECRET: u64 = 0x9d4e_21b7_5ec2_e703;

/// One that a later start hands over.
const OTHER: u64 = 0x3c58_f0a6_17d9_4b2e;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn config() -> WalConfig {
    WalConfig {
        segment_size: SEGMENT,
        ..WalConfig::default()
    }
}

/// Opens the log, handing it `secret` in case it has none.
fn open_with(disk: &SimDisk, secret: u64) -> Result<Wal, LogError> {
    Wal::open_with_secret(disk.dir("wal"), config(), LogSecret::new(secret))
}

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

/// Every record of the log, through [`LogReader::read`].
fn read_all(wal: &Wal) -> Result<Vec<Vec<u8>>, LogError> {
    let mut reader: Box<dyn LogReader> = wal.reader()?;
    let mut out = Vec::new();
    let mut at = wal.first();
    while at <= wal.last() {
        let next = reader.read(at, 3, &mut |_, payload| {
            out.push(payload.to_vec());
            Ok(())
        })?;
        assert!(next > at, "the reader moves on");
        at = next;
    }
    Ok(out)
}

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// A record that tells its own number, of a length that varies with it.
fn record(n: u64) -> Vec<u8> {
    let mut r = format!("record {n} ").into_bytes();
    r.resize(r.len() + (n as usize * 53) % 300, n as u8);
    r
}

/// The seal of a batch header of format 3 under `secret`: the low 32 bits
/// of the SipHash-2-4 of its first 44 bytes, under the secret followed by
/// `ZRB3seal`.
fn seal(secret: u64, header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

/// The segments that have a header, oldest first, as they read now.
fn segments(disk: &SimDisk) -> Vec<(String, Vec<u8>)> {
    let mut names = disk.dir("wal").list().unwrap();
    names.sort();
    names
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .filter_map(|n| disk.read_file("wal", &n).map(|b| (n, b)))
        .filter(|(_, b)| b.len() >= 64 && b[..7] == *b"ZRWAL\0\0")
        .collect()
}

/// Where the batch headers of a segment of format 3 are, on a disk whose
/// batches are not padded.
fn headers_in(segment: &[u8]) -> Vec<usize> {
    let mut at = 64;
    let mut out = Vec::new();
    while at + 48 <= segment.len() && segment[at..at + 4] == *b"ZRB3" {
        out.push(at);
        at += 48 + u32_at(segment, at + 32) as usize;
    }
    out
}

/// Checks that every segment is of format 3 and carries `secret`, that every
/// batch header is sealed under it, and that there are `batches` of them.
fn assert_sealed(disk: &SimDisk, secret: u64, batches: usize, what: &str) {
    let mut seen = 0;
    for (name, segment) in segments(disk) {
        assert_eq!(&segment[..8], b"ZRWAL\0\0\x05", "{what}: {name}");
        assert_eq!(u64_at(&segment, 48), secret, "{what}: {name}");
        assert_eq!(&segment[56..60], &[0u8; 4], "{what}: {name}");
        assert_eq!(
            u32_at(&segment, 60),
            crc32c(&segment[..60]),
            "{what}: {name}"
        );
        for at in headers_in(&segment) {
            let header = &segment[at..at + 48];
            assert_eq!(
                u32_at(header, 44),
                seal(secret, header),
                "{what}: {name}, the batch header at {at}"
            );
            seen += 1;
        }
    }
    assert_eq!(seen, batches, "{what}: batches found");
}

#[test]
fn a_new_log_has_its_secret_on_disk_before_any_record_is_written() {
    let (disk, clock) = sim(1);
    // A crash loses whatever was not synced.
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    let wal = open_with(&disk, SECRET).unwrap();
    assert_eq!(wal.last(), Lsn::ZERO);
    disk.crash();
    drop(wal);
    // The first segment has its header, and nothing else.
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert_eq!(first.len() as u64, SEGMENT);
    assert_eq!(&first[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&first, 8), 1, "its sequence number");
    assert_eq!(u64_at(&first, 16), 1, "its first position");
    assert_eq!(u64_at(&first, 24), SEGMENT);
    assert_eq!(u64_at(&first, 32), 0, "no cluster");
    assert_eq!(u64_at(&first, 40), 0, "no chain before it");
    assert_eq!(u64_at(&first, 48), SECRET);
    assert_eq!(&first[56..60], &[0u8; 4]);
    assert_eq!(u32_at(&first, 60), crc32c(&first[..60]));
    assert!(first[64..].iter().all(|b| *b == 0));

    // The log is there, empty, and has its secret: the next start's is not
    // taken. A batch that the crash loses changes nothing of that.
    let mut wal = open_with(&disk, OTHER).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn::ZERO));
    let mut records = Records::new();
    records.push(b"lost");
    wal.begin_append(&records).unwrap();
    assert!(wal.poll_append().is_none());
    disk.crash();
    drop(wal);
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert_eq!(u64_at(&first, 48), SECRET);
    assert!(first[64..].iter().all(|b| *b == 0));

    disk.set_faults(Faults::default());
    let mut wal = open_with(&disk, OTHER ^ 1).unwrap();
    assert_eq!(wal.last(), Lsn::ZERO);
    assert_eq!(
        append(&mut wal, &clock, &[b"kept".to_vec()]).unwrap(),
        Lsn(1)
    );
    assert_eq!(read_all(&wal).unwrap(), vec![b"kept".to_vec()]);
    assert_sealed(&disk, SECRET, 1, "after the first record");
}

#[test]
fn a_log_keeps_the_secret_it_was_created_with_whatever_a_later_open_is_given() {
    let (disk, clock) = sim(2);
    let mut model = Vec::new();
    let mut batches = 0;
    let mut wal = open_with(&disk, SECRET).unwrap();
    for start in 0..6u64 {
        for i in 0..12 {
            let batch = vec![record(100 * start + 2 * i), record(100 * start + 2 * i + 1)];
            append(&mut wal, &clock, &batch).unwrap();
            model.extend(batch);
            batches += 1;
        }
        assert_sealed(&disk, SECRET, batches, &format!("start {start}"));
        // Every other time the log is closed in order, and every other time
        // the machine stops under it.
        if start % 2 == 0 {
            wal.close().unwrap();
            drop(wal);
        } else {
            drop(wal);
            disk.crash();
        }
        // Each start hands over a secret of its own, as a runtime does that
        // draws one whenever it opens a log.
        wal = open_with(&disk, OTHER.wrapping_add(start)).unwrap();
        assert_eq!(wal.last(), Lsn(model.len() as u64), "start {start}");
        assert_eq!(read_all(&wal).unwrap(), model, "start {start}");
    }
    assert!(wal.segments() >= 4, "{} segments", wal.segments());
    assert_sealed(&disk, SECRET, batches, "at the end");

    // And when the segments that were there at first are gone.
    let last = wal.last();
    wal.release_before(last).unwrap();
    assert!(wal.segments() <= 2, "{} segments", wal.segments());
    append(&mut wal, &clock, &[record(7)]).unwrap();
    drop(wal);
    disk.crash();
    let mut wal = open_with(&disk, OTHER).unwrap();
    assert_eq!(wal.last(), Lsn(model.len() as u64 + 1));
    for i in 0..30 {
        append(&mut wal, &clock, &[record(i), record(i + 1)]).unwrap();
    }
    for (name, segment) in segments(&disk) {
        assert_eq!(u64_at(&segment, 48), SECRET, "{name}");
        for at in headers_in(&segment) {
            let header = &segment[at..at + 48];
            assert_eq!(u32_at(header, 44), seal(SECRET, header), "{name} at {at}");
        }
    }
}

#[test]
fn a_log_created_without_a_secret_is_sealed_with_the_public_one_and_stays_so() {
    let (disk, clock) = sim(3);
    let mut wal = Wal::open(disk.dir("wal"), config()).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec()]).unwrap();
    assert_sealed(&disk, 0, 1, "created without a secret");
    drop(wal);
    // It has one all the same, which anyone knows, and keeps it: handing it
    // a secret later gives it none.
    let mut wal = open_with(&disk, SECRET).unwrap();
    for i in 0..40 {
        append(&mut wal, &clock, &[record(i)]).unwrap();
    }
    assert!(wal.segments() >= 2, "{} segments", wal.segments());
    assert_sealed(&disk, 0, 41, "opened with a secret later");
    // And a log created with a secret is not sealed as that one is.
    let (disk, clock) = sim(3);
    let mut wal = open_with(&disk, SECRET).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec()]).unwrap();
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert_ne!(u32_at(&first, 64 + 44), seal(0, &first[64..112]));
    assert_ne!(u32_at(&first, 64 + 44), crc32c(&first[64..108]));
}

/// The same header with another secret in it, under a checksum that passes.
fn with_secret(header: &[u8], secret: u64) -> Vec<u8> {
    let mut b = header[..64].to_vec();
    b[48..56].copy_from_slice(&secret.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// Sets bytes of a segment file, on the medium as well as in the cache.
fn set(disk: &SimDisk, file: &str, at: usize, new: &[u8]) {
    let old = disk.read_file("wal", file).unwrap();
    for (i, byte) in new.iter().enumerate() {
        let mask = old[at + i] ^ byte;
        if mask != 0 {
            assert!(disk.corrupt("wal", file, (at + i) as u64, mask));
        }
    }
}

/// Every way a number can be written that a message might use.
fn spellings(n: u64) -> Vec<String> {
    vec![
        format!("{n}"),
        format!("{n:x}"),
        format!("{n:X}"),
        format!("{n:o}"),
        format!("{n:b}"),
        format!("{}", n as i64),
    ]
}

#[test]
fn a_segment_that_carries_another_secret_is_reported_and_the_report_shows_neither() {
    for damaged in 1..=3u64 {
        let (disk, clock) = sim(4);
        let mut wal = open_with(&disk, SECRET).unwrap();
        for i in 0..60 {
            append(&mut wal, &clock, &[record(i)]).unwrap();
        }
        assert!(wal.segments() >= 3, "{} segments", wal.segments());
        drop(wal);
        let segment = disk.read_file("wal", &name(damaged)).unwrap();
        set(&disk, &name(damaged), 0, &with_secret(&segment, OTHER));
        // Whatever the open is handed: the log's own, the other one, a third.
        for given in [SECRET, OTHER, 5] {
            let error = match open_with(&disk, given) {
                Err(e) => e,
                Ok(_) => panic!("segment {damaged} was taken with another secret"),
            };
            let LogError::Corrupt { detail, .. } = &error else {
                panic!("segment {damaged}: {error}");
            };
            let (other, carrier) = if damaged == 1 { (2, 1) } else { (damaged, 1) };
            assert_eq!(
                *detail,
                format!("segment {other} does not carry the secret that segment {carrier} carries"),
                "segment {damaged}"
            );
            let shown = format!("{error} {error:?}").to_lowercase();
            for secret in [SECRET, OTHER, SECRET ^ OTHER] {
                for spelling in spellings(secret) {
                    assert!(
                        !shown.contains(&spelling.to_lowercase()),
                        "the report shows a secret: {shown}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_secret_does_not_show_in_its_debug_form() {
    let shown = format!("{:?}", LogSecret::new(SECRET)).to_lowercase();
    assert_eq!(shown, "logsecret(..)");
    for spelling in spellings(SECRET) {
        assert!(!shown.contains(&spelling.to_lowercase()), "{shown}");
    }
    assert_eq!(
        format!("{:?}", LogSecret::PUBLIC),
        format!("{:?}", LogSecret::new(SECRET))
    );
}

#[test]
fn bytes_sealed_under_another_secret_where_a_batch_belongs_are_no_batch_of_the_log() {
    // The logs here are written unpadded, as logs were before their batches
    // were padded to the write unit (D502), so that two batches share the
    // first segment, of 4 KiB; such a log is still read.
    let (disk, clock) = sim(5);
    disk.set_write_unit(1);
    let mut wal = open_with(&disk, SECRET).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec(), b"b".to_vec()]).unwrap();
    append(&mut wal, &clock, &[b"c".to_vec()]).unwrap();
    drop(wal);
    let first = disk.read_file("wal", &name(1)).unwrap();
    let headers = headers_in(&first);
    assert_eq!(headers.len(), 2);
    let second = headers[1];
    let end = second + 48 + u32_at(&first, second + 32) as usize;
    assert!(first[end..].iter().all(|b| *b == 0));

    // The second batch, sealed again under each secret that is not the
    // log's: the public one, one that differs in a bit, another. It
    // continues the log in every field, and it is damage, as any other
    // change to a batch header is.
    for (i, secret) in [0, SECRET ^ 1, SECRET ^ (1 << 63), OTHER]
        .into_iter()
        .enumerate()
    {
        let (disk, clock) = sim(5);
        disk.set_write_unit(1);
        let mut wal = open_with(&disk, SECRET).unwrap();
        append(&mut wal, &clock, &[b"a".to_vec(), b"b".to_vec()]).unwrap();
        append(&mut wal, &clock, &[b"c".to_vec()]).unwrap();
        drop(wal);
        let forged = seal(secret, &first[second..second + 48]);
        assert_ne!(forged, u32_at(&first, second + 44), "case {i}");
        set(&disk, &name(1), second + 44, &forged.to_le_bytes());
        match open_with(&disk, secret) {
            Err(LogError::Corrupt { .. }) => {}
            Err(e) => panic!("case {i}: {e}"),
            Ok(wal) => panic!("case {i}: opened, up to {}", wal.last()),
        }
    }
}
