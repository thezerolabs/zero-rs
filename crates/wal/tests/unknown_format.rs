//! A segment of a format this build does not read.
//!
//! A segment header says its format in the last byte of its magic. A header
//! that has the magic of a segment header, with a number no format of this
//! build goes by, under a checksum that holds, is one that a later build
//! wrote: the open names the format it found and the formats it reads, and
//! leaves the segment as it is. It does not take it for damage, nor for a
//! segment whose first write stopped inside its header.

use zr_base::crc32c;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SMALL: u64 = 4096;

const SECRET: u64 = 0x0f1e_2d3c_4b5a_6978;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SMALL,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// A log whose segment 1 holds two records, and whose segment 2 is
/// prepared.
fn two_records(disk: &SimDisk, clock: &SimClock) {
    let mut wal = open(disk).unwrap();
    let mut records = Records::new();
    records.push(b"one");
    records.push(b"two");
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            assert_eq!(result.unwrap(), Lsn(2));
            break;
        }
        clock.advance(25_000);
    }
    drop(wal);
    assert!(disk.dir("wal").exists(&name(2)).unwrap());
}

/// The header of segment 2 as a build that writes format `number` might
/// write it: the magic with that number, the segment's number, first
/// position and size where every format so far has them, `rest` in the
/// bytes after those, and the checksum where every format so far has it,
/// made to hold when `sound`.
fn newer_header(number: u8, rest: [u8; 28], sound: bool) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\0");
    b[7] = number;
    b[8..16].copy_from_slice(&2u64.to_le_bytes());
    b[16..24].copy_from_slice(&3u64.to_le_bytes());
    b[24..32].copy_from_slice(&SMALL.to_le_bytes());
    b[32..60].copy_from_slice(&rest);
    let crc = crc32c(&b[..60]) ^ u32::from(!sound);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// Writes `bytes` over the start of segment 2, durably.
fn write_segment_2(disk: &SimDisk, bytes: &[u8]) {
    let mut file = disk.dir("wal").open(&name(2)).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync().unwrap();
}

#[test]
fn a_segment_of_a_format_this_build_does_not_read_is_named_with_the_formats_it_reads() {
    for number in [4u8, 9, 255] {
        let (disk, clock) = sim(1);
        two_records(&disk, &clock);
        // The header, and after it what a batch of that format holds.
        let mut bytes = newer_header(number, [0x5a; 28], true);
        bytes.extend_from_slice(b"ZRB?");
        bytes.extend_from_slice(&[0xa5; 200]);
        write_segment_2(&disk, &bytes);
        let before = disk.read_file("wal", &name(2)).unwrap();
        match open(&disk) {
            Err(LogError::Corrupt { detail, .. }) => assert_eq!(
                detail,
                format!(
                    "segment 2 is of format {number}, and this build reads formats 1, 2, 3 and 5"
                )
            ),
            Err(e) => panic!("format {number}: {e:?}"),
            Ok(_) => panic!("format {number}: the log opened"),
        }
        // Nothing was changed.
        let file = disk.read_file("wal", &name(2)).unwrap();
        assert_eq!(&file[..bytes.len()], &bytes[..], "format {number}");
        assert_eq!(file.len() as u64, SMALL, "format {number}");
        assert!(file == before, "format {number}: the segment changed");
    }
}

#[test]
fn a_header_of_a_newer_format_with_nothing_after_it_is_not_taken_for_a_first_write_cut_short() {
    // A header whose checksum ends in a zero byte, with zeros after it, is
    // what a first write that stopped inside the header could leave, were
    // the format one this build reads and the checksum not to hold.
    let (disk, clock) = sim(2);
    two_records(&disk, &clock);
    let mut rest = [0u8; 28];
    let bytes = (0u32..)
        .find_map(|i| {
            rest[24..28].copy_from_slice(&i.to_le_bytes());
            let b = newer_header(4, rest, true);
            (b[63] == 0).then_some(b)
        })
        .unwrap();
    write_segment_2(&disk, &bytes);
    let before = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(before.len() as u64, SMALL);
    assert!(before[64..].iter().all(|b| *b == 0));
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert_eq!(
            detail,
            "segment 2 is of format 4, and this build reads formats 1, 2, 3 and 5"
        ),
        Err(e) => panic!("{e:?}"),
        Ok(wal) => panic!(
            "the log opened, ending at {:?}, and segment 2 is {}",
            wal.last(),
            if disk.dir("wal").exists(&name(2)).unwrap() {
                "still there"
            } else {
                "gone"
            }
        ),
    }
    // Nothing was changed, the zeros after the header included.
    let file = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(&file[..64], &bytes[..]);
    assert!(file == before, "the segment changed");
}

#[test]
fn a_header_of_a_newer_format_whose_checksum_fails_is_a_damaged_header() {
    let (disk, clock) = sim(3);
    two_records(&disk, &clock);
    let mut bytes = newer_header(4, [0x5a; 28], false);
    bytes.extend_from_slice(&[0xa5; 200]);
    write_segment_2(&disk, &bytes);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert_eq!(detail, "segment 2 has a damaged header")
        }
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("the log opened"),
    }
}
