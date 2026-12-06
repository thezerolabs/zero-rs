//! A log on its own keeps its format while a replica's log gets another.
//!
//! A replica's segments carry format number 4 in their headers (DX15201).
//! The log on its own writes format 3 and knows formats 1 to 3, and nothing
//! of that may move: the bytes it writes are pinned here as they were
//! before format 4 existed, and so is what it makes of a segment whose
//! header says 4. They are pinned as a log writes them unpadded, as every
//! log did before its batches were padded to the write unit (D502), and as
//! it writes them padded.

use zr_base::crc32c;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SIZE: u64 = 4096;

const SECRET: u64 = 0x52c9_0e6b_5ec2_e7f4;

fn sim() -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(11, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SIZE,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn append(wal: &mut Wal, clock: &SimClock, payloads: &[&[u8]]) -> Lsn {
    let mut records = Records::new();
    for p in payloads {
        records.push(p);
    }
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            return result.unwrap();
        }
        clock.advance(25_000);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The first segment of a log of two batches, written unpadded, to the end
/// of its data: the segment header, then the batches one after the other.
const WRITTEN: &str = concat!(
    "5a5257414c000005010000000000000001000000000000000010000000000000",
    "00000000000000000000000000000000f4e7c25e6b0ec95200000000f1dae7af",
    "5a52423302000000010000000000000000000000000000000000000000000000",
    "0e00000061032bd100000000cd28fae9030000006f6e650300000074776f5a52",
    "42330100000003000000000000000000000000000000ec498292ccb5195d0900",
    "0000515b22c800000000f8a4c626050000007468726565",
);

/// The two segments of the same log padded to the simulated disk's write
/// unit, 4 KiB, to the end of their data. A segment of 4 KiB is one unit:
/// the first batch is padded to the end of the first segment, and the
/// second opens the second. Each batch header says the length of its
/// padding in the high half of its bytes 40..44, under its seal; nothing
/// else differs from [`WRITTEN`] but the header of the second segment.
const PADDED: [&str; 2] = [
    concat!(
        "5a5257414c000005010000000000000001000000000000000010000000000000",
        "00000000000000000000000000000000f4e7c25e6b0ec95200000000f1dae7af",
        "5a52423302000000010000000000000000000000000000000000000000000000",
        "0e00000061032bd10000820f4684b964030000006f6e650300000074776f",
    ),
    concat!(
        "5a5257414c000005020000000000000003000000000000000010000000000000",
        "0000000000000000ec498292ccb5195df4e7c25e6b0ec952000000005f564317",
        "5a5242330100000003000000000000000000000000000000ec498292ccb5195d",
        "09000000515b22c80000870fbb61e6b7050000007468726565",
    ),
];

#[test]
fn a_log_on_its_own_writes_the_bytes_it_wrote_before_a_replica_had_segments() {
    let (disk, clock) = sim();
    // Files that report a write unit of 1, to which the log pads nothing,
    // as it wrote every batch before its batches were padded to the write
    // unit (D502).
    disk.set_write_unit(1);
    let mut wal = open(&disk).unwrap();
    assert_eq!(append(&mut wal, &clock, &[b"one", b"two"]), Lsn(2));
    assert_eq!(append(&mut wal, &clock, &[b"three"]), Lsn(3));
    drop(wal);
    let file = disk.read_file("wal", "0000000001.seg").unwrap();
    assert_eq!(file.len() as u64, SIZE);
    let data = file.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    assert_eq!(hex(&file[..data]), WRITTEN);
}

#[test]
fn a_log_on_its_own_pads_its_batches_to_the_write_unit_and_writes_the_same_bytes_besides() {
    let (disk, clock) = sim();
    let mut wal = open(&disk).unwrap();
    assert_eq!(append(&mut wal, &clock, &[b"one", b"two"]), Lsn(2));
    assert_eq!(append(&mut wal, &clock, &[b"three"]), Lsn(3));
    drop(wal);
    for (i, pinned) in PADDED.iter().enumerate() {
        let name = format!("{:010}.seg", i + 1);
        let file = disk.read_file("wal", &name).unwrap();
        assert_eq!(file.len() as u64, SIZE, "{name}");
        let data = file.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        assert_eq!(hex(&file[..data]), *pinned, "{name}");
    }
}

/// The first 64 bytes of a segment as a replica's log starts one: the
/// layout of the header of format 3 with format number 4 and the size of a
/// unit in bytes 56..60.
fn header_of_format_4(cluster: u64) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[..8].copy_from_slice(b"ZRWAL\0\0\x04");
    h[8..16].copy_from_slice(&1u64.to_le_bytes());
    h[16..24].copy_from_slice(&1u64.to_le_bytes());
    h[24..32].copy_from_slice(&(4 * SIZE).to_le_bytes());
    h[32..40].copy_from_slice(&cluster.to_le_bytes());
    h[48..56].copy_from_slice(&SECRET.to_le_bytes());
    h[56..60].copy_from_slice(&4096u32.to_le_bytes());
    let crc = crc32c(&h[..60]);
    h[60..64].copy_from_slice(&crc.to_le_bytes());
    h
}

/// A header of format 4 whose last byte is zero, or is not.
fn header_ending_in_zero(zero: bool) -> [u8; 64] {
    (1..100_000u64)
        .map(header_of_format_4)
        .find(|h| (h[63] == 0) == zero)
        .expect("one header in 256 ends in a zero byte")
}

/// A directory that holds one segment of four units: `head` and, in the
/// unit after the header's, `after`.
fn disk_with_segment(head: &[u8; 64], after: &[u8]) -> SimDisk {
    let (disk, _) = sim();
    let dir = disk.dir("wal");
    let mut file = dir.create("0000000001.seg").unwrap();
    file.set_len(4 * SIZE).unwrap();
    file.write_at(0, head).unwrap();
    if !after.is_empty() {
        file.write_at(SIZE, after).unwrap();
    }
    file.sync().unwrap();
    dir.sync().unwrap();
    disk
}

fn refusal(disk: &SimDisk) -> String {
    match open(disk) {
        Ok(_) => "opened".to_string(),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn a_log_on_its_own_refuses_a_segment_of_a_replicas_format_that_holds_anything() {
    for zero in [false, true] {
        let disk = disk_with_segment(&header_ending_in_zero(zero), b"a unit of a replica's log");
        let said = refusal(&disk);
        assert!(
            said.contains("segment 1 is of format 4, and this build reads formats 1, 2, 3 and 5"),
            "last byte zero: {zero}: {said}"
        );
    }
}

#[test]
fn a_log_on_its_own_refuses_a_header_of_a_replicas_format_alone_whatever_it_ends_in() {
    let disk = disk_with_segment(&header_ending_in_zero(false), b"");
    let said = refusal(&disk);
    assert!(
        said.contains("segment 1 is of format 4, and this build reads formats 1, 2, 3 and 5"),
        "{said}"
    );
    // One header in 256 ends in a zero byte. With nothing after it, the log
    // refuses it as of a format it does not read, as it does the others,
    // and leaves it as it is: it does not take it for a first write that
    // stopped inside the header.
    let disk = disk_with_segment(&header_ending_in_zero(true), b"");
    let said = refusal(&disk);
    assert!(
        said.contains("segment 1 is of format 4, and this build reads formats 1, 2, 3 and 5"),
        "{said}"
    );
}

#[test]
fn a_pinned_segment_of_format_3_opens_and_appends_roll_into_format_5() {
    let (disk, clock) = sim();
    let hex_v3 = concat!(
        "5a5257414c000003010000000000000001000000000000000010000000000000",
        "00000000000000000000000000000000f4e7c25e6b0ec952000000006f1c1312",
        "5a52423302000000010000000000000000000000000000000000000000000000",
        "0e00000061032bd10000820f4684b964030000006f6e650300000074776f",
    );
    let mut bytes = vec![0u8; SIZE as usize];
    for (i, chunk) in hex_v3.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    let dir = disk.dir("wal");
    let mut file = dir.create("0000000001.seg").unwrap();
    file.write_at(0, &bytes).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();

    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2));
    let mut got = Vec::new();
    wal.replay(Lsn(1), &mut |_, p| {
        got.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(append(&mut wal, &clock, &[b"three"]), Lsn(3));
    assert_eq!(wal.segments(), 2);
    drop(wal);
    let second = disk.read_file("wal", "0000000002.seg").unwrap();
    assert_eq!(&second[..8], b"ZRWAL\0\0\x05");
    assert_eq!(second[56], 0);
}
