//! A last segment that holds one batch, larger than a sector, and loses its
//! first sector.
//!
//! The segment's header and the start of its only batch are gone, and no
//! batch header is left in it to show that it was written: it reads as a
//! segment that was prepared and never written, or whose first write a crash
//! cut short. The form with three batches, where a later batch header is
//! left, is reported (`wal.rs`, the test of a lost first sector of the last
//! segment).
//!
//! Only a close in order leaves a durable mark of how far the log reached,
//! and the next write removes it. So the case is reported when the open
//! follows a close in order, and the bytes are left as they are. After a
//! crash, or any other stop without a close, nothing tells the segment from
//! one a crash left unwritten: it is taken for that, and its records are
//! gone. That is what these tests pin, the log's first segment included,
//! where the log then starts again with nothing in it.
//!
//! The same mark governs a last written segment whose file is lost with no
//! prepared segment left above it: reported after a close in order, and
//! unseen without one (ending the log at the segment before it, or starting
//! empty when the first segment is lost).

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 4096;

const SECRET: u64 = 0x7d2a_19c4_e830_5b61;

/// The size of a sector of the simulated disk.
const SECTOR: u64 = 512;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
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

/// A log whose last segment, `seq`, holds one batch of one record of 1,200
/// bytes, and nothing after it: the segment before it is full, or there is
/// none when `seq` is 1. Returns every record, and the log, still open.
fn one_batch_in_the_last_segment(
    disk: &SimDisk,
    clock: &SimClock,
    seq: u64,
) -> (Wal, Vec<Vec<u8>>) {
    let mut wal = open(disk).unwrap();
    let mut model = Vec::new();
    loop {
        let payload = vec![model.len() as u8 + 1; 1200];
        assert_eq!(
            append(&mut wal, clock, &payload),
            Lsn(model.len() as u64 + 1)
        );
        model.push(payload);
        if wal.segments() as u64 == seq {
            break;
        }
    }
    let file = disk.read_file("wal", &name(seq)).unwrap();
    // The batch header after the segment header, and no other.
    assert_eq!(&file[64..68], b"ZRB3");
    let data = file.iter().rposition(|b| *b != 0).unwrap() as u64;
    assert!(data > SECTOR, "the batch ends in the first sector");
    assert!(
        !file[SECTOR as usize..].windows(4).any(|w| w == b"ZRB3"),
        "segment {seq} holds another batch header"
    );
    // The segment after it is prepared.
    assert!(disk.dir("wal").exists(&name(seq + 1)).unwrap());
    (wal, model)
}

/// Writes zeros over the first sector of segment `seq`, as a lost sector
/// reads.
fn lose_first_sector(disk: &SimDisk, seq: u64) {
    let content = disk.read_file("wal", &name(seq)).unwrap();
    for at in 0..SECTOR {
        let byte = content[at as usize];
        if byte != 0 {
            assert!(disk.corrupt("wal", &name(seq), at, byte));
        }
    }
    let content = disk.read_file("wal", &name(seq)).unwrap();
    assert!(content[..SECTOR as usize].iter().all(|b| *b == 0));
}

/// Opens the log after a close in order and a lost first sector of its last
/// segment, `seq`, and checks that the open names the end it found and the
/// position the close left, and changes no segment.
fn reported_after_a_close(disk: &SimDisk, seq: u64, found: u64, closed: u64) {
    let before: Vec<Option<Vec<u8>>> = (1..=seq + 1)
        .map(|s| disk.read_file("wal", &name(s)))
        .collect();
    match open(disk) {
        Err(LogError::Corrupt { detail, .. }) => assert_eq!(
            detail,
            format!(
                "the log ends at position {found} and was closed in order at position {closed}"
            )
        ),
        Err(e) => panic!("{e:?}"),
        Ok(wal) => panic!("the log opened, ending at {:?}", wal.last()),
    }
    let after: Vec<Option<Vec<u8>>> = (1..=seq + 1)
        .map(|s| disk.read_file("wal", &name(s)))
        .collect();
    assert!(before == after, "a segment changed");
    // And so does every open after it.
    assert!(matches!(open(disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn a_later_segment_of_one_batch_that_lost_its_first_sector_after_a_close_in_order_is_reported() {
    let (disk, clock) = sim(1);
    let (mut wal, model) = one_batch_in_the_last_segment(&disk, &clock, 2);
    wal.close().unwrap();
    drop(wal);
    lose_first_sector(&disk, 2);
    let n = model.len() as u64;
    reported_after_a_close(&disk, 2, n - 1, n);
}

#[test]
fn the_first_segment_of_one_batch_that_lost_its_first_sector_after_a_close_in_order_is_reported() {
    let (disk, clock) = sim(2);
    let (mut wal, model) = one_batch_in_the_last_segment(&disk, &clock, 1);
    assert_eq!(model.len(), 1);
    wal.close().unwrap();
    drop(wal);
    lose_first_sector(&disk, 1);
    reported_after_a_close(&disk, 1, 0, 1);
}

#[test]
fn a_later_segment_of_one_batch_that_lost_its_first_sector_without_a_close_is_taken_for_unwritten()
{
    let (disk, clock) = sim(3);
    let (wal, mut model) = one_batch_in_the_last_segment(&disk, &clock, 2);
    drop(wal);
    disk.crash();
    lose_first_sector(&disk, 2);
    // The log ends with the segment before it, and the record of the lost
    // batch is gone with no report.
    let wal = open(&disk).unwrap();
    model.pop();
    assert_eq!(wal.last(), Lsn(model.len() as u64));
    assert_eq!(read_all(&wal), model);
    // The segment is what the open prepares after the last one: zeros.
    let file = disk.read_file("wal", &name(2)).unwrap();
    assert!(file.iter().all(|b| *b == 0));
}

#[test]
fn the_first_segment_of_one_batch_that_lost_its_first_sector_without_a_close_starts_the_log_again()
{
    let (disk, clock) = sim(4);
    let (wal, model) = one_batch_in_the_last_segment(&disk, &clock, 1);
    assert_eq!(model.len(), 1);
    drop(wal);
    disk.crash();
    lose_first_sector(&disk, 1);
    // No segment has a header: the log is taken for one that was made and
    // never written, and starts again with nothing in it.
    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn::ZERO));
    assert_eq!(append(&mut wal, &clock, b"again"), Lsn(1));
    assert_eq!(read_all(&wal), vec![b"again".to_vec()]);
}

/// Removes the last written segment `seq` and the prepared spare above it,
/// durably, leaving no prepared segment above the gap.
fn lose_last_and_spare(disk: &SimDisk, seq: u64) {
    let dir = disk.dir("wal");
    dir.remove(&name(seq + 1)).unwrap();
    dir.remove(&name(seq)).unwrap();
    dir.sync().unwrap();
    assert!(!dir.exists(&name(seq)).unwrap());
    assert!(!dir.exists(&name(seq + 1)).unwrap());
}

#[test]
fn a_later_last_segment_whose_file_is_lost_after_a_close_in_order_is_reported() {
    let (disk, clock) = sim(5);
    let (mut wal, model) = one_batch_in_the_last_segment(&disk, &clock, 2);
    wal.close().unwrap();
    drop(wal);
    lose_last_and_spare(&disk, 2);
    let n = model.len() as u64;
    reported_after_a_close(&disk, 2, n - 1, n);
}

#[test]
fn the_first_segment_whose_file_is_lost_after_a_close_in_order_is_reported() {
    let (disk, clock) = sim(6);
    let (mut wal, model) = one_batch_in_the_last_segment(&disk, &clock, 1);
    assert_eq!(model.len(), 1);
    wal.close().unwrap();
    drop(wal);
    lose_last_and_spare(&disk, 1);
    reported_after_a_close(&disk, 1, 0, 1);
}

#[test]
fn a_later_last_segment_whose_file_is_lost_without_a_close_ends_the_log_early() {
    let (disk, clock) = sim(7);
    let (wal, mut model) = one_batch_in_the_last_segment(&disk, &clock, 2);
    drop(wal);
    disk.crash();
    lose_last_and_spare(&disk, 2);
    // With neither a close record nor a prepared segment above the gap, the
    // log opens ending at the segment before the missing one with no report.
    let mut wal = open(&disk).unwrap();
    model.pop();
    let kept = model.len() as u64;
    assert_eq!(wal.last(), Lsn(kept));
    assert_eq!(read_all(&wal), model);
    assert_eq!(append(&mut wal, &clock, b"after"), Lsn(kept + 1));
    model.push(b"after".to_vec());
    assert_eq!(read_all(&wal), model);
}

#[test]
fn the_first_segment_whose_file_is_lost_without_a_close_starts_the_log_again() {
    let (disk, clock) = sim(8);
    let (wal, model) = one_batch_in_the_last_segment(&disk, &clock, 1);
    assert_eq!(model.len(), 1);
    drop(wal);
    disk.crash();
    lose_last_and_spare(&disk, 1);
    // With no segment files and no close record, the directory reads as a new
    // log and starts empty.
    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn::ZERO));
    assert_eq!(append(&mut wal, &clock, b"again"), Lsn(1));
    assert_eq!(read_all(&wal), vec![b"again".to_vec()]);
}
