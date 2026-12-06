//! The segment size of a log that is opened with another than it was made
//! with.
//!
//! Each segment's header says how large it is, and the log fills the
//! segment it writes to that size. A batch that does not fit in what is
//! left of it opens a segment of the size the log is opened with, and the
//! largest batch the log takes is the one that fits in such a segment. A
//! segment that holds nothing but its header, of any format, is then
//! followed by one that starts at its position, and every open after takes
//! the two for the log they are.

use zr_base::crc32c;
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: three batches of 900 bytes fill one, each padded to a
/// write unit of the simulated disk, 4 KiB.
const SMALL: u64 = 3 * 4096;

const LARGE: u64 = 4 * SMALL;

const SECRET: u64 = 0x3c6e_f372_fe94_f82b;

/// The size of a segment header, and that of a batch header.
const SEG_HEADER: u64 = 64;
const FRAME_HEADER: u64 = 48;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk, size: u64) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: size,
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

/// Appends one record in a batch of its own.
fn append(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Result<Lsn, LogError> {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records)?;
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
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

/// A segment header of format `format` (1, 2, 3, or 5), as that format lays it
/// out, with the checksum that holds.
fn header(format: u8, seq: u64, first: u64, size: u64, chain: u64) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\0");
    b[7] = format;
    b[8..16].copy_from_slice(&seq.to_le_bytes());
    b[16..24].copy_from_slice(&first.to_le_bytes());
    b[24..32].copy_from_slice(&size.to_le_bytes());
    if format >= 2 {
        b[40..48].copy_from_slice(&chain.to_le_bytes());
    }
    if format >= 3 {
        b[48..56].copy_from_slice(&SECRET.to_le_bytes());
    }
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// Makes segment `seq` hold `header` and zeros after it to `size`,
/// durably.
fn put(disk: &SimDisk, seq: u64, header: &[u8], size: u64) {
    let dir = disk.dir("wal");
    let mut file = if dir.exists(&name(seq)).unwrap() {
        dir.open(&name(seq)).unwrap()
    } else {
        dir.create(&name(seq)).unwrap()
    };
    file.set_len(0).unwrap();
    file.set_len(size).unwrap();
    file.write_at(0, header).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
}

/// The largest record a batch of one can hold in a segment of `size`.
fn largest(size: u64) -> usize {
    (size - SEG_HEADER - FRAME_HEADER - 4) as usize
}

/// Opens the log with each size in turn, reads every record back, and
/// closes it in order, then opens it once more: a log whose segments are of
/// different sizes opens after a close in order too, each segment read by
/// its own header.
fn read_back_after_closes(disk: &SimDisk, model: &[Vec<u8>]) {
    for size in [SMALL, LARGE, SMALL] {
        let mut wal = open(disk, size).unwrap();
        assert_eq!(read_all(&wal), model, "opened with {size} after a close");
        wal.close().unwrap();
        drop(wal);
    }
    let mut wal = open(disk, LARGE).unwrap();
    assert_eq!(read_all(&wal), model, "opened with {LARGE} after a close");
    let mut replayed = Vec::new();
    let from = wal.first();
    wal.replay(from, &mut |_, payload| {
        replayed.push(payload.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(replayed, model);
}

/// Appends a record the segment that holds only its header, `seq`, cannot
/// hold, with the log opened with larger segments, and checks that it goes
/// whole into the next segment, which starts at the same position, and that
/// every open after that takes the log as it is.
fn followed_from_the_same_position(
    disk: &SimDisk,
    clock: &SimClock,
    seq: u64,
    mut model: Vec<Vec<u8>>,
) {
    let mut wal = open(disk, LARGE).unwrap();
    assert_eq!(wal.segments() as u64, seq);
    let first = wal.last().0 + 1;
    let big = vec![0x6d; largest(SMALL) + 1];
    assert_eq!(append(&mut wal, clock, &big).unwrap(), Lsn(first));
    model.push(big);
    assert_eq!(wal.segments() as u64, seq + 1);
    let next = disk.read_file("wal", &name(seq + 1)).unwrap();
    assert_eq!(&next[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&next, 16), first, "where segment {} starts", seq + 1);
    assert_eq!(u64_at(&next, 24), LARGE);
    assert_eq!(next.len() as u64, LARGE);
    model.push(b"after".to_vec());
    assert_eq!(append(&mut wal, clock, b"after").unwrap(), Lsn(first + 1));
    assert_eq!(read_all(&wal), model);
    drop(wal);
    for (size, crash) in [(LARGE, false), (SMALL, true), (LARGE, true)] {
        if crash {
            disk.crash();
        }
        let mut wal = open(disk, size).unwrap();
        assert_eq!(wal.last(), Lsn(first + 1), "opened with {size}");
        assert_eq!(read_all(&wal), model, "opened with {size}");
        let mut replayed = Vec::new();
        let from = wal.first();
        wal.replay(from, &mut |_, payload| {
            replayed.push(payload.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(replayed, model, "opened with {size}");
    }
    read_back_after_closes(disk, &model);
}

#[test]
fn a_segment_of_format_5_that_holds_only_its_header_is_followed_from_its_position_when_the_size_is_raised()
 {
    // The log's segment 1 holds records, and segment 2 holds its header and
    // nothing else, as the first write to it leaves it when the batch after
    // the header is lost.
    let (disk, clock) = sim(1);
    let mut wal = open(&disk, SMALL).unwrap();
    let mut model = Vec::new();
    for i in 0..3u8 {
        let payload = vec![i; 900];
        append(&mut wal, &clock, &payload).unwrap();
        model.push(payload);
    }
    assert_eq!(wal.segments(), 1);
    let chain = wal.last_chain_hash();
    drop(wal);
    put(&disk, 2, &header(5, 2, 4, SMALL, chain), SMALL);
    followed_from_the_same_position(&disk, &clock, 2, model);
}

#[test]
fn a_segment_of_an_earlier_format_that_holds_only_its_header_is_followed_from_its_position() {
    // A log that a build of format 1, 2, or 3 made and wrote nothing to. Its
    // first append starts a segment of format 5 whatever the sizes, as any
    // append after a last segment of an earlier format does (D294): here
    // the format makes the new segment, and the case of format 5 above
    // checks the one the size makes.
    for format in [1u8, 2, 3] {
        let (disk, clock) = sim(u64::from(format));
        put(&disk, 1, &header(format, 1, 1, SMALL, 0), SMALL);
        followed_from_the_same_position(&disk, &clock, 1, Vec::new());
    }
}

#[test]
fn the_largest_batch_is_the_one_a_segment_of_the_size_the_log_is_opened_with_holds() {
    // Made with large segments, opened with small ones: the batch that
    // fills a small segment is taken, and goes whole into a segment that
    // holds it; one byte more is refused, whatever room the large segment
    // has left.
    let (disk, clock) = sim(4);
    let mut wal = open(&disk, LARGE).unwrap();
    let mut model = vec![b"small".to_vec()];
    append(&mut wal, &clock, b"small").unwrap();
    drop(wal);
    let mut wal = open(&disk, SMALL).unwrap();
    assert_eq!(wal.max_batch(), largest(SMALL) + 4);
    let refused = append(&mut wal, &clock, &vec![1; largest(SMALL) + 1]);
    assert!(matches!(refused, Err(LogError::Io(_))), "{refused:?}");
    // Batches that fill a small segment, until one does not fit in what is
    // left of the large one and opens a small one.
    while wal.segments() == 1 {
        let payload = vec![model.len() as u8; largest(SMALL)];
        append(&mut wal, &clock, &payload).unwrap();
        model.push(payload);
    }
    assert_eq!(wal.segments(), 2);
    let second = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(u64_at(&second, 24), SMALL);
    assert_eq!(read_all(&wal), model);
    drop(wal);
    disk.crash();
    for size in [SMALL, LARGE] {
        let wal = open(&disk, size).unwrap();
        assert_eq!(read_all(&wal), model, "opened with {size}");
    }
    read_back_after_closes(&disk, &model);
}

#[test]
fn a_batch_of_the_largest_size_goes_whole_into_a_segment_of_the_raised_size() {
    // Made with small segments, of which the first holds records, then
    // opened with large ones: the largest batch is now the one a large
    // segment holds, and it opens one, whatever room the small one has left.
    let (disk, clock) = sim(5);
    let mut wal = open(&disk, SMALL).unwrap();
    let mut model = Vec::new();
    for i in 0..2u8 {
        let payload = vec![i; 900];
        append(&mut wal, &clock, &payload).unwrap();
        model.push(payload);
    }
    drop(wal);
    let mut wal = open(&disk, LARGE).unwrap();
    assert_eq!(wal.max_batch(), largest(LARGE) + 4);
    let refused = append(&mut wal, &clock, &vec![1; largest(LARGE) + 1]);
    assert!(matches!(refused, Err(LogError::Io(_))), "{refused:?}");
    let big = vec![0x3c; largest(LARGE)];
    assert_eq!(append(&mut wal, &clock, &big).unwrap(), Lsn(3));
    model.push(big);
    assert_eq!(wal.segments(), 2);
    let second = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(u64_at(&second, 16), 3, "where segment 2 starts");
    assert_eq!(u64_at(&second, 24), LARGE);
    // The large segment is full: the next batch opens another.
    assert_eq!(append(&mut wal, &clock, b"after").unwrap(), Lsn(4));
    model.push(b"after".to_vec());
    assert_eq!(wal.segments(), 3);
    assert_eq!(read_all(&wal), model);
    drop(wal);
    disk.crash();
    for size in [SMALL, LARGE] {
        let wal = open(&disk, size).unwrap();
        assert_eq!(read_all(&wal), model, "opened with {size}");
    }
    read_back_after_closes(&disk, &model);
}
