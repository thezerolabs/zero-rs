//! Logs that zero-rs 0.2 wrote, in format 1: built here byte by byte as the
//! crate documents them, then opened, read, appended to and opened again.

use zr_base::chain::siphash24;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{BatchInfo, Wal, WalConfig};

const SEGMENT: u64 = 4096;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
    )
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

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// A record that tells its own position, of a length that varies with it.
fn record(lsn: u64) -> Vec<u8> {
    let mut r = format!("record {lsn} ").into_bytes();
    r.resize(r.len() + (lsn as usize * 37) % 200, lsn as u8);
    r
}

fn body_of(records: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for r in records {
        body.extend_from_slice(&(r.len() as u32).to_le_bytes());
        body.extend_from_slice(r);
    }
    body
}

/// Writes a file into the log's directory and makes it durable.
fn put(disk: &SimDisk, file: &str, bytes: &[u8]) {
    let dir = disk.dir("wal");
    let mut f = dir.create(file).unwrap();
    f.write_at(0, bytes).unwrap();
    f.sync().unwrap();
    dir.sync().unwrap();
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

/// A log of format 1 as zero-rs 0.2 left it.
struct OldLog {
    /// Every record, in order.
    records: Vec<Vec<u8>>,
    /// The bytes of each segment, oldest first.
    segments: Vec<Vec<u8>>,
    /// Where the batch headers of each segment are.
    headers: Vec<Vec<usize>>,
    /// Where the data of each segment ends.
    ends: Vec<usize>,
}

/// Writes a log of format 1 with one segment for each entry of `segments`,
/// holding batches of the given numbers of records, and, if `spare`, the
/// segment after them prepared: full of zeros.
fn write_old_log(disk: &SimDisk, segments: &[&[usize]], spare: bool) -> OldLog {
    let mut log = OldLog {
        records: Vec::new(),
        segments: Vec::new(),
        headers: Vec::new(),
        ends: Vec::new(),
    };
    let mut next = 1u64;
    for (i, counts) in segments.iter().enumerate() {
        let seq = i as u64 + 1;
        let mut b = vec![0u8; SEGMENT as usize];
        b[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
        b[8..16].copy_from_slice(&seq.to_le_bytes());
        b[16..24].copy_from_slice(&next.to_le_bytes());
        b[24..32].copy_from_slice(&SEGMENT.to_le_bytes());
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        let mut at = 64;
        let mut headers = Vec::new();
        for count in counts.iter() {
            let records: Vec<Vec<u8>> = (next..next + *count as u64).map(record).collect();
            let body = body_of(&records);
            let h = &mut b[at..at + 32];
            h[0..4].copy_from_slice(b"ZRB1");
            h[4..8].copy_from_slice(&(*count as u32).to_le_bytes());
            h[8..16].copy_from_slice(&next.to_le_bytes());
            h[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
            h[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
            let crc = crc32c(&h[..28]);
            h[28..32].copy_from_slice(&crc.to_le_bytes());
            b[at + 32..at + 32 + body.len()].copy_from_slice(&body);
            headers.push(at);
            at += 32 + body.len();
            next += *count as u64;
            log.records.extend(records);
        }
        assert!(at <= SEGMENT as usize, "the batches fit in the segment");
        put(disk, &name(seq), &b);
        log.segments.push(b);
        log.headers.push(headers);
        log.ends.push(at);
    }
    if spare {
        put(
            disk,
            &name(segments.len() as u64 + 1),
            &vec![0u8; SEGMENT as usize],
        );
    }
    log
}

/// What zero-rs 0.2 left in the file `closed` after a close in order.
fn closed(seq: u64, tail: u64, last: u64, spare: u64) -> Vec<u8> {
    let mut b = b"ZRWALC\0\x01".to_vec();
    for x in [seq, tail, last, spare] {
        b.extend_from_slice(&x.to_le_bytes());
    }
    let crc = crc32c(&b);
    b.extend_from_slice(&crc.to_le_bytes());
    b
}

/// Every record from `from` on, through a reader, with the batch that holds
/// it.
fn read_batches(wal: &Wal, from: Lsn) -> Result<Vec<(BatchInfo, Lsn, Vec<u8>)>, LogError> {
    let mut reader = wal.wal_reader();
    let mut out = Vec::new();
    let mut at = from;
    while at <= wal.last() {
        let next = reader.read_batches(at, 4, &mut |info, lsn, payload| {
            out.push((*info, lsn, payload.to_vec()));
            Ok(())
        })?;
        assert!(next > at, "the reader moves on");
        at = next;
    }
    Ok(out)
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

fn replayed(wal: &mut Wal) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let first = wal.first();
    wal.replay(first, &mut |_, p| {
        out.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    out
}

/// The seal of a batch header of format 3 in a segment whose header is
/// `segment`: the low 32 bits of the SipHash-2-4 of the batch header's first
/// 44 bytes, under the secret the segment's header carries followed by
/// `ZRB3seal`.
fn seal(segment: &[u8], header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&segment[48..56]);
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

#[test]
fn a_log_that_zero_rs_0_2_wrote_is_read_as_it_is_and_goes_on_in_format_3() {
    let (disk, clock) = sim(1);
    let old = write_old_log(&disk, &[&[3, 1, 4, 2], &[5, 1, 2]], true);
    let mut model = old.records.clone();
    assert_eq!(model.len(), 18);

    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn(18)));
    assert_eq!(
        wal.last_chain_hash(),
        0,
        "batches of format 1 carry no chain"
    );
    assert_eq!(replayed(&mut wal), model);
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert_eq!(
        read.iter().map(|(_, _, p)| p.clone()).collect::<Vec<_>>(),
        model
    );
    let mut first = 1;
    for count in [3, 1, 4, 2, 5, 1, 2] {
        let (info, lsn, _) = &read[first as usize - 1];
        assert_eq!(*lsn, Lsn(first));
        assert_eq!(
            *info,
            BatchInfo {
                first: Lsn(first),
                count,
                view: 0,
                parent_hash: None,
                chain_hash: None,
            }
        );
        first += count as u64;
    }
    // Opening changed nothing in the segments: until the first append,
    // zero-rs 0.2 could open the log as before.
    for (i, bytes) in old.segments.iter().enumerate() {
        assert_eq!(
            disk.read_file("wal", &name(i as u64 + 1)).unwrap(),
            *bytes,
            "segment {}",
            i + 1
        );
    }

    // The first append starts a segment of format 3 after the last one,
    // which takes nothing more, and names no chain hash before it.
    let new = vec![b"first new".to_vec(), b"second new".to_vec()];
    assert_eq!(append(&mut wal, &clock, &new).unwrap(), Lsn(20));
    model.extend(new.iter().cloned());
    let third = disk.read_file("wal", &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 16), 19, "the first position of segment 3");
    assert_eq!(u64_at(&third, 40), 0, "the chain hash before segment 3");
    assert_eq!(&third[64..68], b"ZRB3");
    for (i, bytes) in old.segments.iter().enumerate() {
        assert_eq!(
            disk.read_file("wal", &name(i as u64 + 1)).unwrap(),
            *bytes,
            "segment {}",
            i + 1
        );
    }
    let hash = batch_chain_hash(0, 0, 19, 2, crc32c(&body_of(&new)));
    assert_eq!(wal.last_chain_hash(), hash);
    let read = read_batches(&wal, Lsn(19)).unwrap();
    assert_eq!(
        read[0].0,
        BatchInfo {
            first: Lsn(19),
            count: 2,
            view: 0,
            parent_hash: Some(0),
            chain_hash: Some(hash),
        }
    );

    // Enough more for segments of format 3 to follow one another.
    for i in 0..40 {
        let batch: Vec<Vec<u8>> = (0..3).map(|k| record(1000 + 3 * i + k)).collect();
        append(&mut wal, &clock, &batch).unwrap();
        model.extend(batch);
    }
    assert!(wal.segments() >= 5, "{} segments", wal.segments());
    drop(wal);

    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(model.len() as u64));
    assert_eq!(read_all(&wal).unwrap(), model);
    assert_eq!(replayed(&mut wal), model);
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert!(
        read[..18]
            .iter()
            .all(|(info, _, _)| info.chain_hash.is_none())
    );
    assert!(
        read[18..]
            .iter()
            .all(|(info, _, _)| info.chain_hash.is_some())
    );
    assert_eq!(
        read.last().unwrap().0.chain_hash,
        Some(wal.last_chain_hash())
    );

    // And after a crash.
    drop(wal);
    disk.crash();
    let wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
}

#[test]
fn a_last_segment_of_format_1_that_holds_only_its_header_is_followed_from_the_same_position() {
    // A crash tore the first batch of a segment of zero-rs 0.2, and its next
    // open cut the batch off: the segment holds its header alone.
    let (disk, clock) = sim(2);
    let old = write_old_log(&disk, &[&[3, 2], &[]], true);
    let mut model = old.records.clone();
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(5));
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    model.push(b"new".to_vec());
    let third = disk.read_file("wal", &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 16), 6);
    assert_eq!(u64_at(&old.segments[1], 16), 6);
    drop(wal);

    let mut wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
    append(&mut wal, &clock, &[b"newer".to_vec()]).unwrap();
    model.push(b"newer".to_vec());
    drop(wal);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);

    // Released up to the new segment, the empty one goes with the rest. Two
    // are left: each batch is padded to the end of its segment of 4 KiB, one
    // write unit, so the new segment holds the first new record and the one
    // after it the second.
    wal.release_before(Lsn(6)).unwrap();
    assert_eq!(wal.segments(), 2);
    assert!(!disk.dir("wal").exists(&name(2)).unwrap());
    assert!(disk.dir("wal").exists(&name(4)).unwrap());
    drop(wal);
    let wal = open(&disk).unwrap();
    assert_eq!(wal.first(), Lsn(6));
    assert_eq!(read_all(&wal).unwrap(), model[5..]);
}

#[test]
fn a_segment_of_format_1_that_holds_batches_is_not_followed_from_the_same_position() {
    let (disk, clock) = sim(3);
    write_old_log(&disk, &[&[3, 2]], false);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    drop(wal);
    // Segment 2, of format 3, starts at position 6. Made to start at 1,
    // where segment 1 starts, with checksums that pass, it no longer
    // continues the log.
    let second = disk.read_file("wal", &name(2)).unwrap();
    let mut header = second[..64].to_vec();
    header[16..24].copy_from_slice(&1u64.to_le_bytes());
    let crc = crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_le_bytes());
    set(&disk, &name(2), 0, &header);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn a_log_of_format_1_closed_in_order_opens_from_its_closed_file() {
    let (disk, clock) = sim(4);
    let old = write_old_log(&disk, &[&[2, 2], &[1, 3]], true);
    let mut model = old.records.clone();
    put(&disk, "closed", &closed(2, old.ends[1] as u64, 8, SEGMENT));

    let before = disk.stats_in("wal");
    let mut wal = open(&disk).unwrap();
    let after = disk.stats_in("wal");
    assert_eq!(
        (after.writes, after.syncs),
        (before.writes, before.syncs),
        "the open after a close in order wrote or synced a file"
    );
    assert!(disk.dir("wal").exists("closed").unwrap());
    assert_eq!(wal.last(), Lsn(8));

    // The segment prepared before the close takes the first batch of
    // format 3, and the record of the close is gone before it.
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    assert!(!disk.dir("wal").exists("closed").unwrap());
    model.push(b"new".to_vec());
    let third = disk.read_file("wal", &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 16), 9);
    wal.close().unwrap();
    drop(wal);

    let wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
}

#[test]
fn a_torn_last_batch_of_format_1_is_cut_off_by_the_rules_of_format_1() {
    let (disk, clock) = sim(5);
    let old = write_old_log(&disk, &[&[2, 3, 2]], false);
    // The last write stopped part of the way into its body.
    let end = old.ends[0];
    set(&disk, &name(1), end - 20, &[0u8; 20]);
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(5));
    let mut model = old.records[..5].to_vec();
    assert_eq!(read_all(&wal).unwrap(), model);
    // What was left of the batch is wiped.
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert!(first[old.headers[0][2]..].iter().all(|b| *b == 0));

    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    model.push(b"new".to_vec());
    drop(wal);
    disk.crash();
    let wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
}

#[test]
fn damage_to_a_batch_of_format_1_is_reported() {
    let segments: &[&[usize]] = &[&[2, 3, 1], &[2, 2]];
    let (disk, _) = sim(6);
    let old = write_old_log(&disk, segments, true);
    // Each byte of each batch header of the first segment, and the first
    // and last byte of each body.
    let mut places = Vec::new();
    for (i, at) in old.headers[0].iter().enumerate() {
        places.extend(*at..*at + 32);
        let body_end = old.headers[0].get(i + 1).copied().unwrap_or(old.ends[0]);
        places.push(at + 32);
        places.push(body_end - 1);
    }
    for at in places {
        let (disk, _) = sim(6);
        write_old_log(&disk, segments, true);
        assert!(disk.corrupt("wal", &name(1), at as u64, 1));
        let reported = match open(&disk) {
            Err(LogError::Corrupt { .. }) => true,
            Err(e) => panic!("byte {at}: {e}"),
            Ok(wal) => matches!(read_all(&wal), Err(LogError::Corrupt { .. })),
        };
        assert!(reported, "byte {at}");
    }
}

#[test]
fn a_segment_of_format_1_after_one_of_format_3_is_reported() {
    let (disk, clock) = sim(7);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec(), b"b".to_vec()]).unwrap();
    drop(wal);
    // Segment 2, as zero-rs 0.2 would write it.
    let dir = disk.dir("wal");
    if dir.exists(&name(2)).unwrap() {
        dir.remove(&name(2)).unwrap();
    }
    let old = {
        let (other, _) = sim(7);
        write_old_log(&other, &[&[1], &[2]], false)
    };
    let mut second = old.segments[1].clone();
    second[16..24].copy_from_slice(&3u64.to_le_bytes());
    let crc = crc32c(&second[..60]);
    second[60..64].copy_from_slice(&crc.to_le_bytes());
    // Its batch starts at position 3 too.
    let at = old.headers[1][0];
    second[at + 8..at + 16].copy_from_slice(&3u64.to_le_bytes());
    let crc = crc32c(&second[at..at + 28]);
    second[at + 28..at + 32].copy_from_slice(&crc.to_le_bytes());
    put(&disk, &name(2), &second);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert!(detail.contains("format 1"), "{detail}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a segment of format 1 after one of format 3 was taken"),
    }
}

#[test]
fn a_segment_of_format_3_that_names_a_chain_hash_for_one_of_format_1_is_reported() {
    let (disk, clock) = sim(8);
    write_old_log(&disk, &[&[2, 2]], false);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    drop(wal);
    // Segment 2 and its batch name the same chain hash before them, with a
    // checksum and a seal that pass: the segment agrees with itself.
    let second = disk.read_file("wal", &name(2)).unwrap();
    let mut header = second[..64].to_vec();
    header[40..48].copy_from_slice(&1u64.to_le_bytes());
    let crc = crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_le_bytes());
    set(&disk, &name(2), 0, &header);
    let mut batch = second[64..112].to_vec();
    batch[24..32].copy_from_slice(&1u64.to_le_bytes());
    let seal = seal(&header, &batch);
    batch[44..48].copy_from_slice(&seal.to_le_bytes());
    set(&disk, &name(2), 64, &batch);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert!(detail.contains("format 1"), "{detail}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a chain hash named for a segment of format 1 was taken"),
    }
}

/// A segment of format 1 with sequence number `seq` whose first record is
/// at `first`, holding only its header.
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

/// A batch of format 1 of `count` records from `first` on, with `body`,
/// whose header names `body_crc` as the body's checksum.
fn old_batch(first: u64, count: u32, body: &[u8], body_crc: u32) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"ZRB1");
    b[4..8].copy_from_slice(&count.to_le_bytes());
    b[8..16].copy_from_slice(&first.to_le_bytes());
    b[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&body_crc.to_le_bytes());
    let crc = crc32c(&b[..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(body);
    b
}

#[test]
fn no_record_takes_the_last_position_there_is() {
    // Found by fuzzing, from an input of 23 bytes: a segment that starts at
    // the last position there is and holds a batch that a crash cut short.
    // The log opened, took a batch at that position, and the next open
    // overflowed adding up the position after it. The input put a segment
    // holding only its header before that one, which is damage of its own
    // now (see the end).
    let (disk, clock) = sim(9);
    let mut second = old_segment(2, u64::MAX);
    let body = body_of(&[Vec::new()]);
    let torn = old_batch(0x0001_0200_0030_6e05, 1, &body, crc32c(&body) ^ 1);
    second[64..64 + torn.len()].copy_from_slice(&torn);
    put(&disk, &name(2), &second);

    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(u64::MAX - 1));
    match append(&mut wal, &clock, &[b"new".to_vec()]) {
        Err(LogError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}"),
        other => panic!("a record at the last position there is: {other:?}"),
    }
    // The refusal changes nothing, and stops nothing.
    assert_eq!(wal.last(), Lsn(u64::MAX - 1));
    assert_eq!(append(&mut wal, &clock, &[]).unwrap(), Lsn(u64::MAX - 1));
    drop(wal);
    disk.crash();
    let wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(u64::MAX - 1));
    drop(wal);

    // A batch at that position whose checksums pass is damage.
    let body = body_of(&[b"new".to_vec()]);
    set(
        &disk,
        &name(2),
        64,
        &old_batch(u64::MAX, 1, &body, crc32c(&body)),
    );
    match open(&disk) {
        Err(LogError::Corrupt { .. }) => {}
        Err(e) => panic!("{e}"),
        Ok(wal) => panic!(
            "a batch at the last position there is was taken, up to {}",
            wal.last()
        ),
    }

    // As the input had it, after a segment that starts at 1 and holds only
    // its header, the log does not open: that segment ends before the next
    // starts (D481).
    let (disk, _) = sim(9);
    put(&disk, &name(1), &old_segment(1, 1));
    put(&disk, &name(2), &second);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert!(detail.contains("segment 1"), "{detail}"),
        Err(e) => panic!("{e}"),
        Ok(wal) => panic!("a log with positions missing opened, up to {}", wal.last()),
    }
}

/// A segment of format 1 with sequence number `seq` whose first record is
/// at `first`, holding batches of the records given, each batch's records
/// from the position after the batch before.
fn old_segment_with(seq: u64, first: u64, batches: &[&[&[u8]]]) -> Vec<u8> {
    let mut b = old_segment(seq, first);
    let mut at = 64;
    let mut next = first;
    for records in batches {
        let records: Vec<Vec<u8>> = records.iter().map(|r| r.to_vec()).collect();
        let body = body_of(&records);
        let batch = old_batch(next, records.len() as u32, &body, crc32c(&body));
        b[at..at + batch.len()].copy_from_slice(&batch);
        at += batch.len();
        next += records.len() as u64;
    }
    b
}

#[test]
fn a_segment_before_the_last_that_runs_past_where_the_last_starts_is_reported() {
    // Found by fuzzing, from an input of 49 bytes: segment 2 holds records 1
    // to 3, and segment 3, the last, says it starts at 3 and holds nothing
    // but a batch that a crash cut short. The log opened ending at 2, and
    // its replay went on to 3, past the end.
    let (disk, _) = sim(10);
    let second = old_segment_with(2, 1, &[&[b"olol="], &[b"", b""]]);
    put(&disk, &name(2), &second);
    let mut third = old_segment(3, 3);
    let body = body_of(&[Vec::new(), b"o".to_vec()]);
    let torn = old_batch(3, 2, &body, crc32c(&body) ^ 1);
    third[64..64 + torn.len()].copy_from_slice(&torn);
    put(&disk, &name(3), &third);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert!(detail.contains("runs past position 3"), "{detail}")
        }
        Err(e) => panic!("{e}"),
        Ok(mut wal) => panic!(
            "segments that overlap were taken, up to {}, replaying {:?}",
            wal.last(),
            replayed(&mut wal)
        ),
    }

    // Segment 3 starting at 4 goes on from segment 2.
    set(&disk, &name(3), 0, &old_segment(3, 4));
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(3));
    assert_eq!(
        replayed(&mut wal),
        vec![b"olol=".to_vec(), Vec::new(), Vec::new()]
    );
}

#[test]
fn a_segment_that_runs_past_where_the_next_starts_is_reported_when_read_through() {
    // Segment 1 holds records 1 to 3 and segment 2 says it starts at 3, with
    // checksums that pass. The last two segments agree, so the log opens,
    // but no read goes on from segment 1 into segment 2.
    let (disk, _) = sim(11);
    put(
        &disk,
        &name(1),
        &old_segment_with(1, 1, &[&[b"one"], &[b"two", b"three"]]),
    );
    put(
        &disk,
        &name(2),
        &old_segment_with(2, 3, &[&[b"other three", b"four"]]),
    );
    put(&disk, &name(3), &old_segment_with(3, 5, &[&[b"five"]]));
    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn(5)));
    let first = wal.first();
    match wal.replay(first, &mut |_, _| Ok(())) {
        Err(LogError::Corrupt { lsn, detail }) => {
            assert_eq!(lsn, Lsn(3));
            assert!(
                detail.contains("segment 1 runs past position 3"),
                "{detail}"
            );
        }
        other => panic!("a replay through segments that overlap: {other:?}"),
    }
    assert!(matches!(read_all(&wal), Err(LogError::Corrupt { .. })));
    assert!(matches!(
        read_batches(&wal, Lsn(1)),
        Err(LogError::Corrupt { .. })
    ));
}

/// The position and the text of the damage `result` reports.
fn corrupt_at<T: std::fmt::Debug>(result: Result<T, LogError>) -> (Lsn, String) {
    match result {
        Err(LogError::Corrupt { lsn, detail }) => (lsn, detail),
        other => panic!("expected damage, got {other:?}"),
    }
}

#[test]
fn no_record_of_a_batch_that_runs_past_where_the_next_segment_starts_is_handed_out() {
    // Segment 1 holds records 1 to 3, the last two in one batch, and
    // segment 2 says it starts at 3: that batch runs past where the next
    // segment starts. Every read hands out record 1, and nothing of that
    // batch, not even record 2, which is below the overlap; then it stops
    // at 3, where segment 2 starts, with the error that names both.
    let (disk, _) = sim(12);
    put(
        &disk,
        &name(1),
        &old_segment_with(1, 1, &[&[b"one"], &[b"two", b"three"]]),
    );
    put(
        &disk,
        &name(2),
        &old_segment_with(2, 3, &[&[b"other three", b"four"]]),
    );
    put(&disk, &name(3), &old_segment_with(3, 5, &[&[b"five"]]));
    let mut wal = open(&disk).unwrap();
    let damage = (
        Lsn(3),
        "segment 1 runs past position 3, where segment 2 starts".to_string(),
    );
    let one = vec![(Lsn(1), b"one".to_vec())];

    let mut got = Vec::new();
    let replayed = wal.replay(Lsn(1), &mut |lsn, payload| {
        got.push((lsn, payload.to_vec()));
        Ok(())
    });
    assert_eq!(got, one);
    assert_eq!(corrupt_at(replayed), damage);

    // A reader given room for every record, and one read after another.
    let mut reader = wal.reader().unwrap();
    let mut got = Vec::new();
    let read = reader.read(Lsn(1), usize::MAX, &mut |lsn, payload| {
        got.push((lsn, payload.to_vec()));
        Ok(())
    });
    assert_eq!(got, one);
    assert_eq!(corrupt_at(read), damage);
    // From record 2, inside the batch, nothing is handed out.
    let mut got = Vec::new();
    let read = reader.read(Lsn(2), usize::MAX, &mut |lsn, payload| {
        got.push((lsn, payload.to_vec()));
        Ok(())
    });
    assert_eq!(got, Vec::new());
    assert_eq!(corrupt_at(read), damage);

    // One record at a time, with the batch each is in.
    let mut reader = wal.wal_reader();
    let mut got = Vec::new();
    let next = reader
        .read_batches(Lsn(1), 1, &mut |info, lsn, payload| {
            got.push((info.first, lsn, payload.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(next, Lsn(2));
    let read = reader.read_batches(next, 1, &mut |info, lsn, payload| {
        got.push((info.first, lsn, payload.to_vec()));
        Ok(())
    });
    assert_eq!(got, vec![(Lsn(1), Lsn(1), b"one".to_vec())]);
    assert_eq!(corrupt_at(read), damage);
}
