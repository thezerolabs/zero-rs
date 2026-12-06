//! Logs of format 2, which the log wrote before format 3: built here byte by
//! byte as the crate documents them, then opened, read, appended to and
//! opened again. They are read as they are, and go on in format 3 from
//! their next batch.

use zr_base::chain::siphash24;
use zr_base::{Rng, batch_chain_hash, crc32c};
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{BatchInfo, LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 4096;

/// The secret the logs here are given when they are first opened by a
/// version that has one to give.
const SECRET: u64 = 0x1f3a_97c4_5ec2_e7d1;

const CLUSTER: u64 = 0x0c1a_57e4;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

/// Opens the log, handing it `secret` in case it has none.
fn open_with(disk: &SimDisk, secret: u64) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(secret),
    )
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    open_with(disk, SECRET)
}

fn batch(payloads: &[Vec<u8>]) -> Records {
    let mut records = Records::new();
    for p in payloads {
        records.push(p);
    }
    records
}

/// Appends in `view` and waits for the outcome, letting simulated time pass.
fn append_in(
    wal: &mut Wal,
    clock: &SimClock,
    view: u64,
    payloads: &[Vec<u8>],
) -> Result<Lsn, LogError> {
    wal.begin_append_in(view, &batch(payloads))?;
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

fn append(wal: &mut Wal, clock: &SimClock, payloads: &[Vec<u8>]) -> Result<Lsn, LogError> {
    append_in(wal, clock, 0, payloads)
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

/// The header of a segment of format 2: format version 2, and zeros where
/// format 3 keeps the log's secret.
fn old_header(seq: u64, first: u64, cluster: u64, chain: u64) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\x02");
    b[8..16].copy_from_slice(&seq.to_le_bytes());
    b[16..24].copy_from_slice(&first.to_le_bytes());
    b[24..32].copy_from_slice(&SEGMENT.to_le_bytes());
    b[32..40].copy_from_slice(&cluster.to_le_bytes());
    b[40..48].copy_from_slice(&chain.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// A batch of format 2 that holds `records` from `first` on, written in
/// `view` after the batch whose chain hash is `parent`: its header, under
/// the CRC-32C of its first 44 bytes, and its body. And its own chain hash.
fn old_batch(first: u64, view: u64, parent: u64, records: &[Vec<u8>]) -> (Vec<u8>, u64) {
    let body = body_of(records);
    let count = records.len() as u32;
    let body_crc = crc32c(&body);
    let mut b = vec![0u8; 48];
    b[0..4].copy_from_slice(b"ZRB2");
    b[4..8].copy_from_slice(&count.to_le_bytes());
    b[8..16].copy_from_slice(&first.to_le_bytes());
    b[16..24].copy_from_slice(&view.to_le_bytes());
    b[24..32].copy_from_slice(&parent.to_le_bytes());
    b[32..36].copy_from_slice(&(body.len() as u32).to_le_bytes());
    b[36..40].copy_from_slice(&body_crc.to_le_bytes());
    let crc = crc32c(&b[..44]);
    b[44..48].copy_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(&body);
    (b, batch_chain_hash(parent, view, first, count, body_crc))
}

/// A log of format 2 as the version before format 3 left it.
struct OldLog {
    /// Every record, in order.
    records: Vec<Vec<u8>>,
    /// The bytes of each segment, oldest first.
    segments: Vec<Vec<u8>>,
    /// Where the batch headers of each segment are.
    headers: Vec<Vec<usize>>,
    /// Where the data of each segment ends.
    ends: Vec<usize>,
    /// The chain hash of the last batch.
    chain: u64,
}

/// Writes a log of format 2 that belongs to `cluster`, with one segment for
/// each entry of `segments`, holding batches of the given numbers of
/// records, all written in `view`, and, if `spare`, the segment after them
/// prepared: full of zeros.
fn write_old_log(
    disk: &SimDisk,
    cluster: u64,
    view: u64,
    segments: &[&[usize]],
    spare: bool,
) -> OldLog {
    let mut log = OldLog {
        records: Vec::new(),
        segments: Vec::new(),
        headers: Vec::new(),
        ends: Vec::new(),
        chain: 0,
    };
    let mut next = 1u64;
    for (i, counts) in segments.iter().enumerate() {
        let seq = i as u64 + 1;
        let mut b = old_header(seq, next, cluster, log.chain);
        b.resize(SEGMENT as usize, 0);
        let mut at = 64;
        let mut headers = Vec::new();
        for count in counts.iter() {
            let records: Vec<Vec<u8>> = (next..next + *count as u64).map(record).collect();
            let (bytes, hash) = old_batch(next, view, log.chain, &records);
            assert!(
                at + bytes.len() <= SEGMENT as usize,
                "the batches fit in the segment"
            );
            b[at..at + bytes.len()].copy_from_slice(&bytes);
            headers.push(at);
            at += bytes.len();
            next += *count as u64;
            log.chain = hash;
            log.records.extend(records);
        }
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

/// Checks that the segments of format 2 are byte for byte as they were
/// written.
fn assert_untouched(disk: &SimDisk, old: &OldLog, what: &str) {
    for (i, bytes) in old.segments.iter().enumerate() {
        assert_eq!(
            disk.read_file("wal", &name(i as u64 + 1)).unwrap(),
            *bytes,
            "{what}: segment {}",
            i + 1
        );
    }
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

/// The seal of a batch header of format 3 under `secret`: the low 32 bits
/// of the SipHash-2-4 of its first 44 bytes, under the secret followed by
/// `ZRB3seal`.
fn seal(secret: u64, header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

/// The secret each segment of format 3 carries, oldest segment first.
fn secrets(disk: &SimDisk) -> Vec<u64> {
    let mut names = disk.dir("wal").list().unwrap();
    names.sort();
    names
        .iter()
        .filter(|n| n.ends_with(".seg"))
        .filter_map(|n| disk.read_file("wal", n))
        .filter(|b| b.len() >= 64 && b[..8] == *b"ZRWAL\0\0\x05")
        .map(|b| u64_at(&b, 48))
        .collect()
}

#[test]
fn a_log_of_format_2_is_read_as_it_is_and_goes_on_in_format_3() {
    let (disk, clock) = sim(1);
    let counts = [3u32, 1, 4, 2, 5];
    let old = write_old_log(&disk, CLUSTER, 5, &[&[3, 1, 4], &[2, 5]], true);
    let mut model = old.records.clone();
    assert_eq!(model.len(), 15);

    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn(15)));
    assert_eq!(wal.last_chain_hash(), old.chain);
    assert_eq!(replayed(&mut wal), model);
    assert_eq!(read_all(&wal).unwrap(), model);
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert_eq!(
        read.iter().map(|(_, _, p)| p.clone()).collect::<Vec<_>>(),
        model
    );
    let mut first = 1u64;
    let mut parent = 0u64;
    for count in counts {
        let (info, lsn, _) = &read[first as usize - 1];
        assert_eq!(*lsn, Lsn(first));
        let records = &model[first as usize - 1..(first as usize - 1) + count as usize];
        let hash = batch_chain_hash(parent, 5, first, count, crc32c(&body_of(records)));
        assert_eq!(
            *info,
            BatchInfo {
                first: Lsn(first),
                count,
                view: 5,
                parent_hash: Some(parent),
                chain_hash: Some(hash),
            }
        );
        first += count as u64;
        parent = hash;
    }
    assert_eq!(parent, old.chain);
    // Opening changed nothing in the segments: until the first append, a
    // version that knows no format 3 can open the log as before.
    assert_untouched(&disk, &old, "after the open");
    assert!(secrets(&disk).is_empty());

    // The first append starts a segment of format 3 after the last one,
    // which takes nothing more. It names the cluster and goes on from the
    // chain, and with it the log has its secret.
    let new = vec![b"first new".to_vec(), b"second new".to_vec()];
    assert_eq!(append_in(&mut wal, &clock, 6, &new).unwrap(), Lsn(17));
    model.extend(new.iter().cloned());
    let third = disk.read_file("wal", &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 8), 3, "the sequence number of segment 3");
    assert_eq!(u64_at(&third, 16), 16, "the first position of segment 3");
    assert_eq!(u64_at(&third, 24), SEGMENT);
    assert_eq!(u64_at(&third, 32), CLUSTER);
    assert_eq!(
        u64_at(&third, 40),
        old.chain,
        "the chain hash before segment 3"
    );
    assert_eq!(u64_at(&third, 48), SECRET);
    assert_eq!(&third[56..60], &[0u8; 4]);
    assert_eq!(u32_at(&third, 60), crc32c(&third[..60]));
    let header = &third[64..112];
    assert_eq!(&header[..4], b"ZRB3");
    assert_eq!(u64_at(header, 16), 6, "the view of the first new batch");
    assert_eq!(u64_at(header, 24), old.chain, "the chain hash it names");
    assert_eq!(u32_at(header, 44), seal(SECRET, header));
    assert_ne!(u32_at(header, 44), crc32c(&header[..44]));
    assert_untouched(&disk, &old, "after the first append");
    let hash = batch_chain_hash(old.chain, 6, 16, 2, crc32c(&body_of(&new)));
    assert_eq!(wal.last_chain_hash(), hash);
    let read = read_batches(&wal, Lsn(16)).unwrap();
    assert_eq!(
        read[0].0,
        BatchInfo {
            first: Lsn(16),
            count: 2,
            view: 6,
            parent_hash: Some(old.chain),
            chain_hash: Some(hash),
        }
    );

    // Enough more for segments of format 3 to follow one another.
    for i in 0..40 {
        let batch: Vec<Vec<u8>> = (0..3).map(|k| record(1000 + 3 * i + k)).collect();
        append_in(&mut wal, &clock, 6, &batch).unwrap();
        model.extend(batch);
    }
    assert!(wal.segments() >= 5, "{} segments", wal.segments());
    let chain = wal.last_chain_hash();
    drop(wal);

    // Another start hands the log another secret, and the log keeps the one
    // it has.
    let mut wal = open_with(&disk, SECRET ^ 0xffff).unwrap();
    assert_eq!(wal.last(), Lsn(model.len() as u64));
    assert_eq!(wal.last_chain_hash(), chain);
    assert_eq!(read_all(&wal).unwrap(), model);
    assert_eq!(replayed(&mut wal), model);
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert_eq!(read.len(), model.len());
    assert_eq!(read.last().unwrap().0.chain_hash, Some(chain));
    append_in(&mut wal, &clock, 6, &[b"last".to_vec()]).unwrap();
    model.push(b"last".to_vec());
    assert_untouched(&disk, &old, "at the end");

    // And after a crash.
    drop(wal);
    disk.crash();
    let wal = open_with(&disk, 7).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
    let secrets = secrets(&disk);
    assert!(secrets.len() >= 3, "{} segments of format 3", secrets.len());
    assert!(secrets.iter().all(|s| *s == SECRET));
}

#[test]
fn a_last_segment_of_format_2_that_holds_only_its_header_is_followed_from_the_same_position() {
    // A crash tore the first batch of a segment, and the next open cut the
    // batch off: the segment holds its header alone.
    let (disk, clock) = sim(2);
    let old = write_old_log(&disk, 0, 0, &[&[3, 2], &[]], true);
    let mut model = old.records.clone();
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(5));
    assert_eq!(wal.last_chain_hash(), old.chain);
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    model.push(b"new".to_vec());
    let third = disk.read_file("wal", &name(3)).unwrap();
    assert_eq!(&third[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&third, 16), 6);
    assert_eq!(u64_at(&old.segments[1], 16), 6);
    assert_eq!(u64_at(&third, 40), old.chain);
    assert_untouched(&disk, &old, "after the first append");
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
    drop(wal);
    let wal = open(&disk).unwrap();
    assert_eq!(wal.first(), Lsn(6));
    assert_eq!(read_all(&wal).unwrap(), model[5..]);
}

#[test]
fn a_segment_of_format_2_that_holds_batches_is_not_followed_from_the_same_position() {
    let (disk, clock) = sim(3);
    write_old_log(&disk, 0, 0, &[&[3, 2]], false);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"new".to_vec()]).unwrap();
    drop(wal);
    // Segment 2, of format 3, starts at position 6. Made to start at 1,
    // where segment 1 starts, with a checksum that passes, it no longer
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
fn a_log_of_format_2_has_its_secret_on_disk_before_its_first_batch_of_format_3() {
    let (disk, clock) = sim(4);
    let old = write_old_log(&disk, 0, 0, &[&[3, 2]], false);
    let mut wal = open(&disk).unwrap();
    // From here on a crash loses whatever was not synced.
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    wal.begin_append(&batch(&[b"new".to_vec()])).unwrap();
    let headed = |disk: &SimDisk| {
        disk.read_file("wal", &name(2))
            .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05")
    };
    while !headed(&disk) {
        assert!(
            wal.poll_append().is_none(),
            "a batch was acknowledged in a segment without a header"
        );
        clock.advance(1_000);
    }
    disk.crash();
    drop(wal);
    // The header was synced on its own, and the batch was not.
    let second = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(&second[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&second, 16), 6);
    assert_eq!(u64_at(&second, 40), old.chain);
    assert_eq!(u64_at(&second, 48), SECRET);
    assert_eq!(u32_at(&second, 60), crc32c(&second[..60]));
    assert!(second[64..].iter().all(|b| *b == 0));

    // The log goes on in that segment, under that secret, whatever the next
    // start hands it.
    disk.set_faults(Faults::default());
    let mut wal = open_with(&disk, 99).unwrap();
    assert_eq!(wal.last(), Lsn(5));
    assert_eq!(wal.segments(), 2);
    assert_eq!(
        append(&mut wal, &clock, &[b"new".to_vec()]).unwrap(),
        Lsn(6)
    );
    assert_eq!(wal.segments(), 2);
    let second = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(u64_at(&second, 48), SECRET);
    assert_eq!(u32_at(&second, 108), seal(SECRET, &second[64..112]));
    drop(wal);
    disk.crash();
    let wal = open_with(&disk, 100).unwrap();
    let mut model = old.records.clone();
    model.push(b"new".to_vec());
    assert_eq!(read_all(&wal).unwrap(), model);
    assert_untouched(&disk, &old, "at the end");
}

/// A record that is nothing but what would pass for batch headers without
/// the log's secret, for positions from `next` on: of format 2 under their
/// CRC-32C, and of format 3 sealed with the secret of a log made without
/// one.
fn poison(rng: &mut Rng, next: u64, len: usize) -> Vec<u8> {
    let mut record = Vec::new();
    while record.len() < len {
        let mut h = vec![0u8; 48];
        h[4..8].copy_from_slice(&1u32.to_le_bytes());
        h[8..16].copy_from_slice(&(next + rng.below(3)).to_le_bytes());
        let check = if rng.chance(1, 2) {
            h[0..4].copy_from_slice(b"ZRB2");
            crc32c(&h[..44])
        } else {
            h[0..4].copy_from_slice(b"ZRB3");
            seal(0, &h)
        };
        h[44..48].copy_from_slice(&check.to_le_bytes());
        record.extend_from_slice(&h);
    }
    record
}

#[test]
fn a_crash_while_a_log_of_format_2_goes_on_in_format_3_loses_nothing_acknowledged() {
    let mut went_on = 0;
    let mut cut_off = 0;
    for seed in 0..400 {
        let (disk, clock) = sim(seed);
        let mut rng = Rng::new(seed ^ 0x0002_7033);
        // The last segment holds batches, or only its header; the segment
        // after it was prepared, or was not.
        let segments: &[&[usize]] = if seed % 3 == 0 {
            &[&[3, 2], &[]]
        } else {
            &[&[3, 2], &[4, 1]]
        };
        let old = write_old_log(&disk, 0, 0, segments, seed % 2 == 0);
        let mut model = old.records.clone();
        let mut wal = open(&disk).unwrap();

        // The first batch of format 3, and the crash in it.
        let len = rng.range(200, 3000) as usize;
        let doubt = poison(&mut rng, model.len() as u64 + 1, len);
        wal.begin_append(&batch(std::slice::from_ref(&doubt)))
            .unwrap();
        let mut acknowledged = false;
        for _ in 0..rng.below(4) {
            if let Some(result) = wal.poll_append() {
                result.unwrap();
                acknowledged = true;
                break;
            }
            clock.advance(rng.below(60_000));
        }
        disk.crash();
        drop(wal);

        // The next start draws another secret to hand over.
        let mut wal =
            open_with(&disk, rng.next_u64()).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        if wal.last() == Lsn(model.len() as u64 + 1) {
            model.push(doubt);
            went_on += 1;
        } else {
            assert!(!acknowledged, "seed {seed}: an acknowledged batch is gone");
            cut_off += 1;
        }
        assert_eq!(wal.last(), Lsn(model.len() as u64), "seed {seed}");
        assert_eq!(read_all(&wal).unwrap(), model, "seed {seed}");
        assert_eq!(replayed(&mut wal), model, "seed {seed}");
        assert_untouched(&disk, &old, &format!("seed {seed}"));

        // It goes on, through another crash and another start.
        for _ in 0..3 {
            let len = rng.range(200, 1500) as usize;
            let record = poison(&mut rng, model.len() as u64 + 1, len);
            append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
            model.push(record);
        }
        disk.crash();
        drop(wal);
        let wal = open_with(&disk, rng.next_u64()).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(read_all(&wal).unwrap(), model, "seed {seed}");
        // The log has the first secret it was handed: the header that
        // carries it was durable before the first crash.
        let secrets = secrets(&disk);
        assert!(!secrets.is_empty(), "seed {seed}");
        assert!(secrets.iter().all(|s| *s == SECRET), "seed {seed}");
        assert_untouched(&disk, &old, &format!("seed {seed}"));
    }
    assert!(
        went_on > 40 && cut_off > 40,
        "the crash must fall both ways: {went_on} batches kept, {cut_off} cut off"
    );
}

#[test]
fn a_torn_last_batch_of_format_2_is_cut_off_by_the_rules_of_format_2() {
    let (disk, clock) = sim(5);
    let old = write_old_log(&disk, 0, 0, &[&[2, 3, 2]], false);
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

    // The next batch takes the position of the one cut off, in format 3.
    assert_eq!(
        append(&mut wal, &clock, &[b"new".to_vec()]).unwrap(),
        Lsn(6)
    );
    model.push(b"new".to_vec());
    let second = disk.read_file("wal", &name(2)).unwrap();
    assert_eq!(&second[..8], b"ZRWAL\0\0\x05");
    assert_eq!(u64_at(&second, 16), 6);
    drop(wal);
    disk.crash();
    let wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal).unwrap(), model);
}

#[test]
fn damage_to_a_batch_of_format_2_is_reported() {
    let segments: &[&[usize]] = &[&[2, 3, 1], &[2, 2]];
    let (disk, _) = sim(6);
    let old = write_old_log(&disk, 0, 0, segments, true);
    // Each byte of each batch header of the first segment, and the first
    // and last byte of each body.
    let mut places = Vec::new();
    for (i, at) in old.headers[0].iter().enumerate() {
        places.extend(*at..*at + 48);
        let body_end = old.headers[0].get(i + 1).copied().unwrap_or(old.ends[0]);
        places.push(at + 48);
        places.push(body_end - 1);
    }
    for at in places {
        let (disk, _) = sim(6);
        write_old_log(&disk, 0, 0, segments, true);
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
fn a_segment_of_format_2_after_one_of_format_3_is_reported() {
    let (disk, clock) = sim(7);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec(), b"b".to_vec()]).unwrap();
    let chain = wal.last_chain_hash();
    drop(wal);
    // Segment 2, as format 2 has it: it starts where segment 1 ends and
    // goes on from its chain, and so does its batch.
    let dir = disk.dir("wal");
    if dir.exists(&name(2)).unwrap() {
        dir.remove(&name(2)).unwrap();
    }
    let mut second = old_header(2, 3, 0, chain);
    second.resize(SEGMENT as usize, 0);
    let (bytes, _) = old_batch(3, 0, chain, &[b"c".to_vec()]);
    second[64..64 + bytes.len()].copy_from_slice(&bytes);
    put(&disk, &name(2), &second);
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => assert!(detail.contains("format 2"), "{detail}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a segment of format 2 after one of format 3 was taken"),
    }
}

#[test]
fn a_batch_of_format_2_in_a_segment_of_format_3_is_not_one_of_its_batches() {
    // What a record that holds a batch header of format 2 would be, were it
    // where a batch belongs: bytes that are no batch, since the segment's
    // batches are sealed with the log's secret. After the last batch, with
    // nothing but zeros after them, they are what a write cut short leaves.
    // The log is written unpadded, as logs were before their batches were
    // padded to the write unit (D502), so that its last batch ends inside
    // its segment's one unit; such a log is still read.
    let (disk, clock) = sim(8);
    disk.set_write_unit(1);
    let mut wal = open(&disk).unwrap();
    append(&mut wal, &clock, &[b"a".to_vec(), b"b".to_vec()]).unwrap();
    let chain = wal.last_chain_hash();
    drop(wal);
    let first = disk.read_file("wal", &name(1)).unwrap();
    let end = 64 + 48 + 4 + 1 + 4 + 1;
    assert!(first[end..].iter().all(|b| *b == 0));
    // One whose header ends in a byte that is not zero, so that the header
    // whole is not what a write that stopped inside it leaves.
    let (bytes, _) = (0u8..=255)
        .map(|i| old_batch(3, 0, chain, &[vec![b'c', i]]))
        .find(|(bytes, _)| bytes[47] != 0)
        .expect("a batch whose header ends in a byte that is not zero");
    // The header alone, as far as its last byte but one: a write that
    // stopped inside it.
    set(&disk, &name(1), end, &bytes[..47]);
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2));
    assert_eq!(replayed(&mut wal), vec![b"a".to_vec(), b"b".to_vec()]);
    drop(wal);
    // Whole, with its body, it is damage: no write of the log left it.
    set(&disk, &name(1), end, &bytes);
    match open(&disk) {
        Err(LogError::Corrupt { .. }) => {}
        Err(e) => panic!("{e}"),
        Ok(wal) => panic!(
            "a batch of format 2 was taken in a segment of format 3, up to {}",
            wal.last()
        ),
    }
}
