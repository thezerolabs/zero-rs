//! The chain: each batch names the chain hash of the batch before it, and a
//! batch that does not continue the chain is reported, however whole its
//! bytes are.
//!
//! The tests find batches in the segment files by the format the crate
//! documents, and damage them there.

use zr_base::chain::siphash24;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{BatchInfo, Wal, WalConfig};

/// Three units of the simulated disk's write unit, 4 KiB, to which each
/// batch is padded: three batches fill a segment.
const SEGMENT: u64 = 3 * 4096;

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

fn batch(payloads: &[Vec<u8>]) -> Records {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    r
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
    wal.begin_append(&batch(payloads))?;
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

/// Every record from `from` on, through a reader, with the batch that holds
/// it.
fn read_batches(wal: &Wal, from: Lsn) -> Result<Vec<(BatchInfo, Lsn, Vec<u8>)>, LogError> {
    let mut reader = wal.wal_reader();
    let mut out = Vec::new();
    let mut at = from;
    while at <= wal.last() {
        let next = reader.read_batches(at, 7, &mut |info, lsn, payload| {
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
        let next = reader.read(at, 5, &mut |_, payload| {
            out.push(payload.to_vec());
            Ok(())
        })?;
        assert!(next > at, "the reader moves on");
        at = next;
    }
    Ok(out)
}

/// The CRC-32C of the body of a batch of `records`.
fn body_crc(records: &[Vec<u8>]) -> u32 {
    let mut body = Vec::new();
    for r in records {
        body.extend_from_slice(&(r.len() as u32).to_le_bytes());
        body.extend_from_slice(r);
    }
    crc32c(&body)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// The segment files that have a header, oldest first.
fn segments(disk: &SimDisk) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir("wal")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .filter(|n| disk.read_file("wal", n).unwrap()[..8] == *b"ZRWAL\0\0\x05")
        .collect();
    names.sort();
    names
}

/// A batch header in a segment file.
#[derive(Clone, Debug)]
struct Header {
    file: String,
    at: usize,
}

/// Where each batch header of the log lies, oldest first.
fn headers(disk: &SimDisk) -> Vec<Header> {
    let mut found = Vec::new();
    for file in segments(disk) {
        let bytes = disk.read_file("wal", &file).unwrap();
        let mut at = 64;
        while at + 48 <= bytes.len() && bytes[at..at + 4] == *b"ZRB3" {
            found.push(Header {
                file: file.clone(),
                at,
            });
            // The header, the body and the padding, whose length is the
            // high half of bytes 40..44.
            at += 48 + u32_at(&bytes, at + 32) as usize + (u32_at(&bytes, at + 40) >> 16) as usize;
        }
    }
    found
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

/// The seal of a batch header of format 3 in `segment`: the low 32 bits of
/// the SipHash-2-4 of the header's first 44 bytes, under the secret the
/// segment's header carries followed by `ZRB3seal`.
fn seal(segment: &[u8], header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&segment[48..56]);
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

/// Rewrites a batch header with `change` made to it, and a seal that
/// passes.
fn rewrite_batch(disk: &SimDisk, h: &Header, change: impl FnOnce(&mut [u8])) {
    let bytes = disk.read_file("wal", &h.file).unwrap();
    let mut header = bytes[h.at..h.at + 48].to_vec();
    change(&mut header[..]);
    let seal = seal(&bytes, &header);
    header[44..48].copy_from_slice(&seal.to_le_bytes());
    set(disk, &h.file, h.at, &header);
}

/// Rewrites a segment header with `change` made to it, and a checksum that
/// passes.
fn rewrite_segment(disk: &SimDisk, file: &str, change: impl FnOnce(&mut [u8])) {
    let bytes = disk.read_file("wal", file).unwrap();
    let mut header = bytes[..64].to_vec();
    change(&mut header[..]);
    let crc = crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_le_bytes());
    set(disk, file, 0, &header);
}

fn xor_u64(b: &mut [u8], at: usize, mask: u64) {
    let value = u64_at(b, at) ^ mask;
    b[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// Gives segment `file` the anchor `anchor`, and each batch in it the chain
/// that goes on from there, all with checksums that pass: the segment agrees
/// with itself, and only its links to the segments around it show the
/// change.
fn rechain(disk: &SimDisk, file: &str, anchor: u64) {
    rewrite_segment(disk, file, |b| {
        b[40..48].copy_from_slice(&anchor.to_le_bytes())
    });
    let mut chain = anchor;
    for h in headers(disk).iter().filter(|h| h.file == file) {
        rewrite_batch(disk, h, |b| {
            b[24..32].copy_from_slice(&chain.to_le_bytes());
            chain = batch_chain_hash(
                chain,
                u64_at(b, 16),
                u64_at(b, 8),
                u32_at(b, 4),
                u32_at(b, 36),
            );
        });
    }
}

/// Records of 500 bytes, two to a batch: three batches fill a segment.
fn records_of(history: u8, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| vec![history.wrapping_mul(16).wrapping_add(i as u8); 500])
        .collect()
}

/// A log of four segments of three batches each, the batches written in
/// views 0, 0, 1, 1, 2, 2 and so on. `history` sets what the records hold,
/// and nothing else: logs of two histories lay their batches out alike.
fn build(disk: &SimDisk, clock: &SimClock, history: u8) -> Vec<Vec<u8>> {
    let records = records_of(history, 24);
    let mut wal = open(disk).unwrap();
    for (i, pair) in records.chunks(2).enumerate() {
        append_in(&mut wal, clock, i as u64 / 2, pair).unwrap();
    }
    assert_eq!(wal.segments(), 4);
    records
}

/// Whether opening the log, or reading it from its first record, reports
/// damage. Any other outcome is a failure of the test.
fn reported(disk: &SimDisk) -> bool {
    match open(disk) {
        Err(LogError::Corrupt { .. }) => true,
        Err(e) => panic!("the damage was reported as something else: {e}"),
        Ok(wal) => match read_all(&wal) {
            Err(LogError::Corrupt { .. }) => true,
            Err(e) => panic!("the damage was reported as something else: {e}"),
            Ok(_) => false,
        },
    }
}

/// Whether opening the log reports damage.
fn open_reports(disk: &SimDisk) -> bool {
    match open(disk) {
        Err(LogError::Corrupt { .. }) => true,
        Err(e) => panic!("the damage was reported as something else: {e}"),
        Ok(_) => false,
    }
}

#[test]
fn each_batch_names_the_chain_hash_of_the_one_before_and_a_reader_is_told_both() {
    let (disk, clock) = sim(1);
    let records = build(&disk, &clock, 1);
    let wal = open(&disk).unwrap();
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert_eq!(
        read.iter().map(|(_, _, p)| p.clone()).collect::<Vec<_>>(),
        records
    );
    let mut parent = 0;
    for (i, pair) in records.chunks(2).enumerate() {
        let first = Lsn(1 + 2 * i as u64);
        let (info, lsn, _) = &read[2 * i];
        assert_eq!(*lsn, first);
        let view = i as u64 / 2;
        let hash = batch_chain_hash(parent, view, first.0, 2, body_crc(pair));
        assert_eq!(
            *info,
            BatchInfo {
                first,
                count: 2,
                view,
                parent_hash: Some(parent),
                chain_hash: Some(hash),
            },
            "batch {i}"
        );
        assert_eq!(read[2 * i + 1].0, *info, "both records of batch {i}");
        parent = hash;
    }
    assert_eq!(wal.last_chain_hash(), parent);

    // The header of each segment after the first names the chain hash of
    // the last batch before it; the first names 0.
    for (i, file) in segments(&disk).iter().enumerate() {
        let bytes = disk.read_file("wal", file).unwrap();
        let expect = if i == 0 {
            0
        } else {
            read[6 * i - 1].0.chain_hash.unwrap()
        };
        assert_eq!(u64_at(&bytes, 40), expect, "{file}");
        assert_eq!(read[6 * i].0.parent_hash, Some(expect), "{file}");
    }
}

#[test]
fn a_log_on_its_own_writes_view_0_and_goes_on_from_its_last_chain_hash() {
    let (disk, clock) = sim(2);
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last_chain_hash(), 0, "an empty log");
    append(&mut wal, &clock, &[b"one".to_vec(), b"two".to_vec()]).unwrap();
    let after_one = wal.last_chain_hash();
    assert_eq!(
        after_one,
        batch_chain_hash(0, 0, 1, 2, body_crc(&[b"one".to_vec(), b"two".to_vec()]))
    );
    drop(wal);

    // Opened again, the log goes on from the chain hash of its last batch.
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last_chain_hash(), after_one);
    append(&mut wal, &clock, &[b"three".to_vec()]).unwrap();
    let read = read_batches(&wal, Lsn(1)).unwrap();
    assert!(read.iter().all(|(info, _, _)| info.view == 0));
    assert_eq!(read[2].0.parent_hash, Some(after_one));
    assert_eq!(read[2].0.chain_hash, Some(wal.last_chain_hash()));
}

#[test]
fn the_same_records_in_another_view_have_another_chain_hash() {
    let mut hashes = Vec::new();
    for view in [0, 1, 7, u64::MAX] {
        let (disk, clock) = sim(3);
        let mut wal = open(&disk).unwrap();
        append_in(&mut wal, &clock, view, &[b"same".to_vec()]).unwrap();
        let read = read_batches(&wal, Lsn(1)).unwrap();
        assert_eq!(read[0].0.view, view);
        hashes.push(wal.last_chain_hash());
    }
    hashes.sort_unstable();
    hashes.dedup();
    assert_eq!(hashes.len(), 4);
}

#[test]
fn any_bit_flipped_in_a_view_or_a_parent_hash_is_reported() {
    let (disk, clock) = sim(4);
    build(&disk, &clock, 1);
    let found = headers(&disk);
    assert_eq!(found.len(), 12);
    let last_file = segments(&disk).pop().unwrap();
    // Bytes 16..24 hold the view, 24..32 the parent hash.
    for (i, h) in found.iter().enumerate() {
        for byte in 16..32 {
            for bit in 0..8 {
                let (disk, clock) = sim(4);
                build(&disk, &clock, 1);
                assert!(disk.corrupt("wal", &h.file, (h.at + byte) as u64, 1 << bit));
                if h.file == last_file {
                    assert!(open_reports(&disk), "batch {i}, byte {byte}, bit {bit}");
                } else {
                    assert!(reported(&disk), "batch {i}, byte {byte}, bit {bit}");
                }
            }
        }
    }
}

#[test]
fn any_bit_flipped_in_the_chain_hash_a_segment_header_names_is_reported_by_the_open() {
    let (disk, clock) = sim(5);
    build(&disk, &clock, 1);
    for file in segments(&disk) {
        for byte in 40..48 {
            for bit in 0..8 {
                let (disk, clock) = sim(5);
                build(&disk, &clock, 1);
                assert!(disk.corrupt("wal", &file, byte, 1 << bit));
                assert!(open_reports(&disk), "{file}, byte {byte}, bit {bit}");
            }
        }
    }
}

#[test]
fn a_batch_rewritten_with_another_parent_hash_and_checksums_that_pass_is_reported() {
    let (disk, clock) = sim(6);
    build(&disk, &clock, 1);
    let found = headers(&disk);
    let last_file = segments(&disk).pop().unwrap();
    for (i, h) in found.iter().enumerate() {
        for mask in [1, 1 << 63, u64::MAX] {
            let (disk, clock) = sim(6);
            build(&disk, &clock, 1);
            rewrite_batch(&disk, h, |b| xor_u64(b, 24, mask));
            if h.file == last_file {
                assert!(open_reports(&disk), "batch {i}, mask {mask:#x}");
            } else {
                assert!(reported(&disk), "batch {i}, mask {mask:#x}");
            }
        }
    }
}

#[test]
fn a_batch_rewritten_in_another_view_with_checksums_that_pass_is_reported_by_the_batch_after_it() {
    let (disk, clock) = sim(7);
    build(&disk, &clock, 1);
    let found = headers(&disk);
    let (last, before) = found.split_last().unwrap();
    for (i, h) in before.iter().enumerate() {
        let (disk, clock) = sim(7);
        build(&disk, &clock, 1);
        rewrite_batch(&disk, h, |b| xor_u64(b, 16, 1));
        assert!(reported(&disk), "batch {i}");
    }

    // The last batch has none after it to name its chain hash, and a log on
    // its own keeps that hash nowhere else. Rewritten whole, with checksums
    // that pass, it cannot be told from what was written.
    let (disk, clock) = sim(7);
    let records = build(&disk, &clock, 1);
    rewrite_batch(&disk, last, |b| xor_u64(b, 16, 1));
    let wal = open(&disk).expect("nothing on the disk shows the change");
    assert_eq!(read_all(&wal).unwrap(), records);
    let read = read_batches(&wal, Lsn(23)).unwrap();
    assert_eq!(read[0].0.view, 5 ^ 1);
}

#[test]
fn a_segment_header_rewritten_with_another_anchor_and_a_checksum_that_passes_is_reported() {
    let (disk, clock) = sim(8);
    build(&disk, &clock, 1);
    let files = segments(&disk);
    for (i, file) in files.iter().enumerate() {
        let (disk, clock) = sim(8);
        build(&disk, &clock, 1);
        rewrite_segment(&disk, file, |b| xor_u64(b, 40, 1));
        if i == 0 || i + 2 >= files.len() {
            // The first segment may name no chain hash, and the last two
            // segments are read through when the log opens.
            assert!(open_reports(&disk), "{file}");
        } else {
            assert!(reported(&disk), "{file}");
        }
    }
}

#[test]
fn a_segment_chained_throughout_from_another_anchor_is_reported_at_its_boundaries() {
    let (disk, clock) = sim(9);
    build(&disk, &clock, 1);
    let files = segments(&disk);
    // The first segment has to name 0, which the test above covers.
    for (i, file) in files.iter().enumerate().skip(1) {
        let (disk, clock) = sim(9);
        build(&disk, &clock, 1);
        let anchor = u64_at(&disk.read_file("wal", file).unwrap(), 40);
        rechain(&disk, file, anchor ^ 1);
        // The segment's own chain holds: the walk from its anchor finds
        // nothing wrong in it.
        let read_alone = {
            let bytes = disk.read_file("wal", file).unwrap();
            let mut chain = u64_at(&bytes, 40);
            headers(&disk).iter().filter(|h| h.file == *file).all(|h| {
                let b = &bytes[h.at..h.at + 48];
                let ok = u64_at(b, 24) == chain;
                chain = batch_chain_hash(
                    chain,
                    u64_at(b, 16),
                    u64_at(b, 8),
                    u32_at(b, 4),
                    u32_at(b, 36),
                );
                ok
            })
        };
        assert!(read_alone, "{file}");
        if i + 2 >= files.len() {
            // The link into the last segment is checked by the open.
            assert!(open_reports(&disk), "{file}");
        } else {
            assert!(reported(&disk), "{file}");
        }
    }
}

#[test]
fn a_batch_swapped_in_from_another_history_is_reported() {
    // Two logs whose batches lie at the same places and hold different
    // records.
    let (ours, clock) = sim(10);
    build(&ours, &clock, 1);
    let (theirs, clock) = sim(10);
    build(&theirs, &clock, 2);
    let found = headers(&ours);
    let last_file = segments(&ours).pop().unwrap();
    for (i, h) in found.iter().enumerate() {
        let (disk, clock) = sim(10);
        build(&disk, &clock, 1);
        let other = theirs.read_file("wal", &h.file).unwrap();
        let len = 48 + u32_at(&other, h.at + 32) as usize;
        set(&disk, &h.file, h.at, &other[h.at..h.at + len]);
        if h.file == last_file {
            assert!(open_reports(&disk), "batch {i}");
        } else {
            assert!(reported(&disk), "batch {i}");
        }
    }
}

#[test]
fn a_segment_swapped_in_from_another_history_is_reported() {
    let (theirs, clock) = sim(11);
    build(&theirs, &clock, 2);
    let files = segments(&theirs);
    for (i, file) in files.iter().enumerate() {
        let (disk, clock) = sim(11);
        build(&disk, &clock, 1);
        let other = theirs.read_file("wal", file).unwrap();
        set(&disk, file, 0, &other);
        if i + 1 == files.len() {
            // The link from the segment before it is checked by the open.
            assert!(open_reports(&disk), "{file}");
        } else {
            assert!(reported(&disk), "{file}");
        }
    }
}

#[test]
fn a_log_whose_oldest_segments_were_released_opens_and_reads_from_its_anchor() {
    let (disk, clock) = sim(12);
    let records = build(&disk, &clock, 1);
    let mut wal = open(&disk).unwrap();
    let before = read_batches(&wal, Lsn(1)).unwrap();
    // The first two segments hold records 1 to 12.
    wal.release_before(Lsn(13)).unwrap();
    assert_eq!(wal.segments(), 2);
    assert_eq!(wal.first(), Lsn(13));
    drop(wal);

    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.first(), Lsn(13));
    let read = read_batches(&wal, Lsn(13)).unwrap();
    assert_eq!(read, before[12..]);
    // The oldest segment left anchors the chain: its first batch names the
    // chain hash of a batch that is gone.
    let anchor = before[11].0.chain_hash.unwrap();
    assert_ne!(anchor, 0);
    assert_eq!(read[0].0.parent_hash, Some(anchor));
    let oldest = &segments(&disk)[0];
    assert_eq!(u64_at(&disk.read_file("wal", oldest).unwrap(), 40), anchor);

    append(&mut wal, &clock, &[b"after".to_vec()]).unwrap();
    drop(wal);
    let wal = open(&disk).unwrap();
    let mut expect = records[12..].to_vec();
    expect.push(b"after".to_vec());
    assert_eq!(read_all(&wal).unwrap(), expect);

    // The anchor is checked like any other link.
    let (disk, clock) = sim(12);
    build(&disk, &clock, 1);
    let mut wal = open(&disk).unwrap();
    wal.release_before(Lsn(13)).unwrap();
    drop(wal);
    let oldest = segments(&disk)[0].clone();
    rewrite_segment(&disk, &oldest, |b| xor_u64(b, 40, 1));
    assert!(open_reports(&disk));
}

#[test]
fn a_reader_that_starts_at_a_later_segment_takes_its_anchor() {
    let (disk, clock) = sim(13);
    let records = build(&disk, &clock, 1);
    let wal = open(&disk).unwrap();
    let all = read_batches(&wal, Lsn(1)).unwrap();
    for from in [7, 8, 13, 19, 24] {
        let read = read_batches(&wal, Lsn(from)).unwrap();
        assert_eq!(read, all[from as usize - 1..], "from {from}");
    }
    assert_eq!(read_all(&wal).unwrap(), records);
}

#[test]
fn every_segment_names_the_same_cluster_and_a_new_one_names_it_too() {
    let (disk, clock) = sim(14);
    build(&disk, &clock, 1);
    let files = segments(&disk);
    for file in &files {
        let bytes = disk.read_file("wal", file).unwrap();
        assert_eq!(u64_at(&bytes, 32), 0, "{file}: a log on its own");
    }
    // One segment that names another cluster than the rest.
    for file in &files {
        let (other, clock) = sim(14);
        build(&other, &clock, 1);
        rewrite_segment(&other, file, |b| xor_u64(b, 32, 7));
        assert!(open_reports(&other), "{file}");
    }
    // All of them naming the same one: the log goes on in it.
    for file in &files {
        rewrite_segment(&disk, file, |b| xor_u64(b, 32, 7));
    }
    let mut wal = open(&disk).unwrap();
    for _ in 0..3 {
        append(&mut wal, &clock, &records_of(3, 2)).unwrap();
    }
    let newest = segments(&disk).pop().unwrap();
    assert!(!files.contains(&newest), "the appends started a segment");
    assert_eq!(u64_at(&disk.read_file("wal", &newest).unwrap(), 32), 7);
    drop(wal);
    assert_eq!(read_all(&open(&disk).unwrap()).unwrap().len(), 30);
}
