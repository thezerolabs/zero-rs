//! The header of a log's first segment is written and synced when the log is
//! created, before any record. So a segment that holds its header and nothing
//! else is how every log starts, and these are the things that follow from
//! it: such a segment is followed from the same position when the first
//! batch does not fit in it, and its header is durable once an open has
//! succeeded, whatever failed before.

use zr_base::chain::siphash24;
use zr_base::{Rng, crc32c};
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// The segment size the logs here are created with.
const SMALL: u64 = 4096;

/// The one a later start asks for.
const LARGE: u64 = 16384;

const SECRET: u64 = 0x52c9_0e6b_5ec2_e7f4;

const OTHER: u64 = 0x7a10_d3c5_88e1_2b96;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

/// Opens the log with segments of `size`, handing it `secret` in case it has
/// none.
fn open(disk: &SimDisk, secret: u64, size: u64) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: size,
            ..WalConfig::default()
        },
        LogSecret::new(secret),
    )
}

fn batch(payloads: &[Vec<u8>]) -> Records {
    let mut records = Records::new();
    for p in payloads {
        records.push(p);
    }
    records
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

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// The header of a segment of format 3 of a log on its own.
fn header(seq: u64, first: u64, size: u64, chain: u64, secret: u64) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\x05");
    b[8..16].copy_from_slice(&seq.to_le_bytes());
    b[16..24].copy_from_slice(&first.to_le_bytes());
    b[24..32].copy_from_slice(&size.to_le_bytes());
    b[40..48].copy_from_slice(&chain.to_le_bytes());
    b[48..56].copy_from_slice(&secret.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

/// The seal of a batch header of format 3 under `secret`.
fn seal(secret: u64, header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

/// The secret each segment that has a header carries, oldest segment first.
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
fn a_first_segment_that_holds_only_its_header_is_followed_from_the_same_position() {
    // A log is created with small segments and nothing is appended to it.
    // The next start asks for larger ones, and its first batch is one that
    // the first segment cannot hold.
    for closed in [false, true] {
        let (disk, clock) = sim(1);
        let mut wal = open(&disk, SECRET, SMALL).unwrap();
        if closed {
            wal.close().unwrap();
        }
        drop(wal);
        let mut wal = open(&disk, OTHER, LARGE).unwrap();
        assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn::ZERO));
        let mut model = vec![vec![7u8; 6000]];
        assert_eq!(append(&mut wal, &clock, &model).unwrap(), Lsn(1));
        assert_eq!(wal.segments(), 2);

        // The first segment is as it was: its header, and nothing else.
        let first = disk.read_file("wal", &name(1)).unwrap();
        assert_eq!(first.len() as u64, SMALL);
        assert_eq!(&first[..64], &header(1, 1, SMALL, 0, SECRET)[..]);
        assert!(first[64..].iter().all(|b| *b == 0));
        // The second starts at the same position, and the batch is in it.
        let second = disk.read_file("wal", &name(2)).unwrap();
        assert_eq!(second.len() as u64, LARGE);
        assert_eq!(&second[..64], &header(2, 1, LARGE, 0, SECRET)[..]);
        assert_eq!(&second[64..68], b"ZRB3");
        assert_eq!(u64_at(&second, 64 + 8), 1, "the batch's first position");
        assert_eq!(u32_at(&second, 64 + 44), seal(SECRET, &second[64..112]));
        assert_eq!(read_all(&wal).unwrap(), model);

        model.push(b"next".to_vec());
        assert_eq!(append(&mut wal, &clock, &model[1..]).unwrap(), Lsn(2));
        assert_eq!(wal.segments(), 2);
        let chain = wal.last_chain_hash();
        if closed {
            wal.close().unwrap();
        }
        drop(wal);

        // The next open takes the two segments as the log they are.
        let mut wal = open(&disk, OTHER, LARGE).unwrap();
        assert_eq!((wal.first(), wal.last()), (Lsn(1), Lsn(2)));
        assert_eq!(wal.last_chain_hash(), chain);
        assert_eq!(read_all(&wal).unwrap(), model);
        assert_eq!(replayed(&mut wal), model);
        drop(wal);
        disk.crash();
        let mut wal = open(&disk, OTHER, SMALL).unwrap();
        assert_eq!(read_all(&wal).unwrap(), model);

        // The empty segment can go: the one after it starts where it does.
        wal.release_before(Lsn(1)).unwrap();
        assert_eq!(wal.segments(), 1);
        assert_eq!(wal.first(), Lsn(1));
        model.push(b"last".to_vec());
        assert_eq!(append(&mut wal, &clock, &model[2..]).unwrap(), Lsn(3));
        drop(wal);
        disk.crash();
        let mut wal = open(&disk, OTHER, LARGE).unwrap();
        assert_eq!(wal.first(), Lsn(1));
        assert_eq!(replayed(&mut wal), model);
        assert!(secrets(&disk).iter().all(|s| *s == SECRET));
    }
}

#[test]
fn a_segment_that_holds_batches_is_not_followed_from_the_same_position() {
    let (disk, clock) = sim(2);
    let mut wal = open(&disk, SECRET, SMALL).unwrap();
    // Batches until the log has a second segment.
    let mut i = 0u8;
    while wal.segments() < 2 {
        append(&mut wal, &clock, &[vec![i; 500]]).unwrap();
        i += 1;
    }
    drop(wal);
    // Segment 2 starts where segment 1 ends. Made to start where segment 1
    // starts, under a checksum that passes, it does not continue the log.
    let second = disk.read_file("wal", &name(2)).unwrap();
    let was = u64_at(&second, 16);
    assert!(was > 1);
    let mut lie = second[..64].to_vec();
    lie[16..24].copy_from_slice(&1u64.to_le_bytes());
    let crc = crc32c(&lie[..60]);
    lie[60..64].copy_from_slice(&crc.to_le_bytes());
    for (i, byte) in lie.iter().enumerate() {
        let mask = second[i] ^ byte;
        if mask != 0 {
            assert!(disk.corrupt("wal", &name(2), i as u64, mask));
        }
    }
    match open(&disk, SECRET, SMALL) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert_eq!(detail, "segment 2 does not continue segment 1")
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a segment was taken that starts where the one before it starts"),
    }
}

/// Leaves the first segment as an open leaves it that stopped at the sync of
/// the header: prepared, which is durable, and the header written.
fn leave_unsynced(disk: &SimDisk) {
    let dir = disk.dir("wal");
    let mut file = dir.create(&name(1)).unwrap();
    file.write_at(0, &vec![0u8; SMALL as usize]).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
    file.write_at(0, &header(1, 1, SMALL, 0, SECRET)).unwrap();
}

#[test]
fn a_header_that_was_written_and_never_synced_is_synced_by_the_open_that_finds_it() {
    // A crash loses whatever was not synced.
    let lossy = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    // Left alone, the header goes with a crash.
    let (disk, _) = sim(3);
    disk.set_faults(lossy.clone());
    leave_unsynced(&disk);
    assert_eq!(
        disk.read_file("wal", &name(1)).unwrap()[..8],
        *b"ZRWAL\0\0\x05"
    );
    disk.crash();
    assert!(
        disk.read_file("wal", &name(1))
            .unwrap()
            .iter()
            .all(|b| *b == 0)
    );

    // Found by an open, it is written again and synced before the open
    // returns, since a sync alone might not write it.
    let (disk, clock) = sim(3);
    disk.set_faults(lossy);
    leave_unsynced(&disk);
    let wal = open(&disk, OTHER, SMALL).unwrap();
    assert_eq!(wal.last(), Lsn::ZERO);
    disk.crash();
    drop(wal);
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert_eq!(&first[..64], &header(1, 1, SMALL, 0, SECRET)[..]);
    assert!(first[64..].iter().all(|b| *b == 0));
    let mut wal = open(&disk, OTHER, SMALL).unwrap();
    assert_eq!(
        append(&mut wal, &clock, &[b"first".to_vec()]).unwrap(),
        Lsn(1)
    );
    let first = disk.read_file("wal", &name(1)).unwrap();
    assert_eq!(u32_at(&first, 64 + 44), seal(SECRET, &first[64..112]));
}

#[test]
fn a_log_whose_creation_met_failed_syncs_has_its_header_on_disk_once_an_open_succeeds() {
    let mut failed = 0;
    let mut crashed = 0;
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let mut rng = Rng::new(seed ^ 0x4ead_f125);
        // One sync in three fails, and a crash loses whatever was not
        // synced.
        disk.set_faults(Faults {
            sync_fail: (1, 3),
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        let mut given = Vec::new();
        let wal = loop {
            assert!(given.len() < 200, "seed {seed}: the log never opens");
            let secret = rng.next_u64();
            given.push(secret);
            match open(&disk, secret, SMALL) {
                Ok(wal) => break wal,
                // The start failed. The next one is of the same machine, or
                // of the machine after it stopped.
                Err(LogError::Io(_)) => {
                    failed += 1;
                    if rng.chance(1, 4) {
                        disk.crash();
                        crashed += 1;
                    }
                }
                Err(e) => panic!("seed {seed}: {e}"),
            }
        };
        assert_eq!(wal.last(), Lsn::ZERO, "seed {seed}");
        disk.crash();
        drop(wal);
        disk.set_faults(Faults::default());

        // The log is there, with the secret one of the starts handed it.
        let first = disk
            .read_file("wal", &name(1))
            .unwrap_or_else(|| panic!("seed {seed}: the first segment is gone"));
        let secret = u64_at(&first, 48);
        assert!(given.contains(&secret), "seed {seed}");
        assert_eq!(
            &first[..64],
            &header(1, 1, SMALL, 0, secret)[..],
            "seed {seed}"
        );
        assert!(first[64..].iter().all(|b| *b == 0), "seed {seed}");
        let mut wal =
            open(&disk, rng.next_u64(), SMALL).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(wal.last(), Lsn::ZERO, "seed {seed}");
        assert_eq!(
            append(&mut wal, &clock, &[b"first".to_vec()]).unwrap(),
            Lsn(1),
            "seed {seed}"
        );
        drop(wal);
        disk.crash();
        let mut wal =
            open(&disk, rng.next_u64(), SMALL).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(replayed(&mut wal), vec![b"first".to_vec()], "seed {seed}");
        assert_eq!(secrets(&disk), vec![secret], "seed {seed}");
    }
    assert!(
        failed > 100 && crashed > 20,
        "{failed} starts failed, {crashed} of them before a crash"
    );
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
fn a_crash_in_a_batch_that_the_first_segment_cannot_hold_loses_nothing_acknowledged() {
    let mut from_the_start = 0;
    let mut went_on = 0;
    let mut cut_off = 0;
    for seed in 0..400 {
        let (disk, clock) = sim(seed);
        let mut rng = Rng::new(seed ^ 0x0051_2e0f);
        let secret = rng.next_u64();
        let mut model: Vec<Vec<u8>> = Vec::new();

        // Created with small segments. Most of the time nothing is appended
        // before the machine stops, in order or not.
        let mut wal = open(&disk, secret, SMALL).unwrap();
        if rng.chance(1, 4) {
            for _ in 0..rng.range(1, 3) {
                let len = rng.range(1, 600) as usize;
                let record = poison(&mut rng, model.len() as u64 + 1, len);
                append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
                model.push(record);
            }
        } else {
            from_the_start += 1;
        }
        if rng.chance(1, 2) {
            wal.close().unwrap();
        }
        drop(wal);
        if rng.chance(1, 2) {
            disk.crash();
        }

        // The next start asks for larger segments, and its first batch is
        // one that a small segment cannot hold. The crash is in it.
        let mut wal =
            open(&disk, rng.next_u64(), LARGE).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(wal.last(), Lsn(model.len() as u64), "seed {seed}");
        let len = (SMALL + rng.below(6000)) as usize;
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

        let mut wal =
            open(&disk, rng.next_u64(), LARGE).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        if wal.last() == Lsn(model.len() as u64 + 1) {
            model.push(doubt);
            went_on += 1;
        } else {
            assert!(!acknowledged, "seed {seed}: an acknowledged batch is gone");
            cut_off += 1;
        }
        assert_eq!(wal.last(), Lsn(model.len() as u64), "seed {seed}");
        assert_eq!(wal.first(), Lsn(1), "seed {seed}");
        assert_eq!(read_all(&wal).unwrap(), model, "seed {seed}");
        assert_eq!(replayed(&mut wal), model, "seed {seed}");

        // It goes on, with batches of both kinds, through another crash and
        // a start that asks for small segments again.
        for _ in 0..3 {
            let len = if rng.chance(1, 2) {
                (SMALL + rng.below(6000)) as usize
            } else {
                rng.range(1, 900) as usize
            };
            let record = poison(&mut rng, model.len() as u64 + 1, len);
            append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
            model.push(record);
        }
        drop(wal);
        disk.crash();
        let mut wal =
            open(&disk, rng.next_u64(), SMALL).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_eq!(read_all(&wal).unwrap(), model, "seed {seed}");
        let record = poison(&mut rng, model.len() as u64 + 1, 100);
        append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
        model.push(record);
        assert_eq!(replayed(&mut wal), model, "seed {seed}");
        let secrets = secrets(&disk);
        assert!(!secrets.is_empty(), "seed {seed}");
        assert!(secrets.iter().all(|s| *s == secret), "seed {seed}");
    }
    assert!(
        from_the_start > 200 && went_on > 40 && cut_off > 40,
        "{from_the_start} logs were empty, {went_on} batches were kept, {cut_off} cut off"
    );
}
