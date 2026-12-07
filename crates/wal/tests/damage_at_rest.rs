//! Damage at rest to the header of the last batch the log acknowledged.
//!
//! A disk can send a write to the wrong place, or lose one it said it made,
//! and leave a whole sector of other bytes over a header the log had
//! acknowledged: zeros, noise, a sector of another segment of the log, or
//! what a released segment held there. Bits can also rot in two places of
//! one header. Whatever the damage, the next open, after a crash or after a
//! close in order, either refuses the log or holds every acknowledged
//! record: no acknowledged batch is cut off without a refusal.
//!
//! The shapes here are those no crash leaves: a whole header of positions
//! below the segment's where the last batch's goes, and damage to that
//! header which keeps the first three bytes of its magic, on write units of
//! a sector and of a page; the same and more on a write unit of one byte,
//! where a crash leaves no noise; and every shape after a close in order.
//! Damage that reads, after a crash, as the append the crash cut short
//! (zeros or noise where the header goes, a header of other positions whose
//! body runs on past the sector) is a batch the reader cannot tell from one
//! that was never acknowledged, and is not among them.
//!
//! Each table has a control: the same logs, left intact, are kept whole,
//! so the batch every other row damages was durable.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use zr_base::Rng;
use zr_base::chain::siphash24;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 64 * 1024;
const SECTOR: usize = 512;
/// The length of a batch header.
const HEADER: usize = 48;
/// The length of a segment header: the first batch starts after it.
const SEG_HEADER: usize = 64;
const DIR: &str = "wal";
/// Logs per write unit. The last batch of each is one whose body ends in
/// the sector of its header (even seeds) or runs on past it (odd seeds).
const SEEDS: u64 = 6;

/// What lies over the header of the last acknowledged batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    /// Nothing: the header as it was written. The control, which every open
    /// keeps whole, so that every other row is of a batch that was durable.
    Intact,
    /// A sector of zeros: a write the disk lost, over a segment that was
    /// filled with zeros.
    Zeros,
    /// A sector of bytes that start as no batch header does.
    Noise,
    /// The sector of the log's other live segment that starts with the
    /// header of a batch whose body ends in that sector.
    OtherHeaderInSector,
    /// The same, for a batch whose body runs on past the sector.
    OtherHeaderPastSector,
    /// A sector of the other live segment that holds only a batch's body.
    OtherBody,
    /// What the released first segment held: the sector that starts with
    /// the header of a batch whose body ends in it.
    EarlierHeaderInSector,
    /// The same, for a batch whose body runs on past the sector.
    EarlierHeaderPastSector,
    /// What the released first segment held: a sector of a batch's body.
    EarlierBody,
    /// One byte of the header's fields changed.
    Field,
    /// The last byte of the magic changed, and one of the fields: the
    /// magic still starts as every batch header's does.
    MagicAndField,
    /// The last byte of the magic changed, and one of the body.
    MagicAndBody,
    /// The first byte of the magic changed, and one of the fields.
    StemAndField,
}

impl Shape {
    const ALL: [Shape; 13] = [
        Shape::Intact,
        Shape::Zeros,
        Shape::Noise,
        Shape::OtherHeaderInSector,
        Shape::OtherHeaderPastSector,
        Shape::OtherBody,
        Shape::EarlierHeaderInSector,
        Shape::EarlierHeaderPastSector,
        Shape::EarlierBody,
        Shape::Field,
        Shape::MagicAndField,
        Shape::MagicAndBody,
        Shape::StemAndField,
    ];
}

/// How the log stopped before the open that meets the damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Restart {
    Crash,
    Close,
}

fn sim(seed: u64, unit: usize) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_write_unit(unit);
    (disk, clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
    )
}

fn append(wal: &mut Wal, clock: &SimClock, payloads: &[Vec<u8>]) {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    wal.begin_append(&r).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            result.unwrap();
            return;
        }
        clock.advance(25_000);
    }
}

/// Whether the log holds exactly `model`, from its first held record on.
fn holds(wal: &mut Wal, model: &[Vec<u8>]) -> Result<(), String> {
    if wal.last() != Lsn(model.len() as u64) {
        return Err(format!(
            "{} records, {} acknowledged",
            wal.last(),
            model.len()
        ));
    }
    let first = wal.first();
    let mut got = Vec::new();
    wal.replay(first, &mut |lsn, p| {
        got.push((lsn, p.to_vec()));
        Ok(())
    })
    .map_err(|e| format!("replay failed: {e}"))?;
    if got.len() as u64 != model.len() as u64 + 1 - first.0 {
        return Err(format!("{} records replayed from {first}", got.len()));
    }
    for (lsn, payload) in got {
        if payload != model[lsn.0 as usize - 1] {
            return Err(format!("record {lsn} differs"));
        }
    }
    Ok(())
}

fn segment(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// The records of a batch: small ones whose body ends in its header's
/// sector (0), larger ones (1), or three large ones, whose body takes at
/// least three sectors (2).
fn records(rng: &mut Rng, size: u64) -> Vec<Vec<u8>> {
    let (n, len) = match size {
        0 => (rng.range(1, 3), (1, 110)),
        1 => (rng.range(1, 3), (500, 1200)),
        _ => (3, (500, 1200)),
    };
    (0..n)
        .map(|_| {
            let mut p = vec![0u8; rng.range(len.0, len.1) as usize];
            rng.fill(&mut p);
            p
        })
        .collect()
}

/// A batch found in a segment's bytes.
#[derive(Clone, Copy, Debug)]
struct Found {
    /// Where its header starts.
    at: usize,
    /// The length of its body.
    body: usize,
}

/// The batches of a segment's bytes, in order, read by format 3's layout.
fn batches(bytes: &[u8]) -> Vec<Found> {
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let mut found = Vec::new();
    let mut at = SEG_HEADER;
    while at + HEADER <= bytes.len() && &bytes[at..at + 4] == b"ZRB3" {
        let body = u32_at(at + 32);
        let pad = u32_at(at + 40) >> 16;
        found.push(Found { at, body });
        at += HEADER + body + pad;
    }
    found
}

/// The sector that starts with the header of a batch of `bytes` whose body
/// ends in it (`in_sector`) or runs on past it. The segment's first batch
/// is left out: its header shares a sector with the segment's.
fn header_sector(bytes: &[u8], in_sector: bool) -> Option<Vec<u8>> {
    batches(bytes)
        .into_iter()
        .skip(1)
        .find(|b| (HEADER + b.body <= SECTOR) == in_sector && b.at + SECTOR <= bytes.len())
        .map(|b| bytes[b.at..b.at + SECTOR].to_vec())
}

/// A sector of `bytes` that holds only a batch's body: the one after its
/// header's.
fn body_sector(bytes: &[u8]) -> Option<Vec<u8>> {
    batches(bytes)
        .into_iter()
        .find(|b| 2 * SECTOR <= HEADER + b.body)
        .map(|b| bytes[b.at + SECTOR..b.at + 2 * SECTOR].to_vec())
}

/// A log of three segments, the first released, every batch acknowledged.
struct Built {
    disk: SimDisk,
    wal: Wal,
    model: Vec<Vec<u8>>,
    /// What the first segment held before it was released: an earlier life
    /// of the log's bytes.
    earlier: Vec<u8>,
    /// The last batch: the third segment's third.
    last: Found,
}

fn build(seed: u64, unit: usize) -> Built {
    let (disk, clock) = sim(seed, unit);
    let mut wal = open(&disk).unwrap();
    let mut rng = Rng::new(seed ^ 0x6d61_6765);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut second = None;
    let mut i = 0;
    while wal.segments() < 3 {
        let b = records(&mut rng, i % 3);
        let first = model.len() as u64 + 1;
        append(&mut wal, &clock, &b);
        model.extend(b);
        if wal.segments() == 2 && second.is_none() {
            second = Some(first);
        }
        i += 1;
    }
    let earlier = disk.read_file(DIR, &segment(1)).unwrap();
    wal.release_before(Lsn(second.unwrap())).unwrap();
    assert_eq!(
        wal.segments(),
        2,
        "seed {seed}: the first segment is released"
    );
    assert!(disk.read_file(DIR, &segment(1)).is_none(), "seed {seed}");
    for size in [rng.below(3), if seed.is_multiple_of(2) { 0 } else { 2 }] {
        let b = records(&mut rng, size);
        append(&mut wal, &clock, &b);
        model.extend(b);
    }
    assert_eq!(wal.segments(), 2, "seed {seed}: no roll");
    let bytes = disk.read_file(DIR, &segment(3)).unwrap();
    let found = batches(&bytes);
    assert_eq!(found.len(), 3, "seed {seed}");
    let last = found[2];
    assert_eq!(
        HEADER + last.body <= SECTOR,
        seed.is_multiple_of(2),
        "seed {seed}"
    );
    Built {
        disk,
        wal,
        model,
        earlier,
        last,
    }
}

/// What is done to the last batch's header.
enum Damage {
    /// Nothing.
    None,
    /// These bytes in place of the 512 from its start.
    Sector(Vec<u8>),
    /// The bits of a random mask changed in each of these bytes.
    Bytes(Vec<usize>),
}

/// What the next open made of the log.
enum Verdict {
    Refused,
    Kept,
    Cut(String),
}

/// Damages the last batch's header in the way `shape` says, after a close
/// in order or not, crashes, and opens. `None` where the log has no sector
/// of the kind the shape takes.
fn case(seed: u64, unit: usize, shape: Shape, restart: Restart) -> Option<Verdict> {
    let Built {
        disk,
        mut wal,
        model,
        earlier,
        last,
    } = build(seed, unit);
    let mut rng = Rng::new(seed ^ shape as u64 ^ 0x7368_6170);
    let other = disk.read_file(DIR, &segment(2)).unwrap();
    let at = last.at;
    let body = at + HEADER + rng.below(last.body as u64) as usize;
    let damage = match shape {
        Shape::Intact => Damage::None,
        Shape::Zeros => Damage::Sector(vec![0u8; SECTOR]),
        Shape::Noise => {
            let mut s = vec![0u8; SECTOR];
            rng.fill(&mut s);
            s[0] = b'N';
            Damage::Sector(s)
        }
        Shape::OtherHeaderInSector => Damage::Sector(header_sector(&other, true)?),
        Shape::OtherHeaderPastSector => Damage::Sector(header_sector(&other, false)?),
        Shape::OtherBody => Damage::Sector(body_sector(&other)?),
        Shape::EarlierHeaderInSector => Damage::Sector(header_sector(&earlier, true)?),
        Shape::EarlierHeaderPastSector => Damage::Sector(header_sector(&earlier, false)?),
        Shape::EarlierBody => Damage::Sector(body_sector(&earlier)?),
        Shape::Field => Damage::Bytes(vec![at + 10]),
        Shape::MagicAndField => Damage::Bytes(vec![at + 3, at + 10]),
        Shape::MagicAndBody => Damage::Bytes(vec![at + 3, body]),
        Shape::StemAndField => Damage::Bytes(vec![at, at + 10]),
    };
    if restart == Restart::Close {
        wal.close().unwrap();
    }
    drop(wal);
    let name = segment(3);
    match damage {
        Damage::None => {}
        Damage::Sector(sector) => {
            let now = disk.read_file(DIR, &name).unwrap();
            for (i, b) in sector.iter().enumerate() {
                let mask = now[at + i] ^ b;
                if mask != 0 {
                    assert!(disk.corrupt(DIR, &name, (at + i) as u64, mask));
                }
            }
        }
        Damage::Bytes(bytes) => {
            for b in bytes {
                assert!(disk.corrupt(DIR, &name, b as u64, rng.below(255) as u8 + 1));
            }
        }
    }
    disk.crash();
    Some(match open(&disk) {
        Err(_) => Verdict::Refused,
        Ok(mut wal) => match holds(&mut wal, &model) {
            Ok(()) => Verdict::Kept,
            Err(e) => Verdict::Cut(e),
        },
    })
}

/// Counts of each verdict, for one write unit, shape and way of stopping.
#[derive(Default)]
struct Tally {
    refused: u32,
    kept: u32,
    cut: u32,
    /// Logs with no sector of the kind the shape takes.
    none: u32,
    first_cut: Option<String>,
}

/// Runs every case asked for and returns the number of acknowledged
/// batches cut off without a refusal, the number of intact logs not kept
/// whole, and a table of the verdicts.
fn run(units: &[usize], shapes: &[Shape], restarts: &[Restart]) -> (u32, u32, String) {
    let mut tallies: BTreeMap<(usize, Restart, Shape), Tally> = BTreeMap::new();
    for &unit in units {
        for &restart in restarts {
            for &shape in shapes {
                for seed in 1..=SEEDS {
                    let t = tallies.entry((unit, restart, shape)).or_default();
                    match case(seed, unit, shape, restart) {
                        None => t.none += 1,
                        Some(Verdict::Refused) => t.refused += 1,
                        Some(Verdict::Kept) => t.kept += 1,
                        Some(Verdict::Cut(why)) => {
                            t.cut += 1;
                            if t.first_cut.is_none() {
                                t.first_cut = Some(format!("seed {seed}: {why}"));
                            }
                        }
                    }
                }
            }
        }
    }
    let mut table = String::from("unit restart shape: refused kept cut none\n");
    let (mut cut, mut not_kept) = (0, 0);
    for ((unit, restart, shape), t) in &tallies {
        if *shape == Shape::Intact {
            not_kept += t.refused + t.cut + t.none;
        } else {
            cut += t.cut;
        }
        writeln!(
            table,
            "{unit} {restart:?} {shape:?}: {} {} {} {}{}",
            t.refused,
            t.kept,
            t.cut,
            t.none,
            t.first_cut
                .as_ref()
                .map(|w| format!(" (first cut: {w})"))
                .unwrap_or_default()
        )
        .unwrap();
    }
    eprintln!("{table}");
    (cut, not_kept, table)
}

/// Damage no crash leaves over the last acknowledged header is refused: a
/// whole header of positions below the segment's, from another segment of
/// the log or from what a released one held, where the batch's body ends
/// in the sector; one field changed; the magic's last byte changed with a
/// field or a byte of the body. After a close in order, every shape is
/// refused. The same logs left intact are kept whole.
#[test]
fn damage_no_crash_leaves_over_the_last_acknowledged_header_is_refused() {
    let crash = [
        Shape::Intact,
        Shape::OtherHeaderInSector,
        Shape::EarlierHeaderInSector,
        Shape::Field,
        Shape::MagicAndField,
        Shape::MagicAndBody,
    ];
    let (crash_cut, crash_lost, crash_table) = run(&[512, 4096], &crash, &[Restart::Crash]);
    let (close_cut, close_lost, close_table) = run(&[512, 4096], &Shape::ALL, &[Restart::Close]);
    assert_eq!(
        crash_lost + close_lost,
        0,
        "intact logs not kept whole:\n{crash_table}{close_table}"
    );
    assert_eq!(
        crash_cut + close_cut,
        0,
        "acknowledged batches cut off without a refusal:\n{crash_table}{close_table}"
    );
}

/// The same on a write unit of one byte, where batches are not padded, a
/// header can lie anywhere in a sector and a crash leaves no noise: the
/// bytes replaced are the 512 from the header's start. After a crash, a
/// sector of noise or of a body, and the magic's first byte changed with a
/// field, are refused too. After a close in order, every shape is. The
/// same logs left intact are kept whole.
#[test]
fn damage_no_crash_leaves_over_the_last_acknowledged_header_on_a_unit_of_one_byte_is_refused() {
    let crash = [
        Shape::Intact,
        Shape::Noise,
        Shape::OtherHeaderInSector,
        Shape::OtherBody,
        Shape::EarlierHeaderInSector,
        Shape::EarlierBody,
        Shape::Field,
        Shape::MagicAndField,
        Shape::MagicAndBody,
        Shape::StemAndField,
    ];
    let (crash_cut, crash_lost, crash_table) = run(&[1], &crash, &[Restart::Crash]);
    let (close_cut, close_lost, close_table) = run(&[1], &Shape::ALL, &[Restart::Close]);
    assert_eq!(
        crash_lost + close_lost,
        0,
        "intact logs not kept whole:\n{crash_table}{close_table}"
    );
    assert_eq!(
        crash_cut + close_cut,
        0,
        "acknowledged batches cut off without a refusal:\n{crash_table}{close_table}"
    );
}

const REUSE_SECRET: u64 = 0x1b2c_3d4e_5f60_7182;

fn magic_v5(secret: u64, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB5magc");
    let raw = siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

fn batches_kind1(bytes: &[u8], secret: u64, seq: u64) -> Vec<Found> {
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let magic = magic_v5(secret, seq);
    let mut found = Vec::new();
    let mut at = SEG_HEADER;
    while at + HEADER <= bytes.len() && bytes[at + 44..at + 48] == magic {
        let body = u32_at(at + 32);
        let pad = u32_at(at + 40) >> 16;
        found.push(Found { at, body });
        at += HEADER + body + pad;
    }
    found
}

fn header_sector_from(bytes: &[u8], found: &[Found], in_sector: bool) -> Option<Vec<u8>> {
    found
        .iter()
        .skip(1)
        .find(|b| (HEADER + b.body <= SECTOR) == in_sector && b.at + SECTOR <= bytes.len())
        .map(|b| bytes[b.at..b.at + SECTOR].to_vec())
}

fn open_reused(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
            reuse_segments: 4,
            ..WalConfig::default()
        },
        LogSecret::new(REUSE_SECRET),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReusedShape {
    Intact,
    Zeros,
    Noise,
    OtherKind0InSector,
    OtherKind0PastSector,
    OtherKind1InSector,
    OtherKind1PastSector,
    PooledKind1Header,
    EarlierOwnHeader,
    Field,
    SealAndField,
    MagicOnly,
    /// Two-byte burst spanning the last byte of flags (43) and first byte of magic (44).
    Burst43_45,
    /// Two-byte burst spanning the last byte of magic (47) and first byte of body (48).
    Burst47_49,
}

impl ReusedShape {
    const ALL: [ReusedShape; 14] = [
        ReusedShape::Intact,
        ReusedShape::Zeros,
        ReusedShape::Noise,
        ReusedShape::OtherKind0InSector,
        ReusedShape::OtherKind0PastSector,
        ReusedShape::OtherKind1InSector,
        ReusedShape::OtherKind1PastSector,
        ReusedShape::PooledKind1Header,
        ReusedShape::EarlierOwnHeader,
        ReusedShape::Field,
        ReusedShape::SealAndField,
        ReusedShape::MagicOnly,
        ReusedShape::Burst43_45,
        ReusedShape::Burst47_49,
    ];
}

struct BuiltReused {
    disk: SimDisk,
    wal: Wal,
    model: Vec<Vec<u8>>,
    last_seq: u64,
    last: Found,
    live_kind0: Vec<u8>,
    live_kind1: (u64, Vec<u8>),
    pooled_kind1: (u64, Vec<u8>),
    earlier_own: Vec<u8>,
}

/// Builds a log with reuse enabled whose active segment is kind 1 (renamed
/// from a released pool file), alongside a live kind-0 segment, a live kind-1
/// segment, a pooled kind-1 `.pool` file, and a snapshot of the active
/// segment's own earlier life (no longer listed).
fn build_reused(seed: u64, unit: usize) -> BuiltReused {
    let (disk, clock) = sim(seed, unit);
    let mut wal = open_reused(&disk).unwrap();
    let mut rng = Rng::new(seed ^ 0x5265_7573);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut starts: Vec<(u64, u64)> = vec![(1, 1)];
    let mut highest = 1u64;
    let mut i = 0u64;
    let mut append_until_seq =
        |wal: &mut Wal, target: u64, model: &mut Vec<Vec<u8>>, starts: &mut Vec<(u64, u64)>| {
            while highest < target {
                let b = records(&mut rng, i % 3);
                let first = model.len() as u64 + 1;
                append(wal, &clock, &b);
                model.extend(b);
                if disk
                    .read_file(DIR, &segment(highest + 1))
                    .is_some_and(|raw| {
                        raw[..8] == *b"ZRWAL\0\0\x05"
                            && u64::from_le_bytes(raw[8..16].try_into().unwrap()) == highest + 1
                    })
                {
                    highest += 1;
                    starts.push((highest, first));
                }
                i += 1;
            }
        };
    let start_of =
        |starts: &[(u64, u64)], seq: u64| starts.iter().find(|(s, _)| *s == seq).unwrap().1;

    // Roll through 3 fresh segments (1, 2, 3), release 1 -> 1.pool and 2 -> 2.pool.
    // Segment 4 was prepared fresh before the release; 5 and 6 come from 1.pool
    // and 2.pool (both kind 1), while 3 and 4 remain live kind 0.
    append_until_seq(&mut wal, 3, &mut model, &mut starts);
    wal.release_before(Lsn(start_of(&starts, 3))).unwrap();
    append_until_seq(&mut wal, 6, &mut model, &mut starts);
    assert_eq!(disk.read_file(DIR, &segment(5)).unwrap()[56], 1);
    assert_eq!(disk.read_file(DIR, &segment(6)).unwrap()[56], 1);

    // Roll into 7 (fresh, pool empty), then capture segment 5 (kind 1) and
    // release 3 (kind 0), 4 (kind 0), 5 (kind 1) into the pool. Release order
    // puts 3, 4, 5 in pool; capture 3 (first to pop when 9 is prepared).
    append_until_seq(&mut wal, 7, &mut model, &mut starts);
    let earlier_3 = disk.read_file(DIR, &segment(3)).unwrap();
    let seg5_bytes = disk.read_file(DIR, &segment(5)).unwrap();
    wal.release_before(Lsn(start_of(&starts, 6))).unwrap();
    assert!(disk.read_file(DIR, "0000000005.pool").is_some());

    // Segment 8 was already prepared fresh when rolling into 7. Rolling into 8
    // prepares 9 from 3.pool (kind 1), leaving 4.pool and 5.pool in the pool,
    // 6 live (kind 1), and 7, 8 live (kind 0).
    append_until_seq(&mut wal, 9, &mut model, &mut starts);
    let last_seq = 9u64;
    for size in [rng.below(3), if seed.is_multiple_of(2) { 0 } else { 2 }] {
        let b = records(&mut rng, size);
        append(&mut wal, &clock, &b);
        model.extend(b);
    }
    let last_bytes = disk.read_file(DIR, &segment(last_seq)).unwrap();
    assert_eq!(
        last_bytes[56], 1,
        "seed {seed}: segment {last_seq} is kind 1"
    );
    assert!(
        disk.read_file(DIR, "0000000003.pool").is_none(),
        "3.pool was renamed into 9.seg"
    );
    assert!(
        disk.read_file(DIR, "0000000005.pool").is_some(),
        "5.pool stays listed"
    );
    let found = batches_kind1(&last_bytes, REUSE_SECRET, last_seq);
    assert_eq!(found.len(), 3, "seed {seed}");
    let last = found[2];
    let live_kind0 = disk.read_file(DIR, &segment(7)).unwrap();
    assert_eq!(live_kind0[56], 0);
    let live_kind1 = disk.read_file(DIR, &segment(6)).unwrap();
    assert_eq!(live_kind1[56], 1);
    BuiltReused {
        disk,
        wal,
        model,
        last_seq,
        last,
        live_kind0,
        live_kind1: (6, live_kind1),
        pooled_kind1: (5, seg5_bytes),
        earlier_own: earlier_3,
    }
}

fn case_reused(seed: u64, unit: usize, shape: ReusedShape, restart: Restart) -> Option<Verdict> {
    let BuiltReused {
        disk,
        mut wal,
        model,
        last_seq,
        last,
        live_kind0,
        live_kind1,
        pooled_kind1,
        earlier_own,
    } = build_reused(seed, unit);
    let mut rng = Rng::new(seed ^ shape as u64 ^ 0x6b31_7368);
    let at = last.at;
    let damage = match shape {
        ReusedShape::Intact => Damage::None,
        ReusedShape::Zeros => Damage::Sector(vec![0u8; SECTOR]),
        ReusedShape::Noise => {
            let mut s = vec![0u8; SECTOR];
            rng.fill(&mut s);
            s[0] = b'N';
            Damage::Sector(s)
        }
        ReusedShape::OtherKind0InSector => Damage::Sector(header_sector_from(
            &live_kind0,
            &batches(&live_kind0),
            true,
        )?),
        ReusedShape::OtherKind0PastSector => Damage::Sector(header_sector_from(
            &live_kind0,
            &batches(&live_kind0),
            false,
        )?),
        ReusedShape::OtherKind1InSector => {
            let f = batches_kind1(&live_kind1.1, REUSE_SECRET, live_kind1.0);
            Damage::Sector(header_sector_from(&live_kind1.1, &f, true)?)
        }
        ReusedShape::OtherKind1PastSector => {
            let f = batches_kind1(&live_kind1.1, REUSE_SECRET, live_kind1.0);
            Damage::Sector(header_sector_from(&live_kind1.1, &f, false)?)
        }
        ReusedShape::PooledKind1Header => {
            let f = batches_kind1(&pooled_kind1.1, REUSE_SECRET, pooled_kind1.0);
            Damage::Sector(header_sector_from(&pooled_kind1.1, &f, true)?)
        }
        ReusedShape::EarlierOwnHeader => Damage::Sector(header_sector_from(
            &earlier_own,
            &batches(&earlier_own),
            true,
        )?),
        ReusedShape::Field => Damage::Bytes(vec![at + 10]),
        ReusedShape::SealAndField => Damage::Bytes(vec![at, at + 10]),
        ReusedShape::MagicOnly => Damage::Bytes(vec![at + 47]),
        ReusedShape::Burst43_45 => Damage::Bytes(vec![at + 43, at + 44]),
        ReusedShape::Burst47_49 => Damage::Bytes(vec![at + 47, at + 48]),
    };
    if restart == Restart::Close {
        wal.close().unwrap();
    }
    drop(wal);
    let name = segment(last_seq);
    match damage {
        Damage::None => {}
        Damage::Sector(sector) => {
            let now = disk.read_file(DIR, &name).unwrap();
            for (i, b) in sector.iter().enumerate() {
                let mask = now[at + i] ^ b;
                if mask != 0 {
                    assert!(disk.corrupt(DIR, &name, (at + i) as u64, mask));
                }
            }
        }
        Damage::Bytes(bytes) => {
            for b in bytes {
                assert!(disk.corrupt(DIR, &name, b as u64, rng.below(255) as u8 + 1));
            }
        }
    }
    disk.crash();
    Some(match open_reused(&disk) {
        Err(_) => Verdict::Refused,
        Ok(mut wal) => match holds(&mut wal, &model) {
            Ok(()) => Verdict::Kept,
            Err(e) => Verdict::Cut(e),
        },
    })
}

/// In a reused (kind-1) segment, every single-region damage shape (a field,
/// seal plus field, magic alone, or another listed `.seg`/`.pool` segment's
/// header of either kind) is refused after a crash, and every shape is refused
/// after a close in order. The two documented two-byte bursts spanning the
/// keyed magic (`43..45` and `47..49`) are cut after a crash and refused after
/// a close in order.
#[test]
fn kind_1_single_region_damage_is_refused_and_two_byte_magic_bursts_match_documented_trade() {
    let refused_on_crash = [
        ReusedShape::OtherKind0InSector,
        ReusedShape::OtherKind0PastSector,
        ReusedShape::OtherKind1InSector,
        ReusedShape::OtherKind1PastSector,
        ReusedShape::PooledKind1Header,
        ReusedShape::Field,
        ReusedShape::SealAndField,
        ReusedShape::MagicOnly,
    ];
    let documented_crash_cuts = [
        ReusedShape::Zeros,
        ReusedShape::Noise,
        ReusedShape::EarlierOwnHeader,
        ReusedShape::Burst43_45,
        ReusedShape::Burst47_49,
    ];
    for unit in [512, 4096] {
        for seed in 1..=SEEDS {
            assert!(
                matches!(
                    case_reused(seed, unit, ReusedShape::Intact, Restart::Crash),
                    Some(Verdict::Kept)
                ),
                "unit {unit} seed {seed}: intact crash not kept"
            );
            assert!(
                matches!(
                    case_reused(seed, unit, ReusedShape::Intact, Restart::Close),
                    Some(Verdict::Kept)
                ),
                "unit {unit} seed {seed}: intact close not kept"
            );
            for shape in refused_on_crash {
                assert!(
                    matches!(
                        case_reused(seed, unit, shape, Restart::Crash),
                        Some(Verdict::Refused)
                    ),
                    "unit {unit} seed {seed} crash {shape:?} was not refused"
                );
            }
            for shape in documented_crash_cuts {
                assert!(
                    matches!(
                        case_reused(seed, unit, shape, Restart::Crash),
                        Some(Verdict::Cut(_))
                    ),
                    "unit {unit} seed {seed} crash {shape:?} was not cut as documented"
                );
            }
            for shape in ReusedShape::ALL {
                if shape == ReusedShape::Intact {
                    continue;
                }
                assert!(
                    matches!(
                        case_reused(seed, unit, shape, Restart::Close),
                        Some(Verdict::Refused)
                    ),
                    "unit {unit} seed {seed} close {shape:?} was not refused"
                );
            }
        }
    }
}
