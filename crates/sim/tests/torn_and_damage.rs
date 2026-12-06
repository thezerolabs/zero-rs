//! Torn writes and damage.
//!
//! A crash can cut the last write short. The log cuts that batch off, wipes
//! what it left behind and goes on: nothing in it was acknowledged. Damage
//! anywhere before the last batch is another matter. Acknowledged records
//! lie behind it, so opening the log has to report it, and may not cut the
//! log off there.
//!
//! The tests read the segment files themselves, by the format the log
//! documents and with none of its code, to know what a crash left on the
//! disk and where each batch lies.

mod common;

use common::*;
use zr_base::chain::siphash24;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::LogError;
use zr_engine::EngineError;
use zr_io::SimDisk;

const SEEDS: u64 = 60;
/// The unit in which the simulated disk tears a write.
const SECTOR: usize = 512;
const SEGMENT_HEADER: usize = 64;
const BATCH_HEADER: usize = 48;

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// The seal of a batch header in `segment`: the low 32 bits of the
/// SipHash-2-4 of the header's first 44 bytes, under the secret the
/// segment's header carries followed by `ZRB3seal`.
fn seal(segment: &[u8], header: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&segment[48..56]);
    key[8..].copy_from_slice(b"ZRB3seal");
    siphash24(&key, &header[..44]) as u32
}

/// One whole batch in a segment file.
#[derive(Clone, Debug)]
struct Batch {
    file: String,
    /// Where its header starts.
    at: usize,
    /// Where the batch ends, before the zeros that pad it to the write
    /// unit.
    end: usize,
    /// The position of its last record.
    last: u64,
}

/// What the segment files hold.
#[derive(Debug, Default)]
struct Files {
    /// The segment files whose header reads back, oldest first.
    segments: Vec<String>,
    /// Every whole batch that continues the log, in order.
    batches: Vec<Batch>,
    /// The last position a whole batch covers.
    last: u64,
    /// Whether something that is not zero follows the last whole batch: a
    /// batch that did not reach the disk whole.
    torn: bool,
    /// Whether that batch was the first of its segment and the sector with
    /// the segment's header is not there.
    headless: bool,
}

/// Reads the segment files of the log as they are on the disk.
fn files(disk: &SimDisk) -> Files {
    let mut names: Vec<String> = disk
        .durable_names(LOG_DIR)
        .into_iter()
        .filter(|name| name.ends_with(".seg"))
        .collect();
    names.sort();
    let mut found = Files::default();
    for name in names {
        let bytes = disk.read_file(LOG_DIR, &name).unwrap_or_default();
        let headed = bytes.len() >= SEGMENT_HEADER
            && bytes[..8] == *b"ZRWAL\0\0\x05"
            && crc32c(&bytes[..60]) == u32_at(&bytes, 60);
        if !headed {
            // Prepared and never written, or its first write lost the
            // sector with the header and kept others.
            found.headless |= bytes.iter().any(|byte| *byte != 0);
            found.torn |= found.headless;
            continue;
        }
        found.segments.push(name.clone());
        let size = (u64_at(&bytes, 24) as usize).min(bytes.len());
        let mut next = u64_at(&bytes, 16);
        // The chain hash the next batch names for the one before it: the
        // segment's header gives it for the first.
        let mut chain = u64_at(&bytes, 40);
        let mut at = SEGMENT_HEADER;
        while at + BATCH_HEADER <= size {
            let header = &bytes[at..at + BATCH_HEADER];
            if header[..4] != *b"ZRB3" || seal(&bytes, header) != u32_at(header, 44) {
                break;
            }
            let (count, first) = (u32_at(header, 4), u64_at(header, 8));
            let (view, parent) = (u64_at(header, 16), u64_at(header, 24));
            let body_crc = u32_at(header, 36);
            let end = at + BATCH_HEADER + u32_at(header, 32) as usize;
            if count == 0 || first != next || parent != chain || end > size {
                break;
            }
            if crc32c(&bytes[at + BATCH_HEADER..end]) != body_crc {
                break;
            }
            chain = batch_chain_hash(parent, view, first, count, body_crc);
            next = first + u64::from(count);
            found.batches.push(Batch {
                file: name.clone(),
                at,
                end,
                last: next - 1,
            });
            // The next batch starts after the padding, whose length is the
            // high half of bytes 40 to 44 of the header.
            at = (end + (u32_at(header, 40) >> 16) as usize).min(size);
        }
        found.torn = bytes[at..size].iter().any(|byte| *byte != 0);
        found.last = next - 1;
    }
    found
}

/// One step of mixed load, now and then with a record of several sectors.
fn busy(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng, largest: u64) {
    for _ in 0..rng.below(4) {
        load.one(world, rng);
    }
    if rng.chance(1, 3) {
        let pad = Command::Pad(rng.range(400, largest) as usize);
        let key = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
        load.ask(world, |w| w.command(key, None, pad));
    }
    let outcomes = world.advance(rng.range(10_000, 150_000));
    load.seen(outcomes);
}

#[test]
fn a_torn_last_batch_is_cut_off_and_nothing_acknowledged_goes_with_it() {
    let runs = each(seeds(5_000, SEEDS), |seed| {
        // A write that was not synced is torn at a crash: each sector of it
        // is there or not. On odd seeds one write in three is kept whole.
        // Appends take long, so most crashes find one on its way.
        let faults = Faults {
            crash_keep: if seed % 2 == 0 { (0, 1) } else { (1, 3) },
            crash_tear: (1, 1),
            latency: (100_000, 600_000),
            ..Faults::default()
        };
        // One seed in three takes snapshots and lets the log go of what
        // they cover.
        let snapshots = seed % 3 == 0;
        let mut world = world(SimConfig {
            seed,
            faults,
            segment_size: 8192,
            snapshot_every: if snapshots { 10 } else { 0 },
            release: snapshots,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        let (mut crashes, mut torn, mut headless, mut whole) = (0, 0, 0, 0);
        for _ in 0..300 {
            busy(&mut world, &mut load, &mut rng, 3_000);
            if !rng.chance(1, 10) {
                continue;
            }
            let mut left = Files::default();
            let recovery = world.crash_and(|disk| left = files(disk));
            let recovery = ok(&world, recovery);
            load.forget_unanswered();
            if recovery.last.0 != left.last {
                fail(
                    &world,
                    format!(
                        "the crash left whole batches up to position {} and the log opened with {}",
                        left.last, recovery.last
                    ),
                );
            }
            // What the torn batch left behind is gone, so that it can never
            // be read as a batch later.
            let now = files(world.disk());
            if now.torn || now.headless || now.last != left.last {
                fail(
                    &world,
                    format!("after the recovery the files hold: {now:?}"),
                );
            }
            check(&mut world);
            crashes += 1;
            torn += u64::from(left.torn);
            headless += u64::from(left.headless);
            whole += u64::from(recovery.kept > 0);
        }
        let outcomes = world.settle();
        load.seen(outcomes);
        let checked = check(&mut world);
        if checked.replays != 1 {
            fail(&world, "the last check did not compare the state");
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let stats = world.stats();
        [
            crashes,
            torn,
            headless,
            whole,
            stats.mid_append,
            stats.lost,
            stats.kept,
            looked_up,
        ]
    });
    let [
        crashes,
        torn,
        headless,
        whole,
        mid_append,
        lost,
        kept,
        looked_up,
    ] = total(&runs);
    println!(
        "{crashes} crashes, {mid_append} with records not yet durable: {torn} left part of a batch behind ({headless} of them in a segment with no header yet), {whole} left a whole batch that was never acknowledged; {lost} records lost, {kept} kept, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(
        mid_append >= 10 * SEEDS,
        "only {mid_append} crashes came with records not yet durable"
    );
    assert!(
        torn >= 5 * SEEDS,
        "only {torn} crashes left part of a batch behind"
    );
    assert!(
        headless >= SEEDS,
        "only {headless} crashes tore the first write of a segment"
    );
    assert!(
        whole >= SEEDS,
        "only {whole} crashes left a whole batch that was never acknowledged"
    );
    assert!(lost >= 10 * SEEDS, "only {lost} records were lost");
    assert!(
        looked_up >= 50 * SEEDS,
        "only {looked_up} acknowledged commands were looked up"
    );
}

/// What a flip of bits in one byte of a file is aimed at.
#[derive(Clone, Debug)]
struct Target {
    file: String,
    offset: usize,
    what: String,
}

/// Picks a byte to damage that lies before the last batch of the log.
fn target(found: &Files, rng: &mut Rng) -> Target {
    // The last batch is left alone: damage to it cannot be told from a
    // write that a crash cut short.
    let batches = &found.batches[..found.batches.len() - 1];
    let pick = rng.below(batches.len() as u64) as usize;
    let batch = &batches[pick];
    let aim = |offset: usize, what: &str| Target {
        file: batch.file.clone(),
        offset,
        what: format!(
            "{what} of batch {} of {}, which ends at position {}",
            pick + 1,
            found.batches.len(),
            batch.last
        ),
    };
    match rng.below(5) {
        0 => aim(
            batch.at + rng.below(BATCH_HEADER as u64) as usize,
            "the header",
        ),
        1 => {
            // A byte next to a sector boundary, if the batch crosses one.
            let boundary = (batch.at / SECTOR + 1) * SECTOR;
            if boundary < batch.end {
                aim(
                    boundary - rng.below(2) as usize,
                    "a byte at a sector boundary",
                )
            } else {
                aim(batch.end - 1, "the last byte")
            }
        }
        2 => {
            let file = found.segments[rng.below(found.segments.len() as u64) as usize].clone();
            let offset = rng.below(SEGMENT_HEADER as u64) as usize;
            Target {
                what: format!("the header of segment {file}"),
                file,
                offset,
            }
        }
        3 => {
            // The last batch of a segment that is not the last one: only
            // zeros follow it in its file.
            let last = &found.batches[found.batches.len() - 1];
            match batches.iter().rposition(|b| b.file != last.file) {
                Some(at) => {
                    let batch = &batches[at];
                    Target {
                        file: batch.file.clone(),
                        offset: rng.range(batch.at as u64, batch.end as u64 - 1) as usize,
                        what: format!(
                            "the last batch of {}, which ends at position {}",
                            batch.file, batch.last
                        ),
                    }
                }
                None => aim(batch.at + BATCH_HEADER, "the first byte of the body"),
            }
        }
        _ => aim(
            rng.range(batch.at as u64 + BATCH_HEADER as u64, batch.end as u64 - 1) as usize,
            "the body",
        ),
    }
}

#[test]
fn a_damaged_byte_before_the_last_batch_is_reported_and_nothing_is_cut_off() {
    let runs = each(seeds(5_100, SEEDS), |seed| {
        // No snapshots: the engine reads the whole log when it opens.
        let segment_size = if seed % 2 == 0 { 4096 } else { 16_384 };
        let mut world = world(SimConfig {
            seed,
            segment_size,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        // A log of several segments, with two crashes on the way.
        for round in 0..3 {
            for _ in 0..rng.range(40, 90) {
                busy(&mut world, &mut load, &mut rng, 1_500);
            }
            if round < 2 {
                crash(&mut world);
                load.forget_unanswered();
            }
        }
        let outcomes = world.settle();
        load.seen(outcomes);
        check(&mut world);
        let durable = world.engine().durable();
        let state = world.snapshot_bytes();
        let found = files(world.disk());
        if found.last != durable.0 || found.torn || found.batches.len() < 3 {
            fail(
                &world,
                format!("the files do not hold the log up to {durable}: {found:?}"),
            );
        }

        let (mut by_log, mut by_replay) = (0, 0);
        for _ in 0..8 {
            let Target { file, offset, what } = target(&found, &mut rng);
            let mask = rng.range(1, 255) as u8;
            world.note(format!(
                "damage: byte {offset} of {file} xor {mask:#04x}, {what}"
            ));
            if !world.disk().corrupt(LOG_DIR, &file, offset as u64, mask) {
                fail(&world, "there is no such byte");
            }
            match world.restart() {
                Ok(recovery) => fail(
                    &world,
                    format!(
                        "byte {offset} of {file} was damaged ({what}), and the log opened without an error, holding {} to {} of {durable}",
                        recovery.first, recovery.last
                    ),
                ),
                // The log itself finds damage in its last segment and in
                // the segment headers; the engine finds the rest when it
                // reads the records.
                Err(SimError::Log(LogError::Corrupt { .. })) => by_log += 1,
                Err(SimError::Engine(EngineError::Log(LogError::Corrupt { .. }))) => by_replay += 1,
                Err(other) => fail(
                    &world,
                    format!("the damage ({what}) was reported as something else: {other}"),
                ),
            }
            if world.is_up() {
                fail(&world, "the world is up after a recovery that failed");
            }

            // The same bits flipped back, and everything is there again:
            // the failed opening cut nothing off.
            world.disk().corrupt(LOG_DIR, &file, offset as u64, mask);
            let (recovery, _) = restart(&mut world);
            if recovery.last != durable || world.snapshot_bytes() != state {
                fail(
                    &world,
                    format!(
                        "with the byte put back the log holds up to {} of {durable}",
                        recovery.last
                    ),
                );
            }
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        [
            by_log,
            by_replay,
            found.segments.len() as u64,
            found.batches.len() as u64,
            looked_up,
        ]
    });
    let [by_log, by_replay, segments, batches, looked_up] = total(&runs);
    println!(
        "{segments} segments with {batches} batches: {by_log} damaged bytes reported by the log when it opened, {by_replay} by the engine when it read the records; {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(
        by_log >= SEEDS,
        "only {by_log} damaged bytes were for the log to find"
    );
    assert!(
        by_replay >= SEEDS,
        "only {by_replay} damaged bytes were for the engine to find"
    );
}
