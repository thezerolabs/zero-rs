//! Power cuts that find an append of a batch on its way, in the store that
//! keeps a replica's log in a file per batch.
//!
//! An append makes its batch durable first, and only then records that it
//! completed. So a start can tell an append that a crash cut short, which
//! was never reported and is dropped, from a batch that completed and was
//! damaged since, which is faulty and never dropped (D317). That record is
//! made while the batch is already durable: by the append, or by a start
//! that finds the batch whole and the record missing.
//!
//! A power cut can find a write in the cache and settle it as it settles
//! any write that was not synced: lost, kept whole, torn by sectors of 512
//! bytes, or torn by physical blocks of 4 KiB, each block getting its new
//! bytes, keeping its old ones or left as noise from end to end with
//! whatever else it held. None of these may reach a batch that is durable,
//! nor make an append that never completed look like one that did. The
//! start after the cut must find the batches before the append whole, and
//! the batch of the append whole or gone. A faulty batch is neither: the
//! start cannot tell it from damage done at rest, so it keeps it, and a
//! group whose replicas all hold it so can neither read it nor drop it.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each way of a cut runs.

use std::collections::BTreeMap;

use bytes::Bytes;
use zero_rs_store::batches::{BatchStore, BootStats};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::batch::check_batch;
use zr_wal::encode_batch;

const LOG: &str = "log";
const META: &str = "meta";
/// The seeds of each way of a cut unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 48;
/// The size of the one record of each batch, by seed: far less than a
/// block, about a quarter of one, about one, and many.
const SIZES: [usize; 4] = [100, 1024, 4096, 65_536];

fn seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(SEEDS)
}

/// The ways a power cut settles a write that was not synced.
fn way(k: usize) -> (&'static str, Faults) {
    let (never, always, scramble) = ((0, 1), (1, 1), (1, 2));
    match k {
        0 => (
            "lost",
            Faults {
                crash_keep: never,
                crash_tear: never,
                crash_scramble: scramble,
                ..Faults::default()
            },
        ),
        1 => (
            "kept",
            Faults {
                crash_keep: always,
                crash_scramble: scramble,
                ..Faults::default()
            },
        ),
        2 => (
            "torn by sectors",
            Faults {
                crash_keep: never,
                crash_tear: always,
                crash_scramble: scramble,
                ..Faults::default()
            },
        ),
        _ => (
            "torn by blocks",
            Faults {
                crash_keep: never,
                crash_tear: always,
                crash_tear_block: always,
                crash_scramble: scramble,
                ..Faults::default()
            },
        ),
    }
}

/// The batches at 1 to `count`, each holding one record of `size` bytes,
/// each chained to the one before it.
fn frames(count: u64, size: usize) -> Vec<Bytes> {
    let mut parent = 0;
    (1..=count)
        .map(|first| {
            let mut records = Records::new();
            records.push(&vec![first as u8; size]);
            let mut out = Vec::new();
            parent = encode_batch(&mut out, Lsn(first), 1, parent, &records);
            Bytes::from(out)
        })
        .collect()
}

fn formatted(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    disk
}

fn start(disk: &SimDisk) -> std::io::Result<(BatchStore, Boot, BootStats)> {
    BatchStore::boot(disk.dir(LOG), disk.dir(META))
}

/// Crashes the machine of `disk` with its writes not synced settled as
/// `faults` say.
fn cut(disk: &SimDisk, faults: Faults) {
    disk.set_faults(faults);
    disk.crash();
    disk.set_faults(Faults::default());
}

/// Appends batches 1 to `count` of `frames`, each to completion.
fn appended(store: &mut BatchStore, frames: &[Bytes], count: u64) {
    for (first, frame) in (1..=count).zip(frames) {
        let op = DiskOp::Append {
            first,
            frame: frame.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done, "batch {first}");
    }
}

/// Starts the store on `disk` and says what is wrong with what it found:
/// batches 1 to `durable` must each be whole, and the batch after them, if
/// its append was `on_its_way` when the power went, whole or gone. Then
/// the machine crashes again with every write that was not synced lost,
/// and the next start must find the same: what a start reports is durable.
/// Says whether the batch on its way, if any, was found whole.
fn judge(disk: &SimDisk, frames: &[Bytes], durable: u64, on_its_way: bool) -> Result<bool, String> {
    let (mut store, found, stats) = start(disk).map_err(|e| format!("the start failed: {e}"))?;
    let firsts: Vec<(u64, bool)> = found.batches.iter().map(|b| (b.first, b.intact)).collect();
    let whole = |last: u64| (1..=last).map(|first| (first, true)).collect::<Vec<_>>();
    let kept = on_its_way && firsts == whole(durable + 1);
    if stats.faulty > 0 || !(kept || firsts == whole(durable)) {
        let after = if on_its_way {
            format!(" and batch {} whole or gone", durable + 1)
        } else {
            String::new()
        };
        return Err(format!(
            "the start found {firsts:?} as (first, intact), {} faulty; batches 1 to {durable} \
             must be whole{after}",
            stats.faulty
        ));
    }
    for b in &found.batches {
        let frame = &frames[(b.first - 1) as usize];
        let hash = check_batch(frame).map(|h| h.hash()).ok();
        if b.header.map(|h| h.hash()) != hash {
            return Err(format!("batch {} was found with another header", b.first));
        }
        if store.run(DiskOp::Read { first: b.first }) != DiskDone::Read(Some(frame.clone())) {
            return Err(format!("batch {} reads back other than written", b.first));
        }
    }
    drop(store);
    cut(disk, way(0).1);
    match start(disk) {
        Ok((_, again, stats)) if again.batches == found.batches && stats.faulty == 0 => Ok(kept),
        Ok((_, again, _)) => Err(format!(
            "what the start reported was not durable: a crash after it left {:?}",
            again
                .batches
                .iter()
                .map(|b| (b.first, b.intact))
                .collect::<Vec<_>>()
        )),
        Err(e) => Err(format!("the start after the start failed: {e}")),
    }
}

/// What the cuts of one test found.
#[derive(Default)]
struct Tally {
    /// By the number of steps the operation on its way had taken when the
    /// power went: the cuts, and those that went wrong.
    by_steps: BTreeMap<u64, (u64, u64)>,
    /// The cuts after which the batch they found was whole: the cuts that
    /// tested something.
    kept: u64,
    torn_blocks: u64,
    wrong: Vec<String>,
}

impl Tally {
    fn judged(
        &mut self,
        disk: &SimDisk,
        frames: &[Bytes],
        durable: u64,
        steps: u64,
        on_its_way: bool,
        what: String,
    ) {
        let count = self.by_steps.entry(steps).or_default();
        count.0 += 1;
        match judge(disk, frames, durable, on_its_way) {
            Ok(kept) => self.kept += u64::from(kept),
            Err(why) => {
                count.1 += 1;
                self.wrong.push(format!("{what}: {why}"));
            }
        }
    }

    fn none_wrong(&self, what: &str) {
        let cuts: u64 = self.by_steps.values().map(|(cuts, _)| cuts).sum();
        let by_steps: Vec<String> = self
            .by_steps
            .iter()
            .map(|(steps, (cuts, wrong))| format!("with {steps} steps taken, {wrong} of {cuts}"))
            .collect();
        assert!(
            self.wrong.is_empty(),
            "of {cuts} power cuts {what}, {} left a batch faulty or lost one that was durable \
             ({}; {} blocks were left as noise in all):\n  {}",
            self.wrong.len(),
            by_steps.join(", "),
            self.torn_blocks,
            self.wrong.join("\n  ")
        );
        assert!(
            self.kept > 0,
            "no cut of {cuts} left the batch it found under its name: the case was never met"
        );
    }
}

#[test]
fn a_power_cut_at_any_step_of_an_append_leaves_every_durable_batch_whole_and_the_new_one_whole_or_gone()
 {
    const BEFORE: u64 = 3;
    let mut tally = Tally::default();
    for k in 0..4 {
        let (how, faults) = way(k);
        for seed in 0..seeds() {
            let size = SIZES[(seed % 4) as usize];
            let frames = frames(BEFORE + 1, size);
            // The power goes after `steps` steps of the next append, until
            // a cut finds it done.
            for steps in 0.. {
                let disk = formatted(10_000 * k as u64 + 100 * seed + steps);
                let (mut store, _, _) = start(&disk).unwrap();
                appended(&mut store, &frames, BEFORE);
                let mut pending = store.begin(DiskOp::Append {
                    first: BEFORE + 1,
                    frame: frames[BEFORE as usize].clone(),
                });
                let done = (0..steps).any(|_| match store.step(&mut pending) {
                    None => false,
                    Some(done) => {
                        assert_eq!(done, DiskDone::Done, "seed {seed}: the append failed");
                        true
                    }
                });
                drop(pending);
                drop(store);
                let torn = disk.stats().torn_blocks;
                cut(&disk, faults.clone());
                tally.torn_blocks += disk.stats().torn_blocks - torn;
                let durable = if done { BEFORE + 1 } else { BEFORE };
                let what = format!("seed {seed}, {size} bytes, {how}, {steps} steps taken");
                tally.judged(&disk, &frames, durable, steps, !done, what);
                if done {
                    break;
                }
            }
        }
    }
    tally.none_wrong("of an append on its way");
}

/// A start finds the batch of an append that a power cut stopped after its
/// first step, and the first sync of a file of the log that it makes, if
/// it makes one, fails: the machine goes down at once.
#[test]
fn a_power_cut_while_a_start_finds_an_append_cut_short_never_costs_its_batch() {
    let mut tally = Tally::default();
    for k in 0..4 {
        let (how, faults) = way(k);
        for seed in 0..seeds() {
            let size = SIZES[(seed % 4) as usize];
            let frames = frames(1, size);
            let disk = formatted(100_000 + 10_000 * k as u64 + seed);
            let (mut store, _, _) = start(&disk).unwrap();
            // An append takes its first step, in which it makes its batch
            // durable, and a power cut loses every write not synced.
            let mut pending = store.begin(DiskOp::Append {
                first: 1,
                frame: frames[0].clone(),
            });
            assert_eq!(store.step(&mut pending), None);
            drop(pending);
            drop(store);
            cut(&disk, way(0).1);
            // The start that follows syncs what it wrote to the batch's
            // file, if anything, and that sync fails: what it wrote is
            // settled as `faults` say, and the machine goes down.
            disk.set_faults(faults.clone());
            disk.fail_next_syncs_in(LOG, 1);
            let torn = disk.stats().torn_blocks;
            let started = start(&disk).is_ok();
            tally.torn_blocks += disk.stats().torn_blocks - torn;
            disk.fail_next_syncs_in(LOG, 0);
            cut(&disk, way(0).1);
            let what = format!("seed {seed}, {size} bytes, {how}, the start went on: {started}");
            tally.judged(&disk, &frames, 0, 1, true, what);
        }
    }
    tally.none_wrong("of a start that found an append cut short");
}
