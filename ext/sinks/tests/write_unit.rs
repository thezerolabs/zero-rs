//! The sink never appends into a unit of its file that holds bytes of a
//! line already acknowledged: every batch, and the header of every file,
//! ends on the write unit of the directory's files, so a crash that tears
//! the batch being written leaves every acknowledged record whole and every
//! file readable (D498).

mod common;

use common::Rec;
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::Sink;
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

const DIR: &str = "sink";
const RECORDS: u64 = 400;

/// Records at positions 1, 2, 3 and so on of partition 0, most short enough
/// to end inside a sector, some long enough to cross one.
fn log(rng: &mut Rng) -> Vec<Rec> {
    (1..=RECORDS)
        .map(|lsn| match rng.below(4) {
            0 => {
                let mut raw = vec![0u8; rng.below(900) as usize];
                rng.fill(&mut raw);
                Rec::new(0, lsn, &raw[..raw.len().min(8)], &[&raw])
            }
            _ => Rec::plain(0, lsn),
        })
        .collect()
}

fn config() -> JsonlConfig {
    let mut config = JsonlConfig::new(DIR);
    config.max_file_bytes = 16 << 10;
    config
}

/// The sink's files on the disk as they are now, lowest number first.
fn files(disk: &SimDisk) -> Vec<(u64, Vec<u8>)> {
    let mut files: Vec<(u64, Vec<u8>)> = disk
        .dir(DIR)
        .list()
        .unwrap()
        .iter()
        .filter_map(|name| {
            let number = common::number_of("facts", name)?;
            Some((number, disk.read_file(DIR, name)?))
        })
        .collect();
    files.sort();
    files
}

/// Whether the files read back, the way any reader of JSON would, as the
/// records of `log` up to `position`.
fn hold(disk: &SimDisk, log: &[Rec], position: u64) -> Result<(), String> {
    let files = files(disk);
    let records = std::panic::catch_unwind(|| common::read_files(&files))
        .map_err(|_| format!("the files do not read back ({} of them)", files.len()))?;
    let held = common::of_partition(&records, 0);
    if held != log[..position as usize] {
        return Err(format!(
            "the files hold {} records, not the {position} of the position",
            held.len()
        ));
    }
    Ok(())
}

#[test]
fn every_batch_ends_on_the_write_unit_and_rewrites_no_acknowledged_byte() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let mut rng = Rng::new(5);
    let log = log(&mut rng);
    let mut sink = JsonlSink::open_in(disk.dir(DIR), config()).unwrap();
    let mut at = 0;
    while at < RECORDS {
        let to = (at + rng.range(1, 6)).min(RECORDS);
        common::deliver(&mut sink, &log[at as usize..to as usize]).unwrap();
        at = to;
        let (number, bytes) = files(&disk).pop().unwrap();
        assert_eq!(
            bytes.len() % 4096,
            0,
            "file {number} is {} bytes long",
            bytes.len()
        );
    }
    assert!(sink.file_number() > 3, "the test must begin new files");
    assert_eq!(disk.stats().rewritten_sectors, 0);
    drop(sink);
    let mut sink = JsonlSink::open_in(disk.dir(DIR), config()).unwrap();
    assert_eq!(sink.position(0).unwrap().0, RECORDS);
    hold(&disk, &log, RECORDS).unwrap();
}

/// Eight rounds of opening the sink and delivering batches with the faults
/// `faults` on, each cut short by a crash at a step picked at random, often
/// between a batch's write and its sync. Opening runs with the disk's
/// default faults. After each crash the files must read back, and hold
/// every record acknowledged; the first time they do not is the error.
fn crash_run(seed: u64, faults: &Faults) -> Result<(), String> {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut rng = Rng::new(seed ^ 0x51_4e);
    let log = log(&mut rng);
    let mut acked = 0;
    for round in 0..8 {
        disk.set_faults(Faults::default());
        let at = rng.range(1, 40);
        let steps = {
            let disk = disk.clone();
            IoSteps::crash_at(at, move || disk.crash())
        };
        let mut sink = match JsonlSink::open_in(steps.wrap(disk.dir(DIR)), config()) {
            Ok(sink) => sink,
            Err(_) if steps.crashed() => continue,
            Err(error) => return Err(format!("round {round}: the sink does not open: {error}")),
        };
        let mut position = sink.position(0).map_err(|e| e.0)?.0;
        if position < acked {
            return Err(format!(
                "round {round}: the sink is at {position}, acknowledged up to {acked}"
            ));
        }
        hold(&disk, &log, position).map_err(|e| format!("round {round}: {e}"))?;
        disk.set_faults(faults.clone());
        while position < RECORDS {
            let to = (position + rng.range(1, 6)).min(RECORDS);
            match common::deliver(&mut sink, &log[position as usize..to as usize]) {
                Ok(()) => {
                    position = to;
                    acked = to;
                }
                Err(_) if steps.crashed() => break,
                Err(error) => return Err(format!("round {round}: a delivery failed: {error}")),
            }
        }
        drop(sink);
        if !steps.crashed() {
            disk.crash();
        }
    }
    disk.set_faults(Faults::default());
    let mut sink = JsonlSink::open_in(disk.dir(DIR), config())
        .map_err(|error| format!("at the end: the sink does not open: {error}"))?;
    let position = sink.position(0).map_err(|e| e.0)?.0;
    if position < acked {
        return Err(format!(
            "at the end: the sink is at {position}, acknowledged up to {acked}"
        ));
    }
    hold(&disk, &log, position).map_err(|e| format!("at the end: {e}"))
}

#[test]
fn acknowledged_records_survive_crashes_that_scramble_sectors_on_the_default_unit() {
    let faults = Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let failed: Vec<String> = (0..200)
        .filter_map(|seed| {
            crash_run(seed, &faults)
                .err()
                .map(|e| format!("seed {seed}: {e}"))
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:#?}",
        failed.len()
    );
}
