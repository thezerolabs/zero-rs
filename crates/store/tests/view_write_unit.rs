//! The view store's journal never takes a record into a unit of its file
//! that holds bytes of a record already acknowledged: every record starts on
//! the file's write unit, so a crash that tears the record being written
//! leaves every acknowledged batch whole (D498).

use std::collections::BTreeMap;

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::Rng;
use zr_core::{Lsn, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

const DIR: &str = "view";

/// What a view holds: its entries and its checkpoint.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
struct Model {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: u64,
}

impl Model {
    fn apply(&mut self, batch: &ViewBatch, checkpoint: u64) {
        for (key, value) in &batch.puts {
            self.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
    }

    fn describe(&self) -> String {
        format!(
            "{} entries at checkpoint {}",
            self.entries.len(),
            self.checkpoint
        )
    }
}

fn read_back(store: &FileViewStore) -> Model {
    let mut entries = BTreeMap::new();
    store
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("scan");
    Model {
        entries,
        checkpoint: store.checkpoint().0,
    }
}

/// A disk whose files report the write unit `unit`, or the disk's own
/// (4 KiB) if `None`.
fn disk(seed: u64, unit: Option<usize>) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    if let Some(unit) = unit {
        disk.set_write_unit(unit);
    }
    disk
}

/// The next batch on top of `model`. Values are often longer than a sector,
/// and most records end inside one, where the next record would begin if
/// nothing kept them apart.
fn next_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    for _ in 0..rng.range(1, 4) {
        let len = match rng.below(5) {
            0 => rng.below(3000) as usize,
            _ => rng.below(200) as usize,
        };
        let mut value = vec![0u8; len];
        rng.fill(&mut value);
        let key = format!("key/{:02}", rng.below(20)).into_bytes();
        batch.put(key, value);
    }
    if rng.chance(1, 3) {
        batch.delete(format!("key/{:02}", rng.below(20)).into_bytes());
    }
    (batch, model.checkpoint + rng.below(2))
}

fn config_of(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: [16 << 10, 64 << 10, 1 << 20][(seed % 3) as usize],
        compact_ratio: 2,
        ..ViewConfig::default()
    }
}

/// Six rounds of opening the store and committing batches with the faults
/// `faults` on, each cut short by a crash at a step picked at random, often
/// between a record's write and its sync. Opening runs with the disk's
/// default faults. After each crash the store must hold every acknowledged
/// batch, and the batch in doubt whole or not at all; the first time it does
/// not is the error.
fn crash_run(seed: u64, unit: Option<usize>, faults: &Faults) -> Result<(), String> {
    let disk = disk(seed, unit);
    let config = config_of(seed);
    let mut rng = Rng::new(seed ^ 0x0516_0a2d);
    let mut acked = Model::default();
    let mut in_doubt: Option<Model> = None;
    for round in 0..6 {
        disk.set_faults(Faults::default());
        let at = rng.range(1, 80);
        let steps = {
            let disk = disk.clone();
            IoSteps::crash_at(at, move || disk.crash())
        };
        let mut store = match FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
            Ok(store) => store,
            Err(_) if steps.crashed() => continue,
            Err(e) => return Err(format!("round {round}: opening failed: {e}")),
        };
        let found = read_back(&store);
        if in_doubt.as_ref() == Some(&found) {
            acked = found;
        } else if found != acked {
            return Err(format!(
                "round {round}: the store holds {}, the acknowledged batches {}",
                found.describe(),
                acked.describe()
            ));
        }
        in_doubt = None;
        disk.set_faults(faults.clone());
        for _ in 0..30 {
            let (batch, checkpoint) = next_batch(&mut rng, &acked);
            match store.commit(&batch, Lsn(checkpoint)) {
                Ok(()) => acked.apply(&batch, checkpoint),
                Err(_) if steps.crashed() => {
                    let mut next = acked.clone();
                    next.apply(&batch, checkpoint);
                    in_doubt = Some(next);
                    break;
                }
                Err(e) => return Err(format!("round {round}: a commit failed: {e}")),
            }
        }
        if !steps.crashed() {
            disk.crash();
        }
    }
    disk.set_faults(Faults::default());
    let store = FileViewStore::open(disk.dir(DIR), config)
        .map_err(|e| format!("at the end: opening failed: {e}"))?;
    let found = read_back(&store);
    if found != acked && in_doubt.as_ref() != Some(&found) {
        return Err(format!(
            "at the end: the store holds {}, the acknowledged batches {}",
            found.describe(),
            acked.describe()
        ));
    }
    Ok(())
}

fn failures(seeds: std::ops::Range<u64>, unit: Option<usize>, faults: &Faults) -> Vec<String> {
    seeds
        .filter_map(|seed| {
            crash_run(seed, unit, faults)
                .err()
                .map(|e| format!("seed {seed}: {e}"))
        })
        .collect()
}

#[test]
fn every_record_starts_on_the_write_unit_and_rewrites_no_acknowledged_byte() {
    let disk = disk(1, None);
    let mut store = FileViewStore::open(disk.dir(DIR), config_of(0)).unwrap();
    let mut rng = Rng::new(7);
    let mut model = Model::default();
    for _ in 0..200 {
        let (batch, checkpoint) = next_batch(&mut rng, &model);
        store.commit(&batch, Lsn(checkpoint)).unwrap();
        model.apply(&batch, checkpoint);
        let journal = format!("view-{:020}.journal", store.generation());
        let len = disk.read_file(DIR, &journal).unwrap().len();
        assert_eq!(len % 4096, 0, "the journal is {len} bytes long");
    }
    assert!(store.generation() > 0, "the test must compact");
    assert_eq!(disk.stats().rewritten_sectors, 0);
    drop(store);
    let store = FileViewStore::open(disk.dir(DIR), config_of(0)).unwrap();
    assert_eq!(read_back(&store), model);
}

#[test]
fn acknowledged_batches_survive_crashes_that_scramble_sectors_on_the_default_unit() {
    let faults = Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let failed = failures(0..300, None, &faults);
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:#?}",
        failed.len()
    );
}

#[test]
fn acknowledged_batches_survive_crashes_that_tear_whole_blocks_on_the_default_unit() {
    let faults = Faults {
        crash_tear_block: (1, 1),
        ..Faults::default()
    };
    let failed = failures(0..300, None, &faults);
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:#?}",
        failed.len()
    );
}
