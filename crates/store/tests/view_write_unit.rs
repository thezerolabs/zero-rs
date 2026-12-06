//! The view store's journal never takes a record into a unit of its file
//! that holds bytes of a record already acknowledged: every record starts on
//! the file's write unit, so a crash that tears the record being written
//! leaves every acknowledged batch whole (D501).

use std::collections::BTreeMap;

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::{Rng, crc32c};
use zr_core::{Lsn, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

const DIR: &str = "view";
/// The empty file that an open store keeps in its directory.
const MARK: &str = "view.open";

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

/// A record as the journal format lays it out, at `offset` of the journal
/// of `generation`, with one put at `checkpoint`.
fn record(generation: u64, offset: u64, checkpoint: u64, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&checkpoint.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
    payload.extend_from_slice(key);
    payload.extend_from_slice(value);
    let mut record = Vec::new();
    record.extend_from_slice(b"ZRVR");
    record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    record.extend_from_slice(&crc32c(&payload).to_le_bytes());
    let mut covered = Vec::new();
    covered.extend_from_slice(&generation.to_le_bytes());
    covered.extend_from_slice(&offset.to_le_bytes());
    covered.extend_from_slice(&record);
    record.extend_from_slice(&crc32c(&covered).to_le_bytes());
    record.extend_from_slice(&payload);
    record
}

fn journal_name(generation: u64) -> String {
    format!("view-{generation:020}.journal")
}

fn base_name(generation: u64) -> String {
    format!("view-{generation:020}.base")
}

fn names(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    names
}

/// A journal is laid out on a unit smaller than the one its directory's
/// files now report, as every journal of version 1 is (0.2.0 wrote its
/// records back to back), takes no more records. Opening it leaves its file
/// as it was; the first commit moves the store to the next generation, so
/// that the journal's records go into a base file and the commit's record
/// into a journal laid out on the unit.
#[test]
fn a_journal_of_version_1_takes_no_more_records() {
    let disk = disk(3, None);
    let mut journal = Vec::new();
    journal.extend_from_slice(b"ZRVJ");
    journal.extend_from_slice(&1u32.to_le_bytes());
    journal.extend_from_slice(&0u64.to_le_bytes());
    let crc = crc32c(&journal);
    journal.extend_from_slice(&crc.to_le_bytes());
    let mut model = Model::default();
    for i in 0..3u64 {
        let key = format!("key/{i}").into_bytes();
        let value = vec![b'a' + i as u8; 50 + i as usize];
        let at = journal.len() as u64;
        journal.extend(record(0, at, i + 1, &key, &value));
        let mut batch = ViewBatch::new();
        batch.put(key, value);
        model.apply(&batch, i + 1);
    }
    {
        let dir = disk.dir(DIR);
        let mut file = dir.create(&journal_name(0)).unwrap();
        file.write_at(0, &journal).unwrap();
        file.sync().unwrap();
        dir.sync().unwrap();
    }
    let mut store = FileViewStore::open(disk.dir(DIR), ViewConfig::default()).unwrap();
    assert_eq!(read_back(&store), model);
    assert_eq!(
        store.generation(),
        0,
        "the open moved to another generation"
    );
    assert_eq!(names(&disk), vec![journal_name(0), MARK.to_string()]);
    assert_eq!(
        disk.read_file(DIR, &journal_name(0)).unwrap(),
        journal,
        "the open changed the journal"
    );
    let (batch, checkpoint) = next_batch(&mut Rng::new(1), &model);
    store.commit(&batch, Lsn(checkpoint)).unwrap();
    model.apply(&batch, checkpoint);
    assert_eq!(
        store.generation(),
        1,
        "the commit did not move to the next generation"
    );
    assert_eq!(
        names(&disk),
        vec![base_name(1), journal_name(1), MARK.to_string()]
    );
    let journal = disk.read_file(DIR, &journal_name(1)).unwrap();
    assert_eq!(journal[4..8], 2u32.to_le_bytes());
    assert_eq!(journal.len(), 2 * 4096);
    drop(store);
    let store = FileViewStore::open(disk.dir(DIR), ViewConfig::default()).unwrap();
    assert_eq!(store.generation(), 1);
    assert_eq!(read_back(&store), model);
}

/// The same for a journal laid out on a unit smaller than the directory's
/// files report now: the open leaves it as it was, and the first commit
/// moves to the next generation. One laid out on a larger unit keeps it, and
/// takes more records on it.
#[test]
fn a_journal_on_a_smaller_unit_takes_no_more_records_and_one_on_a_larger_unit_keeps_it() {
    for (made, now, generation) in [(512, 4096, 1), (8192, 4096, 0)] {
        let disk = disk(4, Some(made));
        let mut store = FileViewStore::open(disk.dir(DIR), ViewConfig::default()).unwrap();
        let mut rng = Rng::new(9);
        let mut model = Model::default();
        for _ in 0..3 {
            let (batch, checkpoint) = next_batch(&mut rng, &model);
            store.commit(&batch, Lsn(checkpoint)).unwrap();
            model.apply(&batch, checkpoint);
        }
        drop(store);
        disk.set_write_unit(now);
        let files = |disk: &SimDisk| {
            names(disk)
                .into_iter()
                .map(|name| {
                    let bytes = disk.read_file(DIR, &name).unwrap();
                    (name, bytes)
                })
                .collect::<Vec<_>>()
        };
        // The open adds its mark, an empty file, and changes nothing else.
        let mut before = files(&disk);
        before.push((MARK.to_string(), Vec::new()));
        before.sort();
        let mut store = FileViewStore::open(disk.dir(DIR), ViewConfig::default()).unwrap();
        assert_eq!(read_back(&store), model, "made on {made}");
        assert_eq!(store.generation(), 0, "made on {made}");
        assert!(
            files(&disk) == before,
            "made on {made}: the open changed the files"
        );
        let (batch, checkpoint) = next_batch(&mut rng, &model);
        store.commit(&batch, Lsn(checkpoint)).unwrap();
        model.apply(&batch, checkpoint);
        assert_eq!(store.generation(), generation, "made on {made}");
        let len = disk
            .read_file(DIR, &journal_name(generation))
            .unwrap()
            .len();
        let unit = made.max(now);
        assert_eq!(
            len % unit,
            0,
            "made on {made}: the journal is {len} bytes long"
        );
        drop(store);
        let store = FileViewStore::open(disk.dir(DIR), ViewConfig::default()).unwrap();
        assert_eq!(read_back(&store), model, "made on {made}");
    }
}
