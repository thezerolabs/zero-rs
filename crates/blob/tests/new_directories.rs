//! The subdirectories the file blob store makes are there after a crash.
//!
//! A new directory is on the disk only once the directory it was made in
//! has been synced. Until then a crash of the machine can take it, and every
//! blob in it with it, however well the blob's file and the subdirectory
//! itself were synced. The disk here loses every such directory at every
//! crash.

use zero_rs_blob::FileBlobStore;
use zr_base::Rng;
use zr_core::{BlobRef, BlobStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

/// The seeds every case here is run over.
const SEEDS: std::ops::Range<u64> = 0..64;
/// The store's directory. One that [`SimDisk::dir`] gives is there from the
/// start, as a directory made before the program ran.
const DIR: &str = "blobs";
/// The subdirectories of a store: `00` to `ff`, by first byte of the hash.
const SHARDS: usize = 256;

/// A disk that loses, at a crash, every directory made in one that was not
/// synced since.
fn disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        crash_lose_dir: (1, 1),
        ..Faults::default()
    });
    disk
}

fn put(store: &mut FileBlobStore, content: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, content).unwrap();
    store.finish(id).unwrap()
}

fn get(store: &FileBlobStore, blob: &BlobRef) -> Vec<u8> {
    let mut buf = vec![0u8; blob.len as usize + 10];
    let n = store.read(blob, 0, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

/// Puts a blob of a length drawn from `rng` in a store opened on `disk`,
/// crashes the machine, and checks that the blob's subdirectory and the
/// blob are there.
fn put_and_crash(disk: &SimDisk, rng: &mut Rng, what: &str) {
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let mut content = vec![0u8; rng.range(1, 100_000) as usize];
    rng.fill(&mut content);
    let blob = put(&mut store, &content);
    drop(store);
    disk.crash();
    let shard = format!("{DIR}/{}", &blob.hex()[..2]);
    assert!(disk.is_dir(&shard), "{what}: {shard} went at the crash");
    assert_eq!(disk.stats().lost_dirs, 0, "{what}");
    let store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    assert!(store.contains(&blob).unwrap(), "{what}");
    assert_eq!(get(&store, &blob), content, "{what}");
}

#[test]
fn the_subdirectories_of_a_store_that_was_opened_are_there_after_a_crash() {
    for seed in SEEDS {
        let disk = disk(seed);
        drop(FileBlobStore::new(disk.dir(DIR)).unwrap());
        disk.crash();
        for index in 0..SHARDS {
            assert!(
                disk.is_dir(&format!("{DIR}/{index:02x}")),
                "seed {seed}: {index:02x} went at the crash"
            );
        }
        assert_eq!(disk.stats().lost_dirs, 0, "seed {seed}");
    }
}

#[test]
fn a_blob_that_a_new_store_reported_durable_is_there_after_a_crash() {
    for seed in SEEDS {
        let disk = disk(seed);
        let mut rng = Rng::new(seed);
        put_and_crash(&disk, &mut rng, &format!("seed {seed}"));
    }
}

#[test]
fn a_blob_put_after_the_first_opening_was_cut_short_is_there_after_a_crash() {
    // The steps of a first opening, to pick where the process dies.
    let steps = IoSteps::new();
    drop(FileBlobStore::new(steps.wrap(disk(0).dir(DIR))).unwrap());
    let count = steps.count();
    assert!(count > SHARDS as u64, "{count} steps to open a new store");
    // Each seed picks its own step. One more case dies at the last step,
    // the sync of the store's directory once every subdirectory is made,
    // which the seeds pick only now and then.
    let cuts = SEEDS
        .map(|seed| (seed, None))
        .chain([(SEEDS.start, Some(count))]);
    for (seed, last) in cuts {
        let disk = disk(seed);
        let mut rng = Rng::new(seed);
        // The process dies before that step, with some of the subdirectories
        // made and nothing synced above them; the machine stays up.
        let at = last.unwrap_or_else(|| 1 + rng.below(count));
        let dying = disk.clone();
        let steps = IoSteps::crash_at(at, move || dying.crash_process());
        assert!(FileBlobStore::new(steps.wrap(disk.dir(DIR))).is_err());
        assert!(steps.crashed(), "seed {seed}");
        put_and_crash(
            &disk,
            &mut rng,
            &format!("seed {seed}, cut short at step {at}"),
        );
    }
}
