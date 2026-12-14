//! The secret a view's journal is sealed under when the configuration sets
//! none (D-L5A-3): a new view draws one at random and records it, so that
//! bytes an application writes in a value cannot pass for a record of its
//! journal.

use std::sync::Arc;

use zero_rs_store::dview::manifest::{parse_manifest_name, read_manifest_header};
use zero_rs_store::dview::{DiskViewConfig, DiskViewStore};
use zr_core::{Lsn, Records, ViewBatch, ViewStore};
use zr_io::{Dir, SimClock, SimDisk};
use zr_wal::segments::{Layout, encode_replica_frame};
use zr_wal::{LogSecret, encode_batch};

const UNIT: usize = 4096;

fn config() -> DiskViewConfig {
    DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        app_version: "1.0.0".into(),
        cluster: 7,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 64 * UNIT as u64,
        ..DiskViewConfig::default()
    }
}

fn open(disk: &SimDisk, dir: &str) -> DiskViewStore {
    DiskViewStore::open_runs_with_clock(disk.dir(dir), config(), Arc::new(disk.clock()))
        .expect("open_runs")
}

fn put(key: &[u8], value: &[u8]) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(key.to_vec(), value.to_vec());
    batch
}

/// The journal secret the newest manifest in `dir` records.
fn recorded_secret(dir: &dyn Dir) -> u64 {
    let newest = dir
        .list()
        .unwrap()
        .iter()
        .filter_map(|name| parse_manifest_name(name))
        .max()
        .expect("a manifest");
    let header = read_manifest_header(dir, newest).unwrap();
    u64::from_le_bytes(header.journal_secret[0..8].try_into().unwrap())
}

#[test]
fn two_views_made_under_the_default_draw_different_secrets_that_are_not_zero() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let mut secrets = Vec::new();
    for dir in ["a", "b"] {
        let mut store = open(&disk, dir);
        store.commit(&put(b"k", b"v"), Lsn(1)).unwrap();
        drop(store);
        secrets.push(recorded_secret(&*disk.dir(dir)));
        // Opened again under the default, the view keeps its secret and
        // what it holds.
        let store = open(&disk, dir);
        assert_eq!(store.damage(), None);
        assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
        drop(store);
        assert_eq!(recorded_secret(&*disk.dir(dir)), secrets[secrets.len() - 1]);
    }
    assert!(secrets.iter().all(|s| *s != 0), "secret 0: {secrets:x?}");
    assert_ne!(secrets[0], secrets[1]);
}

/// A record sealed under secret 0, as a journal of a view made under the
/// old default seals it, whose view no journal has: a walk that takes it
/// as a record finds the journal damaged.
fn forged_frame() -> Vec<u8> {
    let mut records = Records::new();
    records.push(&[0u8; 64]);
    let mut batch = Vec::new();
    encode_batch(&mut batch, Lsn(2), 0, 0, &records);
    let layout = Layout::new(UNIT as u32, LogSecret::new(0)).unwrap();
    let mut frame = Vec::new();
    encode_replica_frame(&mut frame, layout, &batch).unwrap();
    assert_eq!(frame.len() % UNIT, 0);
    frame
}

#[test]
fn a_record_sealed_under_secret_0_in_a_value_of_a_torn_commit_is_passed_over() {
    let disk = SimDisk::new(2, SimClock::new(0));
    let mut store = open(&disk, "v");
    store.commit(&put(b"a", b"1"), Lsn(1)).unwrap();
    // The value of the first put of a record starts 76 bytes and its key
    // into the record's frame, which starts a unit after the mark the
    // write begins with: the forged record starts a unit into the frame.
    let forged = forged_frame();
    let mut value = vec![0x5au8; UNIT - 76 - 1];
    value.extend_from_slice(&forged);
    store.commit(&put(b"b", &value), Lsn(2)).unwrap();
    drop(store);

    // The write of that commit torn by a crash: its first two units, the
    // mark and the first unit of the frame, never reached the disk, and the
    // units after them did.
    let journal = disk.dir("v/journal");
    let name = journal
        .list()
        .unwrap()
        .into_iter()
        .find(|name| name.ends_with(".jseg"))
        .expect("a segment of the journal");
    let mut file = journal.open(&name).unwrap();
    let len = file.len().unwrap() as usize;
    let mut bytes = vec![0u8; len];
    assert_eq!(file.read_at(0, &mut bytes).unwrap(), len);
    let at = (0..len / UNIT)
        .find(|u| bytes[u * UNIT..].starts_with(&forged[..UNIT]))
        .expect("the forged record on a unit of the journal");
    file.write_at(((at - 2) * UNIT) as u64, &vec![0u8; 2 * UNIT])
        .unwrap();
    file.sync().unwrap();
    drop(file);

    // The view finds its journal ending at the first commit: the forged
    // record is not taken, as a record or as damage.
    let store = open(&disk, "v");
    assert_eq!(store.damage(), None);
    assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()));
    assert_eq!(store.get(b"b").unwrap(), None);
    assert_eq!(store.checkpoint(), Lsn(1));
}
