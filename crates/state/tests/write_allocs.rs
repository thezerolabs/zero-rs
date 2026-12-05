//! What a write into the store in memory allocates.
//!
//! This binary counts allocations and the bytes in use through its global
//! allocator, so it holds a single test: another running beside it would
//! move the counts.

use std::sync::Arc;

use zero_rs_state::MemStore;
use zr_base::alloc::Counting;
use zr_core::{Lsn, StateStore, StateVersion, TableId, TableSpec};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

const A: TableId = TableId(1);

fn keys(seed: u64, n: usize) -> Vec<[u8; 16]> {
    let mut rng = zr_base::Rng::new(seed);
    (0..n)
        .map(|_| {
            let mut k = [0u8; 16];
            rng.fill(&mut k);
            k
        })
        .collect()
}

/// A store holding `warm` records of 32 bytes under `keys`, published.
fn warmed(keys: &[[u8; 16]]) -> (MemStore, u64) {
    let mut store = MemStore::new(&[TableSpec::records(A, "accounts")]);
    for (i, k) in keys.iter().enumerate() {
        store
            .record(Lsn(i as u64 + 1))
            .expect("a new position")
            .put(A, k, &[7u8; 32]);
    }
    store.publish();
    (store, keys.len() as u64)
}

/// `n` writes of `key(i)`, each a record of its own, a version published
/// every `every` writes (never if 0) and every version kept, so that
/// nothing the writes made is let go. Returns the allocations and the
/// bytes in use they added, each a write.
fn pass(
    store: &mut MemStore,
    lsn: &mut u64,
    n: usize,
    every: usize,
    key: impl Fn(usize) -> Vec<u8>,
) -> (f64, f64) {
    let keys: Vec<Vec<u8>> = (0..n).map(key).collect();
    let mut kept: Vec<Arc<dyn StateVersion>> =
        Vec::with_capacity(n.checked_div(every).map_or(0, |q| q + 1));
    let value = [9u8; 32];
    let bytes = ALLOCATOR.bytes();
    ALLOCATOR.start();
    for (i, k) in keys.iter().enumerate() {
        *lsn += 1;
        store
            .record(Lsn(*lsn))
            .expect("a new position")
            .put(A, k, &value);
        if every > 0 && i % every == every - 1 {
            kept.extend(store.publish());
        }
    }
    let allocations = ALLOCATOR.stop();
    let added = ALLOCATOR.bytes() as f64 - bytes as f64;
    drop(kept);
    (allocations as f64 / n as f64, added / n as f64)
}

/// The allocations of one write of a record already there, the first
/// after a publish, into a table of `n` records: those of the nodes it
/// copies.
fn first_after_a_publish(n: usize) -> u64 {
    let ks = keys(5, n);
    let (mut store, lsn) = warmed(&ks);
    ALLOCATOR.start();
    store
        .record(Lsn(lsn + 1))
        .expect("a new position")
        .put(A, &ks[n / 2], &[9u8; 32]);
    ALLOCATOR.stop()
}

/// Writes of records already there and of new keys, published every
/// thousand writes and never, into a table of a million records in a
/// release build (20,000 in a debug one): printed, for what a write
/// allocates and keeps.
#[test]
fn what_a_write_allocates() {
    // A node copied is two allocations: itself, with what a search reads
    // in it, and the bytes of its keys and values. A table of 16 records
    // is one leaf; one of 200 a node above a few leaves.
    assert_eq!(first_after_a_publish(16), 2, "a leaf copied");
    assert_eq!(first_after_a_publish(200), 4, "a leaf and the node above");
    let release = !cfg!(debug_assertions);
    let (warm, n) = if release {
        (1_000_000, 100_000)
    } else {
        (20_000, 5_000)
    };
    let ks = keys(1, warm);
    let (mut store, mut lsn) = warmed(&ks);
    let mut rng = zr_base::Rng::new(2);
    let picks: Vec<usize> = (0..n).map(|_| rng.below(warm as u64) as usize).collect();
    let fresh = keys(3, n);
    let over = |i: usize| ks[picks[i]].to_vec();
    let new = |i: usize| fresh[i][..8].to_vec();

    // The first pass after a publish copies each node it writes once; the
    // second writes the same records, into nodes no version shares.
    let (over_first, over_first_bytes) = pass(&mut store, &mut lsn, n, 0, over);
    let (over_never, over_never_bytes) = pass(&mut store, &mut lsn, n, 0, over);
    let (over_pub, over_pub_bytes) = pass(&mut store, &mut lsn, n, 1000, over);
    let (new_never, new_never_bytes) = pass(&mut store, &mut lsn, n, 0, new);
    let fresh2 = keys(4, n);
    let new2 = |i: usize| fresh2[i][..8].to_vec();
    let (new_pub, new_pub_bytes) = pass(&mut store, &mut lsn, n, 1000, new2);
    println!(
        "what a write allocates, {n} writes into a table of {warm} records, every version \
         kept: a record already there, the first pass after a publish {over_first:.3} \
         allocations and {over_first_bytes:.0} bytes kept a write, the same records again \
         {over_never:.3} and {over_never_bytes:.0}, published every 1000 writes {over_pub:.3} \
         and {over_pub_bytes:.0}; a new key, never published {new_never:.3} and \
         {new_never_bytes:.0}, published every 1000 writes {new_pub:.3} and {new_pub_bytes:.0}"
    );
    assert_eq!(
        over_never, 0.0,
        "a write in place, in nodes no version shares, allocates nothing"
    );
}
