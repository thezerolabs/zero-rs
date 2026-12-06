//! The memory view store's scan: what it allocates, that a commit does not
//! wait for its visitor, and what a scan of several pages shows.
//!
//! The last two tests time the scan and the commits made while scans run,
//! and print their figures (run with `--nocapture`). They assert nothing
//! about time. With `ZR_TIMING` set they fill a view of a million entries;
//! `ZR_MEM_SCAN_ENTRIES` sets another number, and otherwise they use a few
//! thousand, enough to check that they work.
//!
//! The allocator counts the counting thread's own allocations alone, but its
//! counter is one for the whole process, and the last two tests time what
//! they run, so every test here takes one lock first.

use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_store::MemViewStore;
use zr_base::alloc::Counting;
use zr_core::{Lsn, ViewBatch, ViewReader, ViewStore};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The bytes of a key and of a value in the view load of the benchmark.
const KEY: usize = 32;
const VALUE: usize = 200;

/// The order of the keys of a load.
#[derive(Clone, Copy, Debug)]
enum Order {
    Random,
    InOrder,
}

/// The splitmix64 mix: a one-to-one map of 64 bits that spreads them well.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The key of index `index`, as the benchmark's view load makes it: at
/// random, each eight bytes from a mix of the index; in order, the index
/// big-endian, then zeros.
fn key(order: Order, index: u64) -> [u8; KEY] {
    let mut key = [0; KEY];
    match order {
        Order::Random => {
            let mut x = index;
            for bytes in key.as_chunks_mut::<8>().0 {
                x = mix(x);
                *bytes = x.to_be_bytes();
            }
        }
        Order::InOrder => key[..8].copy_from_slice(&index.to_be_bytes()),
    }
    key
}

/// A view of `entries` entries of the load, committed in batches of 1,024
/// as a follower commits them.
fn filled(order: Order, entries: u64) -> MemViewStore {
    let mut store = MemViewStore::new();
    let mut batch = ViewBatch::new();
    let mut lsn = 0;
    for index in 0..entries {
        batch.put(key(order, index), vec![index as u8; VALUE]);
        if batch.puts.len() == 1024 || index + 1 == entries {
            lsn += 1;
            store.commit(&batch, Lsn(lsn)).unwrap();
            batch.clear();
        }
    }
    store
}

fn batch(puts: &[(&str, &[u8])], deletes: &[&str]) -> ViewBatch {
    let mut batch = ViewBatch::new();
    for &(key, value) in puts {
        batch.put(key, value);
    }
    for &key in deletes {
        batch.delete(key);
    }
    batch
}

/// A value so large that a page of a scan holds one such entry alone: two
/// would pass 64 KiB. It begins with `tag`.
fn large(tag: u8) -> Vec<u8> {
    let mut value = vec![b'.'; 40 * 1024];
    value[0] = tag;
    value
}

/// The keys `scan` visits under `prefix`, with the first byte of each value.
fn visited(reader: &dyn ViewReader, prefix: &[u8]) -> Vec<(String, u8)> {
    let mut seen = Vec::new();
    reader
        .scan(prefix, &mut |key, value| {
            seen.push((String::from_utf8(key.to_vec()).unwrap(), value[0]));
            true
        })
        .unwrap();
    seen
}

fn owned(pairs: &[(&str, u8)]) -> Vec<(String, u8)> {
    pairs
        .iter()
        .map(|&(key, tag)| (key.to_string(), tag))
        .collect()
}

#[test]
fn a_scan_allocates_a_few_times_however_many_entries_it_visits() {
    let _serial = serial();
    let entries = 100_000;
    let store = filled(Order::Random, entries);
    let mut visited = 0u64;
    let mut bytes = 0usize;
    ALLOCATOR.start_here();
    store
        .scan(b"", &mut |key, value| {
            visited += 1;
            bytes += key.len() + value.len();
            true
        })
        .unwrap();
    let allocations = ALLOCATOR.stop();
    assert_eq!(visited, entries);
    assert_eq!(bytes, entries as usize * (KEY + VALUE));
    println!(
        "a scan of {visited} entries made {allocations} allocations, {:.5} an entry",
        allocations as f64 / visited as f64
    );
    // Copying each entry out on its own would make two for each.
    assert!(
        allocations * 100 < visited,
        "a scan of {visited} entries made {allocations} allocations"
    );
}

#[test]
fn a_commit_completes_while_the_visitor_of_a_scan_of_the_same_view_sleeps() {
    let _serial = serial();
    let mut store = MemViewStore::new();
    store
        .commit(&batch(&[("a", b"1"), ("b", b"2")], &[]), Lsn(1))
        .unwrap();
    let reader = store.reader().expect("a memory view store has a reader");
    let (entered, has_entered) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let scanning = thread::spawn(move || {
        let mut seen = Vec::new();
        let mut waited_out = false;
        reader
            .scan(b"", &mut |key, _| {
                if seen.is_empty() {
                    entered.send(()).unwrap();
                    // Until the commit has returned or, if no commit can be
                    // made meanwhile, for long enough to show it.
                    waited_out = released.recv_timeout(Duration::from_secs(3)).is_err();
                }
                seen.push(key.to_vec());
                true
            })
            .unwrap();
        (seen, waited_out)
    });
    has_entered.recv().unwrap();
    store
        .commit(&batch(&[("c", b"3")], &["b"]), Lsn(2))
        .unwrap();
    let _ = release.send(());
    let (seen, waited_out) = scanning.join().unwrap();
    assert!(!waited_out, "the commit waited for the visitor of the scan");
    assert_eq!(
        seen,
        vec![b"a".to_vec(), b"b".to_vec()],
        "a scan that fits in one page shows the view as it was at one moment"
    );
    assert_eq!(store.checkpoint(), Lsn(2));
    assert_eq!(
        store.entries(),
        vec![
            (b"a".to_vec(), b"1".to_vec()),
            (b"c".to_vec(), b"3".to_vec())
        ]
    );
}

#[test]
fn a_commit_between_two_pages_shows_in_the_later_page_and_not_in_the_earlier_one() {
    let _serial = serial();
    let mut store = MemViewStore::new();
    let mut first = ViewBatch::new();
    for key in ["a", "b", "c", "e"] {
        first.put(key, large(b'1'));
    }
    store.commit(&first, Lsn(1)).unwrap();
    let reader = store.reader().expect("a memory view store has a reader");
    let mut seen = Vec::new();
    reader
        .scan(b"", &mut |key, value| {
            // The visitor is not under the lock: it can read the view it is
            // scanning, and a commit made meanwhile does not wait.
            assert_eq!(reader.get(key).unwrap().as_deref(), Some(value));
            if key == b"b" {
                let mut second = ViewBatch::new();
                for key in ["a", "d", "e"] {
                    second.put(key, large(b'2'));
                }
                second.delete("c");
                store.commit(&second, Lsn(2)).unwrap();
            }
            seen.push((String::from_utf8(key.to_vec()).unwrap(), value[0]));
            true
        })
        .unwrap();
    // What was visited before the batch is as it was, and what comes after
    // it in key order is as the batch left it.
    assert_eq!(
        seen,
        owned(&[("a", b'1'), ("b", b'1'), ("d", b'2'), ("e", b'2')])
    );
    assert_eq!(
        visited(&*reader, b""),
        owned(&[("a", b'2'), ("b", b'1'), ("d", b'2'), ("e", b'2')])
    );
}

#[test]
fn a_scan_goes_on_after_the_last_key_it_visited_when_a_commit_has_removed_that_key() {
    let _serial = serial();
    let mut store = MemViewStore::new();
    let mut first = ViewBatch::new();
    for key in ["a", "b", "c", "d"] {
        first.put(key, large(b'1'));
    }
    store.commit(&first, Lsn(1)).unwrap();
    let reader = store.reader().expect("a memory view store has a reader");
    let mut seen = Vec::new();
    reader
        .scan(b"", &mut |key, value| {
            if key == b"b" {
                // The key just visited goes, a key comes after it, and the
                // next one goes too.
                let mut second = ViewBatch::new();
                second.put("ba", large(b'2'));
                second.delete("b");
                second.delete("c");
                store.commit(&second, Lsn(2)).unwrap();
            }
            seen.push((String::from_utf8(key.to_vec()).unwrap(), value[0]));
            true
        })
        .unwrap();
    assert_eq!(
        seen,
        owned(&[("a", b'1'), ("b", b'1'), ("ba", b'2'), ("d", b'1')]),
        "no key is visited twice and none that was there throughout is missed"
    );
}

#[test]
fn a_scan_visits_each_entry_with_the_prefix_once_in_key_order_and_stops_when_told() {
    let _serial = serial();
    let mut store = MemViewStore::new();
    let mut puts = ViewBatch::new();
    let mut expected = Vec::new();
    for i in 0..60usize {
        let key = format!("{}/{i:02}", ["a", "b", "c"][i % 3]);
        // Mostly small values, so that a page holds many entries, and some
        // large ones, so that a scan takes several pages.
        let mut value = vec![b'x'; i * 7 % 23];
        if i % 10 == 4 {
            value = vec![b'y'; 30 * 1024];
        }
        puts.put(key.clone(), value.clone());
        expected.push((key, value));
    }
    expected.sort();
    store.commit(&puts, Lsn(1)).unwrap();

    let mut all = Vec::new();
    store
        .scan(b"", &mut |key, value| {
            all.push((String::from_utf8(key.to_vec()).unwrap(), value.to_vec()));
            true
        })
        .unwrap();
    assert_eq!(all, expected);

    let with_b: Vec<_> = expected
        .iter()
        .filter(|(key, _)| key.starts_with("b/"))
        .cloned()
        .collect();
    let mut found = Vec::new();
    store
        .scan(b"b/", &mut |key, value| {
            found.push((String::from_utf8(key.to_vec()).unwrap(), value.to_vec()));
            true
        })
        .unwrap();
    assert_eq!(found, with_b);

    // A visitor that says stop, whether in the middle of a page or at its
    // end, is not called again.
    for stop in 1..=expected.len() {
        let mut calls = 0;
        store
            .scan(b"", &mut |_, _| {
                calls += 1;
                calls < stop
            })
            .unwrap();
        assert_eq!(calls, stop);
    }
}

/// The number of entries for the timed tests.
fn timed_entries() -> u64 {
    if std::env::var_os("ZR_TIMING").is_some() {
        return 1_000_000;
    }
    std::env::var("ZR_MEM_SCAN_ENTRIES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(4_000)
}

/// How many scans each part of a timed test makes.
const SCANS: usize = 5;
/// The time from the start of one commit to the start of the next while
/// commits are timed.
const COMMIT_EVERY: Duration = Duration::from_micros(50);

/// The p50, the p99 and the longest of `times`, in microseconds.
fn spread(times: &mut [Duration]) -> (f64, f64, f64) {
    if times.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    times.sort_unstable();
    let at = |share: f64| {
        let index = ((times.len() as f64 * share).ceil() as usize).clamp(1, times.len()) - 1;
        times[index].as_secs_f64() * 1e6
    };
    (at(0.5), at(0.99), at(1.0))
}

/// Commits a batch of one put, of a key the view holds, every
/// [`COMMIT_EVERY`] until `done` says to stop, and returns how long each
/// commit took, from its call to its return.
fn commit_until(
    store: &mut MemViewStore,
    order: Order,
    lsn: &mut u64,
    done: &dyn Fn(usize) -> bool,
) -> Vec<Duration> {
    let mut one = ViewBatch::new();
    one.put(key(order, 0), vec![7; VALUE]);
    let mut times = Vec::with_capacity(1 << 20);
    let mut due = Instant::now();
    while !done(times.len()) {
        while Instant::now() < due {
            std::hint::spin_loop();
        }
        *lsn += 1;
        let start = Instant::now();
        store.commit(&one, Lsn(*lsn)).unwrap();
        times.push(start.elapsed());
        due += COMMIT_EVERY;
        let now = Instant::now();
        if due < now {
            due = now;
        }
    }
    times
}

/// Scans the whole view and returns how many entries it visited.
fn scan_all(reader: &dyn ViewReader) -> u64 {
    let mut visited = 0u64;
    let mut bytes = 0usize;
    reader
        .scan(b"", &mut |key, value| {
            visited += 1;
            bytes += key.len() + value.len();
            true
        })
        .unwrap();
    black_box(bytes);
    visited
}

/// Times [`SCANS`] scans of the whole view; then commits while
/// [`SCANS`] more scans run on another thread; then commits as many times
/// again with no scan. Prints one line of figures.
fn time_the_scan_and_the_commits_beside_it(order: Order) {
    let _serial = serial();
    let entries = timed_entries();
    let mut store = filled(order, entries);
    let reader = store.reader().expect("a memory view store has a reader");
    let mut lsn = entries.div_ceil(1024);

    let mut rates = Vec::new();
    for _ in 0..SCANS {
        let start = Instant::now();
        let visited = scan_all(&*reader);
        let took = start.elapsed();
        assert_eq!(visited, entries);
        rates.push(visited as f64 / took.as_secs_f64());
    }

    let scanning = Arc::new(AtomicBool::new(true));
    let scanner = {
        let reader = reader.clone();
        let scanning = scanning.clone();
        thread::spawn(move || {
            let start = Instant::now();
            for _ in 0..SCANS {
                assert_eq!(scan_all(&*reader), entries);
            }
            let took = start.elapsed();
            scanning.store(false, Ordering::Release);
            took
        })
    };
    let mut beside = commit_until(&mut store, order, &mut lsn, &|_| {
        !scanning.load(Ordering::Acquire)
    });
    let scans_took = scanner.join().unwrap();
    let commits = beside.len();
    let mut alone = commit_until(&mut store, order, &mut lsn, &|made| made >= commits);
    assert_eq!(store.len() as u64, entries);

    rates.sort_by(f64::total_cmp);
    let (p50, p99, max) = spread(&mut beside);
    let (alone_p50, alone_p99, alone_max) = spread(&mut alone);
    println!(
        "mem_scan order={order:?} entries={entries} scans={SCANS} \
         scan_per_s_median={:.0} scan_per_s_min={:.0} scan_per_s_max={:.0} \
         scans_beside_commits_s={:.3} commits_beside_scans={commits} \
         commit_us_p50={p50:.2} commit_us_p99={p99:.2} commit_us_max={max:.1} \
         alone_us_p50={alone_p50:.2} alone_us_p99={alone_p99:.2} alone_us_max={alone_max:.1}",
        rates[rates.len() / 2],
        rates[0],
        rates[rates.len() - 1],
        scans_took.as_secs_f64(),
    );
}

#[test]
fn the_scan_and_the_commits_beside_it_timed_with_keys_at_random() {
    time_the_scan_and_the_commits_beside_it(Order::Random);
}

#[test]
fn the_scan_and_the_commits_beside_it_timed_with_keys_in_order() {
    time_the_scan_and_the_commits_beside_it(Order::InOrder);
}
