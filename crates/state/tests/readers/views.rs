//! Views and streams: one position for every clone of a view, a stream
//! told its own last key, and the answers a view gives from its version.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use zero_rs_state::{ExpiredReason, KeyRange, Page, ReadError, View};
use zr_core::Lsn;

use crate::support::{AT, COUNTERS, EXPORT_HOLD, SCAN_HOLD, TABLE, VIEW_HOLD, World, key, value};

/// Records read, each a key and its value, in the order read.
type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// Reads `range` through `view` from after `after` to its end, in pages of
/// `size` records. Returns the records read, and the error that stopped
/// the stream, if any.
fn stream(
    view: &View,
    range: KeyRange<'_>,
    after: Option<Vec<u8>>,
    size: usize,
) -> (Records, Option<ReadError>) {
    let mut page = Page::new(size, 1 << 16);
    let mut cursor = after;
    let mut records = Vec::new();
    loop {
        match view.scan(TABLE, range, cursor.as_deref(), &mut page) {
            Ok(done) => {
                records.extend(
                    page.iter()
                        .map(|(key, value)| (key.to_vec(), value.to_vec())),
                );
                if let Some(last) = page.last_key() {
                    cursor = Some(last.to_vec());
                }
                if done {
                    return (records, None);
                }
            }
            Err(error) => return (records, Some(error)),
        }
    }
}

fn expired(error: Option<ReadError>) -> zero_rs_state::Expired {
    match error {
        Some(ReadError::Expired(expired)) => expired,
        other => panic!("expected the stream to be told it expired, got {other:?}"),
    }
}

#[test]
fn view_is_one_position() {
    let mut world = World::new();
    world.standby.fill(0..64);
    world.standby.add(b"total", &[5, -2]);
    let at = world.publish();
    let expected = world.standby.records();
    let view = world.reader.view().unwrap();
    assert_eq!(view.position(), at);

    // The store moves on: every key written again, the counter added to.
    for round in 0..4 {
        world.standby.fill(0..64);
        world.standby.add(b"total", &[1, 1]);
        world.standby.put(TABLE, &key(1_000 + round), b"new");
        world.publish();
    }
    assert!(world.reader.newest() > at);

    let mut out = Vec::new();
    for (key, value) in &expected {
        assert!(view.get(TABLE, key, &mut out).unwrap());
        assert_eq!(&out, value);
    }
    assert!(!view.get(TABLE, &key(1_000), &mut out).unwrap());
    let mut lanes = [0i128; 2];
    assert!(view.count(COUNTERS, b"total", &mut lanes).unwrap());
    assert_eq!(lanes, [5, -2]);
    assert!(!view.count(COUNTERS, b"none", &mut lanes).unwrap());
    assert_eq!(lanes, [0, 0]);
    let (records, error) = stream(&view, KeyRange::all(), None, 7);
    assert_eq!(error, None);
    assert_eq!(records, expected.into_iter().collect::<Vec<_>>());

    // A view taken now reads the newest position.
    let newest = world.reader.view().unwrap();
    assert_eq!(newest.position(), world.standby.position());
    assert!(newest.get(TABLE, &key(1_003), &mut out).unwrap());
    assert!(newest.count(COUNTERS, b"total", &mut lanes).unwrap());
    assert_eq!(lanes, [9, 2]);
}

#[test]
fn streams_of_one_query_share_one_position() {
    let mut world = World::new();
    world.standby.fill(0..4_000);
    world.publish();
    let expected = world.standby.records();
    let view = world.reader.view().unwrap();
    let mut cuts = Vec::new();
    view.splits(TABLE, KeyRange::all(), 8, &mut cuts).unwrap();
    assert_eq!(cuts.len(), 7);

    let streams: Vec<_> = (0..8)
        .map(|part| {
            let view = view.clone();
            let cuts = cuts.clone();
            thread::spawn(move || {
                let start = match part {
                    0 => Bound::Unbounded,
                    _ => Bound::Included(cuts[part - 1].as_slice()),
                };
                let end = cuts
                    .get(part)
                    .map_or(Bound::Unbounded, |cut| Bound::Excluded(cut.as_slice()));
                stream(&view, KeyRange::new(start, end), None, 16)
            })
        })
        .collect();
    // The standby writes every key again and publishes while the streams
    // read.
    let mut published = 0;
    while streams.iter().any(|stream| !stream.is_finished()) || published < 20 {
        let n = published % 4_000;
        world.standby.fill(n..n + 50);
        world.publish();
        published += 1;
    }
    let mut read = BTreeMap::new();
    for stream in streams {
        let (records, error) = stream.join().unwrap();
        assert_eq!(error, None);
        for (key, value) in records {
            assert!(read.insert(key, value).is_none(), "a key read twice");
        }
    }
    assert!(world.reader.newest() > view.position());
    assert_eq!(read, expected, "every stream read the view's one position");
}

#[test]
fn each_stream_resumes_from_its_own_last_key() {
    let mut world = World::new();
    world.standby.fill(0..100);
    world.publish();
    let view = world.reader.view().unwrap();
    let low = view.clone();
    let high = view.clone();
    let middle = key(50);
    let below = KeyRange::new(Bound::Included(b"key".as_slice()), Bound::Excluded(&middle));
    let above = KeyRange::starting_at(&middle);

    // Two pages of 8 each.
    let mut page = Page::new(8, 1 << 16);
    let mut cursors = [None::<Vec<u8>>, None];
    for (stream, (view, range)) in [(&low, below), (&high, above)].into_iter().enumerate() {
        for _ in 0..2 {
            assert!(
                !view
                    .scan(TABLE, range, cursors[stream].as_deref(), &mut page)
                    .unwrap()
            );
            cursors[stream] = page.last_key().map(<[u8]>::to_vec);
        }
    }
    assert_eq!(cursors, [Some(key(15)), Some(key(65))]);

    world.advance(VIEW_HOLD);
    assert_eq!(world.housekeep(), 1);
    drop(view);

    let mut read = Vec::new();
    for (stream, (view, range)) in [(&low, below), (&high, above)].into_iter().enumerate() {
        let (records, error) = stream_from(view, range, cursors[stream].clone());
        assert!(records.is_empty());
        let expired = expired(error);
        assert_eq!(expired.reason, ExpiredReason::Time);
        assert_eq!(
            expired.last_key, cursors[stream],
            "each stream is told its own last key"
        );
        // It goes on, on a new view, after its own last key.
        let again = world.reader.view().unwrap();
        let (records, error) = stream_from(&again, range, expired.last_key);
        assert_eq!(error, None);
        read.extend(records.into_iter().map(|(key, _)| key));
    }
    let mut expected: Vec<Vec<u8>> = (16..50).map(key).collect();
    expected.extend((66..100).map(key));
    assert_eq!(read, expected);
}

fn stream_from(
    view: &View,
    range: KeyRange<'_>,
    after: Option<Vec<u8>>,
) -> (Records, Option<ReadError>) {
    stream(view, range, after, 8)
}

#[test]
fn long_scan_is_told_expired() {
    let mut world = World::new();
    world.standby.fill(0..200);
    let checkpoint = world.publish_checkpoint();
    world.standby.fill(0..200);
    world.publish();
    let scan = world.reader.checkpoint_view(false).unwrap();
    let fresh = world.reader.view().unwrap();
    assert_eq!(scan.position(), checkpoint);
    assert_eq!(scan.deadline(), world.now() + SCAN_HOLD.as_nanos() as u64);
    assert_eq!(fresh.deadline(), world.now() + VIEW_HOLD.as_nanos() as u64);

    let mut page = Page::new(10, 1 << 16);
    let mut cursor: Option<Vec<u8>> = None;
    let mut pages = 0;
    // The fresh view's time passes; the long scan goes on.
    world.advance(VIEW_HOLD);
    world.housekeep();
    assert!(matches!(
        fresh.get(TABLE, AT, &mut Vec::new()),
        Err(ReadError::Expired(_))
    ));
    loop {
        if pages == 5 {
            world.advance(SCAN_HOLD);
            assert_eq!(world.housekeep(), 1);
        }
        match scan.scan(TABLE, KeyRange::all(), cursor.as_deref(), &mut page) {
            Ok(done) => {
                assert!(!done);
                for (key, value) in page.iter() {
                    if key != AT {
                        let n: u64 = std::str::from_utf8(&key[3..]).unwrap().parse().unwrap();
                        assert_eq!(value, value_at(n, checkpoint));
                    }
                }
                cursor = page.last_key().map(<[u8]>::to_vec);
                pages += 1;
            }
            Err(ReadError::Expired(expired)) => {
                assert_eq!(pages, 5);
                assert_eq!(expired.position, checkpoint);
                assert_eq!(expired.reason, ExpiredReason::Time);
                assert_eq!(expired.last_key, cursor);
                assert!(expired.last_key.is_some());
                return;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

/// The value the first fill of 0..200 wrote under record `n`, which the
/// checkpoint at `checkpoint` holds.
fn value_at(n: u64, checkpoint: Lsn) -> Vec<u8> {
    assert_eq!(checkpoint, Lsn(201));
    value(n, n + 1)
}

#[test]
fn positions_never_go_back() {
    let mut world = World::new();
    world.standby.fill(0..8);
    world.publish();
    world.publish_checkpoint();
    let stop = Arc::new(AtomicBool::new(false));
    // The store publishes only once every reader has taken a view, so that
    // each reads while it publishes however the threads are run.
    let started = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let reader = world.reader.clone();
            let (stop, started) = (Arc::clone(&stop), Arc::clone(&started));
            thread::spawn(move || {
                let (mut fresh, mut checkpoint) = (Lsn::ZERO, Lsn::ZERO);
                let mut taken = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(view) = reader.view() {
                        assert!(view.position() >= fresh, "a view of the newest went back");
                        fresh = view.position();
                        if taken == 0 {
                            started.fetch_add(1, Ordering::Relaxed);
                        }
                        taken += 1;
                    }
                    if let Ok(view) = reader.checkpoint_view(false) {
                        assert!(view.position() >= checkpoint, "a checkpoint view went back");
                        checkpoint = view.position();
                    }
                }
                (fresh, taken)
            })
        })
        .collect();
    while started.load(Ordering::Relaxed) < 4 {
        thread::yield_now();
    }
    for step in 0..3_000u64 {
        world.standby.fill(step % 8..step % 8 + 1);
        world.publish();
        if step % 100 == 0 {
            world.publish_checkpoint();
        }
    }
    stop.store(true, Ordering::Relaxed);
    for thread in threads {
        let (fresh, taken) = thread.join().unwrap();
        assert!(fresh <= world.standby.position());
        assert!(taken > 0);
    }
    // Across threads: a view taken after another was, by any thread, is
    // not older.
    let first = world.reader.view().unwrap();
    let reader = world.reader.clone();
    let later = thread::spawn(move || reader.view().unwrap().position())
        .join()
        .unwrap();
    assert!(later >= first.position());
}

#[test]
fn estimate_within_a_factor_of_two() {
    let mut world = World::new();
    world.standby.fill(0..10_000);
    world.publish();
    let view = world.reader.view().unwrap();
    for (from, to) in [(0, 10_000), (100, 200), (5_000, 9_000), (9_990, 10_000)] {
        let (low, high) = (key(from), key(to));
        let estimate = view
            .estimate(TABLE, KeyRange::between(&low, &high))
            .unwrap();
        let rows = to - from;
        assert!(
            estimate.rows >= rows / 2 && estimate.rows <= rows * 2,
            "{estimate:?} for {rows}"
        );
        let bytes = rows * (key(0).len() + value(0, 0).len()) as u64;
        assert!(
            estimate.bytes >= bytes / 2 && estimate.bytes <= bytes * 2,
            "{estimate:?} for {bytes}"
        );
    }
    assert_eq!(
        view.estimate(zero_rs_state::TableId(99), KeyRange::all()),
        Err(ReadError::Table(zero_rs_state::TableId(99)))
    );
}

#[test]
fn splits_cover_the_range_once() {
    let mut world = World::new();
    world.standby.fill(0..1_000);
    world.publish();
    let view = world.reader.view().unwrap();
    let (low, high) = (key(100), key(900));
    let ranges = [
        KeyRange::all(),
        KeyRange::between(&low, &high),
        KeyRange::starting_at(&high),
    ];
    let mut cuts = Vec::new();
    for range in ranges {
        let (whole, error) = stream(&view, range, None, 64);
        assert_eq!(error, None);
        for parts in 1..=9 {
            view.splits(TABLE, range, parts, &mut cuts).unwrap();
            assert!(cuts.len() < parts);
            assert!(cuts.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(cuts.iter().all(|cut| range.contains(cut)));
            assert!(cuts.iter().all(|cut| *cut != whole[0].0));
            // The runs between the cuts, read one after the other, read
            // the range once.
            let mut read = Vec::new();
            for run in 0..=cuts.len() {
                let start = match run {
                    0 => range.start(),
                    _ => Bound::Included(cuts[run - 1].as_slice()),
                };
                let end = cuts
                    .get(run)
                    .map_or(range.end(), |cut| Bound::Excluded(cut.as_slice()));
                let (records, error) = stream(&view, KeyRange::new(start, end), None, 64);
                assert_eq!(error, None);
                read.extend(records);
            }
            assert_eq!(read, whole, "{parts} parts");
        }
    }
}

#[test]
fn a_view_keeps_its_deadline_by_kind() {
    let mut world = World::new();
    world.standby.fill(0..4);
    world.publish_checkpoint();
    world.publish();
    world.advance(std::time::Duration::from_millis(3));
    let now = world.now();
    let fresh = world.reader.view().unwrap();
    let scan = world.reader.checkpoint_view(false).unwrap();
    let export = world.reader.checkpoint_view(true).unwrap();
    assert_eq!(fresh.deadline(), now + VIEW_HOLD.as_nanos() as u64);
    assert_eq!(scan.deadline(), now + SCAN_HOLD.as_nanos() as u64);
    assert_eq!(export.deadline(), now + EXPORT_HOLD.as_nanos() as u64);
    // A clone keeps the deadline of the view it was made from.
    world.advance(std::time::Duration::from_millis(3));
    assert_eq!(fresh.clone().deadline(), fresh.deadline());
    assert_eq!(world.reader.view().unwrap().deadline(), fresh.deadline());
}
