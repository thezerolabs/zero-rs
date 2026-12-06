//! Readers of a partition's tables through the runtime: a screen that
//! follows its own write waits for the position its command was accepted
//! at and reads the write; a wait past what the store has published is told
//! `Behind` when its time is up; the views are told the store closed once
//! the runtime stops.

use std::time::{Duration, Instant};

use zero_rs_runtime::{Outcome, Runtime};
use zr_core::{KeyRange, Lsn};
use zr_state::{Behind, ExpiredReason, Page, ReadError};
use zr_testkit::ledger::Ledger;
use zr_testkit::shelf::{COUNTS, Command, ITEMS, Shelf};

/// How long a screen waits for its own write.
const WAIT: Duration = Duration::from_millis(250);

fn shelf() -> Runtime<Shelf> {
    Runtime::builder(Shelf::new())
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime starts")
}

/// Puts `value` under `item` and returns the position it was accepted at.
fn put(runtime: &Runtime<Shelf>, item: &[u8], value: &[u8]) -> Lsn {
    let command = Command::Put {
        item: item.to_vec(),
        value: value.to_vec(),
    };
    match runtime.handle().command(item.to_vec(), command).wait() {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("the put was not accepted: {other:?}"),
    }
}

#[test]
fn wait_sees_own_write() {
    let runtime = shelf();
    let handle = runtime.handle();
    for n in 0..50u64 {
        let item = format!("item-{n:04}").into_bytes();
        let value = format!("value-{n}").into_bytes();
        let at = put(&runtime, &item, &value);
        let reader = handle
            .reader(handle.partition_of(&item))
            .expect("an application with tables has readers");
        let view = reader
            .wait(at, WAIT)
            .expect("the write is published in time");
        assert!(view.position() >= at);
        let mut out = Vec::new();
        assert!(
            view.get(ITEMS, &item, &mut out).unwrap(),
            "item {n} not read"
        );
        assert_eq!(out, value);
    }
    // Every item written is read by scans of the two partitions' tables.
    let mut read = 0;
    let mut page = Page::new(16, 1 << 12);
    for partition in 0..2 {
        let view = handle.reader(partition).unwrap().view().unwrap();
        let mut after: Option<Vec<u8>> = None;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages < 1_000, "the scan never ended");
            let done = view
                .scan(ITEMS, KeyRange::all(), after.as_deref(), &mut page)
                .unwrap();
            read += page.len();
            if done {
                break;
            }
            after = page.last_key().map(<[u8]>::to_vec);
        }
        let mut lanes = [0i128; 1];
        assert!(!view.count(COUNTS, b"none", &mut lanes).unwrap());
    }
    assert_eq!(read, 50);
    runtime.shutdown();
}

#[test]
fn a_wait_past_the_published_position_is_told_behind_at_its_timeout() {
    let runtime = shelf();
    let handle = runtime.handle();
    let item = b"item".to_vec();
    let at = put(&runtime, &item, b"one");
    let reader = handle.reader(handle.partition_of(&item)).unwrap();
    assert!(reader.wait(at, WAIT).is_ok());
    let timeout = Duration::from_millis(30);
    let start = Instant::now();
    let told = reader.wait(Lsn(at.0 + 1_000), timeout).unwrap_err();
    assert!(start.elapsed() >= timeout, "the wait ended before its time");
    match told {
        ReadError::Behind(Behind { reached }) => assert!(reached >= at, "reached {reached}"),
        other => panic!("a wait past the store was told {other:?}"),
    }
    runtime.shutdown();
}

#[test]
fn a_reader_is_given_only_for_a_partition_with_tables() {
    let runtime = shelf();
    assert!(runtime.handle().reader(0).is_some());
    assert!(runtime.handle().reader(2).is_none(), "no partition 2");
    runtime.shutdown();
    let plain = Runtime::builder(Ledger)
        .partitions(1)
        .memory()
        .start()
        .expect("the runtime starts");
    assert!(plain.handle().reader(0).is_none(), "no tables, no reader");
    plain.shutdown();
}

#[test]
fn the_views_are_told_the_store_closed_once_the_runtime_stops() {
    let runtime = shelf();
    let handle = runtime.handle();
    let item = b"item".to_vec();
    let at = put(&runtime, &item, b"one");
    let reader = handle.reader(handle.partition_of(&item)).unwrap();
    let view = reader.wait(at, WAIT).unwrap();
    runtime.shutdown();
    let mut out = Vec::new();
    match view.get(ITEMS, &item, &mut out) {
        Err(ReadError::Expired(expired)) => assert_eq!(expired.reason, ExpiredReason::Closed),
        other => panic!("a view after the stop read {other:?}"),
    }
    match reader.view() {
        Err(ReadError::Expired(expired)) => assert_eq!(expired.reason, ExpiredReason::Closed),
        other => panic!("a view taken after the stop gave {other:?}"),
    }
}
