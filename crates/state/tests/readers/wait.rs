//! Waiting for a position: met at once when it is published, met when the
//! store publishes it, told `Behind` when the time is up, ended by a close,
//! and the publisher woken by a reader that starts to wait.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_state::{Behind, ExpiredReason, ReadError};
use zr_core::Lsn;

use crate::support::{AT, TABLE, VIEW_HOLD, World, key, value};

/// Far longer than any wait in these tests should take: a wait that runs
/// into it shows that nothing woke it.
const LONG: Duration = Duration::from_secs(30);

/// Waits until `readers` says a reader waits, or `LONG` has passed.
fn until_waiting(world: &World) -> bool {
    let start = Instant::now();
    while !world.readers.waiting() {
        if start.elapsed() > LONG {
            return false;
        }
        thread::sleep(Duration::from_micros(100));
    }
    true
}

#[test]
fn a_wait_for_a_position_published_gives_a_view_at_once() {
    let mut world = World::new();
    world.standby.fill(0..8);
    let at = world.publish();
    let view = world.reader.wait(at, LONG).unwrap();
    assert_eq!(view.position(), at);
    let mut out = Vec::new();
    assert!(view.get(TABLE, AT, &mut out).unwrap());
    assert_eq!(out, at.0.to_le_bytes());
    // An older position is met by the newest version.
    let view = world.reader.wait(Lsn(1), Duration::ZERO).unwrap();
    assert_eq!(view.position(), at);
    assert!(!world.readers.waiting());
}

#[test]
fn a_wait_sees_its_own_write_once_the_store_publishes_it() {
    let mut world = World::new();
    world.standby.fill(0..8);
    let before = world.publish();
    let written = Lsn(before.0 + 1);
    let reader = world.reader.clone();
    let waiter = thread::spawn(move || {
        let view = reader.wait(written, LONG)?;
        let woken = Instant::now();
        let mut out = Vec::new();
        view.get(TABLE, &key(100), &mut out)?;
        Ok::<_, ReadError>((view.position(), out, woken))
    });
    assert!(until_waiting(&world), "the reader never started to wait");
    // The write the reader waits for, then the publish that shows it.
    world.standby.put(TABLE, &key(100), &value(100, written.0));
    let published = Instant::now();
    assert_eq!(world.publish(), written);
    let (position, out, woken) = waiter.join().unwrap().unwrap();
    // Woken by the publish, not by the end of its time.
    assert!(
        woken.duration_since(published) < LONG / 2,
        "the publish did not wake the wait"
    );
    assert_eq!(position, written);
    assert_eq!(out, value(100, written.0));
    assert!(!world.readers.waiting());
}

#[test]
fn a_wait_past_the_newest_position_is_told_behind_when_its_time_is_up() {
    let mut world = World::new();
    world.standby.fill(0..8);
    let at = world.publish();
    let timeout = Duration::from_millis(50);
    let start = Instant::now();
    let told = world.reader.wait(Lsn(at.0 + 5), timeout).unwrap_err();
    assert!(start.elapsed() >= timeout, "the wait ended before its time");
    assert_eq!(told, ReadError::Behind(Behind { reached: at }));
    assert!(!world.readers.waiting());
    // With no time at all it looks once.
    let told = world
        .reader
        .wait(Lsn(at.0 + 1), Duration::ZERO)
        .unwrap_err();
    assert_eq!(told, ReadError::Behind(Behind { reached: at }));
    assert_eq!(world.reader.newest(), at);
}

#[test]
fn a_wait_before_the_first_publish_is_told_behind_at_the_start() {
    let world = World::new();
    let told = world
        .reader
        .wait(Lsn(1), Duration::from_millis(5))
        .unwrap_err();
    assert_eq!(told, ReadError::Behind(Behind { reached: Lsn::ZERO }));
}

#[test]
fn closing_the_store_ends_a_wait_and_tells_it_so() {
    let mut world = World::new();
    world.standby.fill(0..8);
    let at = world.publish();
    let reader = world.reader.clone();
    let waiter = thread::spawn(move || {
        let start = Instant::now();
        (reader.wait(Lsn(at.0 + 1), LONG), start.elapsed())
    });
    assert!(until_waiting(&world), "the reader never started to wait");
    world.readers.close();
    let (told, took) = waiter.join().unwrap();
    assert!(took < LONG / 2, "the close did not end the wait");
    match told {
        Err(ReadError::Expired(expired)) => assert_eq!(expired.reason, ExpiredReason::Closed),
        other => panic!("a wait ended by a close gave {other:?}"),
    }
    assert!(!world.readers.waiting());
}

#[test]
fn a_reader_that_starts_to_wait_wakes_the_publisher() {
    let mut world = World::new();
    world.standby.fill(0..8);
    let at = world.publish();
    let readers = world.readers.clone();
    let (named, is_named) = mpsc::channel();
    let publisher = thread::spawn(move || {
        readers.set_publisher(thread::current());
        named.send(()).unwrap();
        // Parks as a publisher with nothing to publish does, until a reader
        // waits; only the reader's wake ends a park that soon.
        let start = Instant::now();
        while !readers.waiting() && start.elapsed() < LONG {
            thread::park_timeout(LONG);
        }
        (readers.waiting(), start.elapsed())
    });
    is_named.recv().unwrap();
    let reader = world.reader.clone();
    let waiter = thread::spawn(move || reader.wait(Lsn(at.0 + 1), LONG));
    let (woken, took) = publisher.join().unwrap();
    assert!(woken && took < LONG / 2, "the publisher was not woken");
    world.standby.put(TABLE, &key(100), &value(100, at.0 + 1));
    world.publish();
    assert_eq!(waiter.join().unwrap().unwrap().position(), Lsn(at.0 + 1));
}

#[test]
fn the_next_check_is_due_only_while_a_view_is_held() {
    let mut settings = World::settings(16);
    settings.view_check = Duration::from_millis(10);
    let mut world = World::with(settings);
    world.standby.fill(0..8);
    world.publish();
    assert_eq!(world.readers.next_check(), None, "no view was taken");
    let view = world.reader.view().unwrap();
    world.housekeep();
    let due = world.readers.next_check().expect("a view is held");
    assert!(due <= Duration::from_millis(10), "due in {due:?}");
    world.advance(Duration::from_millis(4));
    assert_eq!(
        world.readers.next_check(),
        Some(due - Duration::from_millis(4))
    );
    world.advance(Duration::from_millis(20));
    assert_eq!(world.readers.next_check(), Some(Duration::ZERO));
    // Its view let go, the hold is kept for the next view, and nothing is
    // due until it passes half its time, when it is let go.
    drop(view);
    world.housekeep();
    let half = VIEW_HOLD / 2 - Duration::from_millis(24);
    assert_eq!(world.readers.next_check(), Some(half));
    world.advance(VIEW_HOLD);
    world.housekeep();
    assert_eq!(
        world.readers.next_check(),
        None,
        "the hold outlived its time"
    );
}
