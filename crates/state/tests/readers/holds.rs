//! Holds and the reader's slots: a call refused once its hold is revoked,
//! a revoker that never waits, a version handed back once, and the slots
//! looked at only when the store publishes or every `view_check`.

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use zero_rs_state::{ExpiredReason, Page, ReadError, View};
use zr_core::{KeyRange, Lsn};

use crate::support::{AT, Gate, TABLE, VIEW_HOLD, World, key};

/// The position a view reads, as the record under [`AT`] names it.
fn read_at(view: &View) -> Result<Lsn, ReadError> {
    let mut out = Vec::new();
    assert!(view.get(TABLE, AT, &mut out)?);
    Ok(Lsn(u64::from_le_bytes(out.try_into().unwrap())))
}

fn expired(result: Result<impl std::fmt::Debug, ReadError>) -> zero_rs_state::Expired {
    match result {
        Err(ReadError::Expired(expired)) => expired,
        other => panic!("expected the view to be expired, got {other:?}"),
    }
}

#[test]
fn a_call_after_the_mark_is_refused_and_reads_nothing() {
    let mut world = World::new();
    world.standby.fill(0..4);
    let at = world.publish();
    let view = world.reader.view().unwrap();
    let clone = view.clone();
    assert_eq!(read_at(&view).unwrap(), at);
    assert_eq!(view.position(), at);

    world.advance(VIEW_HOLD);
    assert_eq!(world.housekeep(), 1);

    let reads = world
        .standby
        .reads
        .load(std::sync::atomic::Ordering::SeqCst);
    let mut out = vec![1, 2, 3];
    let refused = expired(view.get(TABLE, &key(1), &mut out));
    assert_eq!(refused.position, at);
    assert_eq!(refused.reason, ExpiredReason::Time);
    assert_eq!(refused.last_key, None);
    assert_eq!(out, [1, 2, 3], "a refused call leaves the buffer as it was");
    let mut lanes = [0i128; 2];
    expired(clone.count(TABLE, &key(1), &mut lanes));
    let mut page = Page::new(8, 1 << 10);
    expired(clone.scan(TABLE, KeyRange::all(), None, &mut page));
    assert_eq!(
        world
            .standby
            .reads
            .load(std::sync::atomic::Ordering::SeqCst),
        reads,
        "a call refused after the mark reads nothing"
    );

    // A new view of the same version is a new hold, and reads.
    let again = world.reader.view().unwrap();
    assert_eq!(read_at(&again).unwrap(), at);
    assert!(again.deadline() > view.deadline());
}

#[test]
fn revoke_never_waits_for_a_reader() {
    let mut world = World::new();
    world.standby.fill(0..16);
    let gate = Gate::after(4);
    world.standby.gate = Some(gate.clone());
    let at = world.publish();
    let expected = world.standby.records();
    world.standby.gate = None;
    let view = world.reader.view().unwrap();
    // A newer version, so that only the hold keeps the one at `at`.
    world.standby.mark();
    world.publish();
    assert_eq!(world.standby.drops(at), 0);

    let scanner = {
        let view = view.clone();
        thread::spawn(move || {
            let mut page = Page::new(8, 1 << 16);
            let done = view.scan(TABLE, KeyRange::all(), None, &mut page);
            let records: Vec<(Vec<u8>, Vec<u8>)> = page
                .iter()
                .map(|(key, value)| (key.to_vec(), value.to_vec()))
                .collect();
            (done, records)
        })
    };
    gate.wait_parked();

    // The scan is in flight, parked inside its call. The revoker runs on a
    // thread of its own and must come back while the scan still waits.
    world.advance(VIEW_HOLD);
    let (sent, revoked) = mpsc::channel();
    let readers = Arc::clone(&world.readers);
    let now = world.now();
    thread::spawn(move || sent.send(readers.housekeep(now)).unwrap());
    let revoked = revoked
        .recv_timeout(Duration::from_secs(20))
        .expect("the revoker waited for a call in flight");
    assert_eq!(revoked, 1);
    assert_eq!(
        world.standby.drops(at),
        0,
        "the call in flight keeps the version until it leaves"
    );
    expired(view.get(TABLE, &key(1), &mut Vec::new()));

    gate.open();
    let (done, records) = scanner.join().unwrap();
    assert_eq!(
        done,
        Ok(false),
        "the call in flight finishes with whole data"
    );
    assert_eq!(records.len(), 8);
    for (key, value) in &records {
        assert_eq!(expected.get(key), Some(value));
    }
    assert_eq!(
        world.standby.drops(at),
        1,
        "the last call to leave hands the version back, while views of it live"
    );
    assert_eq!(world.readers.stats().handed_back, 1);
    drop(view);
    assert_eq!(world.standby.drops(at), 1);
}

#[test]
fn a_revoked_version_is_handed_back_once() {
    let mut world = World::new();
    world.standby.fill(0..4);

    // Revoked with no call in flight: the revoker hands it back.
    let first = world.publish();
    let view = world.reader.view().unwrap();
    world.standby.mark();
    world.publish();
    world.advance(VIEW_HOLD);
    assert_eq!(world.housekeep(), 1);
    assert_eq!(world.standby.drops(first), 1);
    assert_eq!(world.readers.stats().handed_back, 1);
    let clone = view.clone();
    drop(view);
    expired(read_at(&clone));
    drop(clone);
    assert_eq!(world.standby.drops(first), 1);
    assert_eq!(world.readers.stats().handed_back, 1);

    // Its last view dropped, without a revoke: the view hands it back and
    // frees its slot.
    let second = world.standby.position();
    let view = world.reader.view().unwrap();
    assert_eq!(view.position(), second);
    world.standby.mark();
    world.publish();
    assert_eq!(world.readers.stats().holds, 1);
    drop(view);
    assert_eq!(world.standby.drops(second), 1);
    let stats = world.readers.stats();
    assert_eq!(stats.handed_back, 2);
    assert_eq!(stats.holds, 0);
    assert_eq!(stats.stalls, 0);
}

#[test]
fn the_slots_are_looked_at_only_after_a_publish_and_every_view_check() {
    let mut world = World::new();
    world.standby.fill(0..4);
    world.publish();
    assert_eq!(
        world.readers.stats().scans,
        1,
        "a publish looks at the slots"
    );

    // Ten thousand turns inside one `view_check` look at nothing.
    for _ in 0..9_999 {
        world.clock.advance(1_000);
        assert_eq!(world.housekeep(), 0);
    }
    assert_eq!(world.readers.stats().scans, 1);

    world.clock.advance(10_000);
    world.housekeep();
    assert_eq!(
        world.readers.stats().scans,
        2,
        "every `view_check` looks once"
    );
    world.housekeep();
    assert_eq!(world.readers.stats().scans, 2);

    world.standby.mark();
    world.publish();
    assert_eq!(world.readers.stats().scans, 3);
    world.housekeep();
    assert_eq!(world.readers.stats().scans, 3);
}

#[test]
fn views_kept_past_their_time_are_revoked_by_kind() {
    let mut world = World::new();
    world.standby.fill(0..4);
    let checkpoint = world.publish_checkpoint();
    world.standby.mark();
    let newest = world.publish();
    let fresh = world.reader.view().unwrap();
    let scan = world.reader.checkpoint_view(false).unwrap();
    let export = world.reader.checkpoint_view(true).unwrap();
    assert_eq!(fresh.position(), newest);
    assert_eq!(scan.position(), checkpoint);
    assert_eq!(export.position(), checkpoint);
    assert_eq!(world.readers.stats().holds, 3);

    world.advance(VIEW_HOLD);
    assert_eq!(world.housekeep(), 1);
    assert_eq!(expired(read_at(&fresh)).reason, ExpiredReason::Time);
    assert_eq!(read_at(&scan).unwrap(), checkpoint);
    assert_eq!(read_at(&export).unwrap(), checkpoint);

    world.advance(crate::support::SCAN_HOLD);
    assert_eq!(world.housekeep(), 1);
    expired(read_at(&scan));
    assert_eq!(read_at(&export).unwrap(), checkpoint);

    world.advance(crate::support::EXPORT_HOLD);
    assert_eq!(world.housekeep(), 1);
    expired(read_at(&export));
    assert_eq!(world.readers.stats().revoked_time, 3);
}

#[test]
fn the_oldest_views_are_revoked_while_they_keep_more_than_their_budget() {
    let mut settings = World::settings(16);
    settings.view_bytes = 800;
    let mut world = World::with(settings);
    // Ten records of 33 bytes and the mark; each change after a publish
    // copies the table, which the store counts as replaced.
    world.standby.fill(0..10);
    world.publish();
    let oldest = world.reader.view().unwrap();
    let mut views = Vec::new();
    for n in 10..12 {
        world.standby.fill(n..n + 1);
        world.publish();
        views.push(world.reader.view().unwrap());
    }
    assert_eq!(world.readers.stats().revoked_budget, 0);
    let kept_by_oldest = world.standby.replaced();
    assert!(kept_by_oldest <= 800, "{kept_by_oldest}");

    world.standby.fill(12..13);
    world.publish();
    let stats = world.readers.stats();
    assert_eq!(stats.revoked_budget, 1, "{stats:?}");
    assert!(stats.held_bytes <= 800, "{stats:?}");
    assert_eq!(expired(read_at(&oldest)).reason, ExpiredReason::Budget);
    for view in &views {
        assert_eq!(read_at(view).unwrap(), view.position());
    }
}

#[test]
fn a_reader_with_every_slot_held_is_refused_a_new_hold() {
    let mut settings = World::settings(2);
    settings.view_bytes = u64::MAX;
    let mut world = World::with(settings);
    world.standby.fill(0..2);
    world.publish();
    let first = world.reader.view().unwrap();
    let same = world.reader.view().unwrap();
    assert_eq!(
        world.readers.stats().holds,
        1,
        "views of one version share a hold"
    );
    world.standby.mark();
    world.publish();
    let second = world.reader.view().unwrap();
    world.standby.mark();
    world.publish();
    assert_eq!(world.reader.view().unwrap_err(), ReadError::Overloaded);
    assert_eq!(world.readers.stats().refused_full, 1);
    drop(first);
    assert_eq!(world.reader.view().unwrap_err(), ReadError::Overloaded);
    drop(same);
    let third = world.reader.view().unwrap();
    assert_eq!(read_at(&third).unwrap(), third.position());
    assert!(third.position() > second.position());
}

#[test]
fn closing_the_store_tells_every_view_it_closed() {
    let mut world = World::new();
    world.standby.fill(0..2);
    let at = world.publish();
    let view = world.reader.view().unwrap();
    world.readers.close();
    assert_eq!(expired(read_at(&view)).reason, ExpiredReason::Closed);
    let refused = expired(world.reader.view());
    assert_eq!(refused.reason, ExpiredReason::Closed);
    assert_eq!(world.standby.drops(at), 1);
}

#[test]
fn many_readers_and_a_revoking_store_give_every_version_back_once() {
    let mut settings = World::settings(8);
    settings.view_hold = Duration::from_micros(50);
    settings.scan_hold = Duration::from_micros(200);
    settings.view_bytes = 4_000;
    settings.view_check = Duration::from_micros(10);
    let mut world = World::with(settings);
    world.standby.fill(0..32);
    world.publish();
    world.publish_checkpoint();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|thread| {
            let reader = world.reader.clone();
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut page = Page::new(8, 1 << 12);
                let (mut read, mut refused) = (0u64, 0u64);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let view = match thread % 2 {
                        0 => reader.view(),
                        _ => reader.checkpoint_view(false),
                    };
                    let Ok(view) = view else {
                        refused += 1;
                        continue;
                    };
                    let clone = view.clone();
                    for each in [&view, &clone] {
                        match read_at(each) {
                            Ok(at) => {
                                assert_eq!(at, each.position(), "one view, one version");
                                read += 1;
                            }
                            Err(ReadError::Expired(_)) => refused += 1,
                            Err(other) => panic!("{other:?}"),
                        }
                        match each.scan(TABLE, KeyRange::all(), None, &mut page) {
                            Ok(_) => assert_eq!(page.len(), 8),
                            Err(ReadError::Expired(_)) => refused += 1,
                            Err(other) => panic!("{other:?}"),
                        }
                    }
                }
                (read, refused)
            })
        })
        .collect();
    for step in 0..2_000u64 {
        world.standby.fill(step % 32..step % 32 + 1);
        world.clock.advance(5_000);
        world.publish();
        if step % 50 == 0 {
            world.publish_checkpoint();
        }
        world.housekeep();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut read = 0;
    for thread in readers {
        read += thread.join().unwrap().0;
    }
    assert!(read > 0);
    let stats = world.readers.stats();
    assert_eq!(stats.stalls, 0);
    assert!(stats.revoked_time + stats.revoked_budget > 0, "{stats:?}");
    let World {
        readers, standby, ..
    } = world;
    drop(readers);
    let (published, once, more) = standby.dropped();
    assert_eq!(more, 0, "a version given back twice");
    assert_eq!(once, published, "a version never given back");
}

#[test]
fn a_view_taken_late_in_a_holds_time_gets_a_hold_of_its_own() {
    let mut world = World::new();
    world.standby.fill(0..4);
    let at = world.publish();
    let early = world.reader.view().unwrap();
    world.advance(VIEW_HOLD / 3);
    world.housekeep();
    let same = world.reader.view().unwrap();
    assert_eq!(
        same.deadline(),
        early.deadline(),
        "early in its time, a hold is shared"
    );
    assert_eq!(world.readers.stats().holds, 1);

    world.advance(VIEW_HOLD / 3);
    world.housekeep();
    let late = world.reader.view().unwrap();
    assert_eq!(late.position(), at);
    assert_eq!(late.deadline(), world.now() + VIEW_HOLD.as_nanos() as u64);
    assert_eq!(world.readers.stats().holds, 2);

    // The early hold is revoked at its time; the late one reads on.
    world.advance(VIEW_HOLD / 2);
    assert_eq!(world.housekeep(), 1);
    expired(read_at(&same));
    assert_eq!(read_at(&late).unwrap(), at);
    drop((early, same));
    assert_eq!(world.readers.stats().holds, 1);
}

#[test]
fn a_lone_reader_keeps_its_hold_until_the_version_moves() {
    let mut world = World::new();
    world.standby.fill(0..4);
    let first = world.publish();

    // A screen that reads at each step and lets its view go: one hold for
    // the version, kept while no view names it.
    for _ in 0..10 {
        let view = world.reader.view().unwrap();
        assert_eq!(read_at(&view).unwrap(), first);
    }
    let stats = world.readers.stats();
    assert_eq!(stats.made, 1, "{stats:?}");
    assert_eq!(stats.holds, 1, "{stats:?}");
    assert_eq!(stats.handed_back, 0, "{stats:?}");

    // The store publishes past it: the hold no view names is let go at
    // that publish, and the next view makes one hold of the new version.
    world.standby.mark();
    let second = world.publish();
    assert_eq!(world.standby.drops(first), 1);
    let stats = world.readers.stats();
    assert_eq!((stats.holds, stats.handed_back), (0, 1), "{stats:?}");
    for _ in 0..10 {
        let view = world.reader.view().unwrap();
        assert_eq!(read_at(&view).unwrap(), second);
    }
    assert_eq!(world.readers.stats().made, 2);

    // A view still named when the store publishes keeps the hold to its
    // own last drop, which retires it.
    let held = world.reader.view().unwrap();
    world.standby.mark();
    let third = world.publish();
    assert_eq!(world.standby.drops(second), 0);
    assert_eq!(read_at(&held).unwrap(), second);
    drop(held);
    assert_eq!(world.standby.drops(second), 1);
    assert_eq!(world.reader.view().unwrap().position(), third);
    assert_eq!(world.readers.stats().made, 3);

    // Past half its time the idle hold is let go too, so that no view is
    // given a hold late in its time; the next view makes its own.
    world.advance(VIEW_HOLD / 2 + Duration::from_millis(1));
    world.housekeep();
    let stats = world.readers.stats();
    assert_eq!((stats.holds, stats.revoked_time), (0, 0), "{stats:?}");
    let late = world.reader.view().unwrap();
    assert_eq!(late.deadline(), world.now() + VIEW_HOLD.as_nanos() as u64);
    assert_eq!(world.readers.stats().made, 4);
    assert_eq!(world.readers.stats().stalls, 0);
}

#[test]
fn a_hold_no_view_names_gives_its_slot_to_a_reader_that_finds_every_slot_taken() {
    let mut world = World::with(World::settings(1));
    world.standby.fill(0..4);
    let checkpoint = world.publish_checkpoint();
    world.standby.mark();
    let fresh = world.publish();
    drop(world.reader.view().unwrap());
    assert_eq!(world.readers.stats().holds, 1);

    // The one slot keeps the newest version for a view that is gone; a
    // view of the checkpoint takes it over.
    let scan = world.reader.checkpoint_view(false).unwrap();
    assert_eq!(read_at(&scan).unwrap(), checkpoint);
    assert_eq!(world.standby.drops(fresh), 0, "the store still keeps it");
    let stats = world.readers.stats();
    assert_eq!((stats.made, stats.holds, stats.handed_back), (2, 1, 1));

    // While the scan holds the slot, a view of the newest is refused; once
    // it is let go, the newest takes the slot back.
    assert_eq!(world.reader.view().unwrap_err(), ReadError::Overloaded);
    drop(scan);
    let view = world.reader.view().unwrap();
    assert_eq!(read_at(&view).unwrap(), fresh);
    let stats = world.readers.stats();
    assert_eq!((stats.made, stats.refused_full), (3, 1), "{stats:?}");
}

#[test]
fn a_hold_no_view_names_gives_its_slot_back_past_its_time_and_at_the_close() {
    let mut world = World::with(World::settings(1));
    world.standby.fill(0..4);
    let at = world.publish();
    drop(world.reader.view().unwrap());
    assert_eq!(world.readers.stats().holds, 1);

    // The store slept past the whole time of the hold no view names: its
    // next look lets it go and gives its slot back.
    world.advance(VIEW_HOLD + Duration::from_millis(1));
    world.housekeep();
    let stats = world.readers.stats();
    assert_eq!((stats.holds, stats.handed_back), (0, 1), "{stats:?}");
    let view = world.reader.view().unwrap();
    assert_eq!(read_at(&view).unwrap(), at);
    assert_eq!(world.readers.stats().made, 2);
    drop(view);

    // Closing the store lets the kept hold go as well.
    assert_eq!(world.readers.stats().holds, 1);
    world.readers.close();
    let stats = world.readers.stats();
    assert_eq!((stats.holds, stats.handed_back), (0, 2), "{stats:?}");
    assert_eq!(expired(world.reader.view()).reason, ExpiredReason::Closed);
}
