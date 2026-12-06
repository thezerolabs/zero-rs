//! The pin follower: the blobs committed facts name are kept for good, and
//! the horizon a sweep may go to rises only behind the pins.

use std::sync::{Arc, Mutex};

use zr_blob::MemBlobStore;
use zr_core::{BlobRef, BlobStore, Log, LogError, LogReader, Lsn, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::inbox::{Command, Inbox};

use zero_rs_engine::{
    BlobPinFollower, BlobPins, Caller, Engine, EngineConfig, EngineError, Follower, SharedBlobStore,
};

type E = Engine<Inbox, u64>;

fn open(log: &MemLog) -> E {
    Engine::open(
        Arc::new(Inbox),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap()
}

fn settle(e: &mut E) {
    for _ in 0..1000 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            return;
        }
    }
    panic!("the engine never became idle");
}

/// Decides a delivery of `blob` to `mailbox` at `at`.
fn deliver(e: &mut E, at: u64, mailbox: &[u8], blob: BlobRef) {
    e.set_time(Timestamp(at));
    e.command(at, &Caller::key(mailbox), None, Command::Deliver(blob));
    settle(e);
}

fn stage(store: &mut MemBlobStore, content: &[u8], expires: u64) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, content).unwrap();
    store.finish_staged(id, Timestamp(expires)).unwrap()
}

fn handle(store: &MemBlobStore) -> SharedBlobStore {
    Arc::new(Mutex::new(Box::new(store.clone()) as Box<dyn BlobStore>))
}

fn follower(log: &MemLog, store: &MemBlobStore, pins: &Arc<BlobPins>) -> BlobPinFollower<Inbox> {
    BlobPinFollower::new(
        Arc::new(Inbox),
        0,
        handle(store),
        log.reopen().reader().unwrap(),
        pins.clone(),
        log.reopen().first(),
    )
    .unwrap()
}

fn staged(store: &MemBlobStore) -> Vec<BlobRef> {
    store
        .staged_blobs()
        .into_iter()
        .map(|(blob, _)| blob)
        .collect()
}

#[test]
fn the_blobs_committed_facts_name_are_pinned_and_a_missing_one_is_counted() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let first = stage(&mut store, b"first message", 1_000);
    let second = stage(&mut store, b"second message", 1_000);
    let unnamed = stage(&mut store, b"never delivered", 1_000);
    let never_stored = BlobRef {
        hash: [9; 32],
        len: 3,
    };
    let mut e = open(&log);
    deliver(&mut e, 10, b"ann", first);
    deliver(&mut e, 20, b"bob", never_stored);
    deliver(&mut e, 30, b"cy", second);
    // A closed mailbox turns the message away: no fact names it.
    deliver(&mut e, 40, b"nobody", unnamed);
    assert_eq!(e.durable(), Lsn(3));

    let pins = Arc::new(BlobPins::new(1));
    let mut follower = follower(&log, &store, &pins);
    follower.set_limits(1, 1, 0);
    let mut steps = 0;
    while follower.step().unwrap() {
        steps += 1;
        assert_eq!(
            follower.settled(),
            follower.pinned_to(),
            "with no slack the checkpoint follows every step"
        );
    }
    assert_eq!(steps, 3, "one record a step");
    assert_eq!(follower.pinned_to(), Lsn(3));
    assert_eq!(staged(&store), vec![unnamed]);
    assert_eq!(pins.pinned(), 2);
    assert_eq!(pins.missing(), 1);
    let missing = pins.recent_missing();
    assert_eq!(missing.len(), 1);
    assert_eq!((missing[0].lsn, missing[0].blob), (Lsn(2), never_stored));
    assert_eq!(store.pinned(0).unwrap(), Lsn(3));

    // A sweep long after the expiry removes only the blob no fact names.
    assert_eq!(store.sweep(Timestamp(u64::MAX), 10).unwrap(), 1);
    assert!(store.contains(&first).unwrap());
    assert!(store.contains(&second).unwrap());
    assert!(!store.contains(&unnamed).unwrap());

    // Read again from the start, as after a crash before the checkpoint
    // was saved: pinning again changes nothing, and the missing blob is
    // counted again.
    store.save_pinned(0, Lsn::ZERO).unwrap();
    let again = Arc::new(BlobPins::new(1));
    let mut follower = follower_from(&log, &store, &again);
    while follower.step().unwrap() {}
    assert_eq!(follower.pinned_to(), Lsn(3));
    assert_eq!(again.pinned(), 0, "both were kept already");
    assert_eq!(again.missing(), 1);
}

/// A follower over a store whose checkpoint was moved by hand.
fn follower_from(
    log: &MemLog,
    store: &MemBlobStore,
    pins: &Arc<BlobPins>,
) -> BlobPinFollower<Inbox> {
    let mut follower = follower(log, store, pins);
    follower.set_limits(1024, 4096, 0);
    follower
}

#[test]
fn the_checkpoint_is_saved_only_after_the_blobs_before_it_are_pinned() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    let mut blobs = Vec::new();
    for at in 1..=10u64 {
        let blob = stage(&mut store, format!("message {at}").as_bytes(), 1_000);
        deliver(&mut e, at, b"ann", blob);
        blobs.push(blob);
    }
    let pins = Arc::new(BlobPins::new(1));
    let mut follower = follower(&log, &store, &pins);
    // Two blobs a step, and the checkpoint saved four records behind.
    follower.set_limits(1024, 2, 4);
    let mut checkpoints = Vec::new();
    while follower.step().unwrap() {
        let settled = follower.settled();
        checkpoints.push(settled);
        // Every record up to the checkpoint has its blob pinned.
        let unpinned = staged(&store);
        for (lsn, blob) in (1..).zip(&blobs) {
            if lsn <= settled.0 {
                assert!(!unpinned.contains(blob), "record {lsn} is not pinned");
            }
        }
        assert_eq!(store.pinned(0).unwrap(), settled);
    }
    assert_eq!(
        checkpoints,
        vec![Lsn(0), Lsn(4), Lsn(4), Lsn(8), Lsn(8)],
        "saved once it is four behind"
    );
    assert_eq!(follower.pinned_to(), Lsn(10));
    assert!(staged(&store).is_empty());
}

#[test]
fn the_horizon_rises_only_once_every_record_before_the_floor_is_pinned() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    for at in [100, 200, 300] {
        let blob = stage(&mut store, format!("at {at}").as_bytes(), 10_000);
        deliver(&mut e, at, b"ann", blob);
    }
    let pins = Arc::new(BlobPins::new(1));
    // The partition's floor: every record from 4 on is stamped at 350 or
    // later.
    e.set_time(Timestamp(350));
    pins.publish(0, e.assigned().next(), e.now());
    let mut follower = follower(&log, &store, &pins);
    follower.set_limits(1, 4096, 0);
    assert!(follower.step().unwrap());
    assert_eq!(
        pins.horizon(),
        Timestamp(0),
        "records 2 and 3 are not pinned"
    );
    assert!(follower.step().unwrap());
    assert_eq!(pins.horizon(), Timestamp(0));
    assert!(follower.step().unwrap());
    assert_eq!(pins.horizon(), Timestamp(350));

    // A record decided but not yet durable holds the horizon where it is.
    e.set_time(Timestamp(400));
    let blob = stage(&mut store, b"late", 10_000);
    e.command(1, &Caller::key(b"ann"), None, Command::Deliver(blob));
    pins.publish(0, e.assigned().next(), e.now());
    assert_eq!(e.assigned(), Lsn(4));
    assert_eq!(e.durable(), Lsn(3));
    assert!(!follower.step().unwrap());
    assert!(!follower.step().unwrap());
    assert_eq!(pins.horizon(), Timestamp(350));
    settle(&mut e);
    assert!(follower.step().unwrap());
    assert_eq!(pins.horizon(), Timestamp(400));
    assert!(staged(&store).is_empty());
}

#[test]
fn a_checkpoint_past_the_end_of_the_log_is_brought_back_and_saved_at_once() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    for at in 1..=3u64 {
        let blob = stage(&mut store, format!("message {at}").as_bytes(), 1_000);
        deliver(&mut e, at, b"ann", blob);
    }
    // As if the log had held more when the checkpoint was saved, and lost
    // its last batch when it opened.
    store.save_pinned(0, Lsn(5)).unwrap();
    let pins = Arc::new(BlobPins::new(1));
    let follower = follower(&log, &store, &pins);
    assert_eq!(follower.pinned_to(), Lsn(3));
    assert_eq!(follower.settled(), Lsn(3));
    assert_eq!(
        store.pinned(0).unwrap(),
        Lsn(3),
        "saved before anything is written"
    );

    // The records that take the positions after it are pinned.
    let blob = stage(&mut store, b"after the cut", 1_000);
    deliver(&mut e, 4, b"ann", blob);
    let mut follower = follower;
    while follower.step().unwrap() {}
    assert_eq!(follower.pinned_to(), Lsn(4));
    assert!(!staged(&store).contains(&blob));
}

#[test]
fn a_checkpoint_behind_the_first_record_the_log_holds_starts_from_that_record() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    for at in 1..=6u64 {
        let id = store.begin().unwrap();
        store.write(id, format!("kept {at}").as_bytes()).unwrap();
        let blob = store.finish(id).unwrap();
        deliver(&mut e, at, b"ann", blob);
    }
    let mut writer = log.reopen();
    writer.release_before(Lsn(5)).unwrap();
    let first = writer.first();
    assert!(first > Lsn(1));
    let pins = Arc::new(BlobPins::new(1));
    let mut follower = BlobPinFollower::new(
        Arc::new(Inbox),
        0,
        handle(&store),
        log.reopen().reader().unwrap(),
        pins.clone(),
        first,
    )
    .unwrap();
    assert_eq!(follower.pinned_to(), Lsn(first.0 - 1));
    assert_eq!(store.pinned(0).unwrap(), Lsn(first.0 - 1));
    while follower.step().unwrap() {}
    assert_eq!(follower.pinned_to(), Lsn(6));
    assert_eq!(pins.missing(), 0);
}

#[test]
fn a_checkpoint_behind_the_first_record_keeps_every_staged_blob_for_good() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    // Named by a fact that nothing pinned, as when the application did not
    // say which blobs its facts name for a while.
    let named = stage(&mut store, b"named while nothing pinned", 1_000);
    deliver(&mut e, 1, b"ann", named);
    let unnamed = stage(&mut store, b"never named", 1_000);
    for at in 2..=6u64 {
        let id = store.begin().unwrap();
        store.write(id, format!("kept {at}").as_bytes()).unwrap();
        let blob = store.finish(id).unwrap();
        deliver(&mut e, at, b"ann", blob);
    }
    let mut writer = log.reopen();
    writer.release_before(Lsn(5)).unwrap();
    let first = writer.first();
    assert!(
        first > Lsn(1),
        "the fact that names the staged blob is released"
    );
    let pins = Arc::new(BlobPins::new(1));
    let mut follower = BlobPinFollower::new(
        Arc::new(Inbox),
        0,
        handle(&store),
        log.reopen().reader().unwrap(),
        pins.clone(),
        first,
    )
    .unwrap();
    assert!(
        staged(&store).is_empty(),
        "every staged blob is kept for good"
    );
    assert_eq!(store.pinned(0).unwrap(), Lsn(first.0 - 1));
    while follower.step().unwrap() {}
    assert_eq!(store.sweep(Timestamp(u64::MAX), 10).unwrap(), 0);
    assert!(store.contains(&named).unwrap());
    assert!(store.contains(&unnamed).unwrap());
    assert_eq!(pins.missing(), 0);
}

/// Where the log the test below reads is damaged.
const DAMAGED: Lsn = Lsn(7);

fn damage() -> LogError {
    LogError::Corrupt {
        lsn: DAMAGED,
        detail: "batch header fails its checksum".into(),
    }
}

/// A reader of a log damaged at [`DAMAGED`]. It reads each record before
/// the damage whole and fails at it, as a log's own reader does at a batch
/// that fails its checksum.
struct Damaged(Box<dyn LogReader>);

impl LogReader for Damaged {
    fn last(&self) -> Lsn {
        self.0.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut met = false;
        let read = self.0.read(from, max, &mut |lsn, payload| {
            if lsn >= DAMAGED {
                met = true;
                return Err(damage());
            }
            visit(lsn, payload)
        });
        if met { Err(damage()) } else { read }
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0.release_before(lsn)
    }
}

/// Steps `follower` until a step fails, and returns where the damage it
/// met is.
fn step_to_damage(follower: &mut dyn Follower) -> Lsn {
    for _ in 0..1000 {
        match follower.step() {
            Ok(_) => {}
            Err(EngineError::Log(LogError::Corrupt { lsn, .. })) => return lsn,
            Err(other) => panic!("the follower failed otherwise: {other}"),
        }
    }
    panic!("the follower never met the damage");
}

#[test]
fn the_blobs_of_every_record_before_damage_in_the_log_are_pinned_and_none_past_it() {
    let log = MemLog::new();
    let mut store = MemBlobStore::new();
    let mut e = open(&log);
    let mut blobs = Vec::new();
    for at in 1..=10u64 {
        let blob = stage(&mut store, format!("message {at}").as_bytes(), 1_000);
        deliver(&mut e, at, b"ann", blob);
        blobs.push(blob);
    }
    assert_eq!(e.durable(), Lsn(10));
    let pins = Arc::new(BlobPins::new(1));
    let mut follower = BlobPinFollower::new(
        Arc::new(Inbox),
        0,
        handle(&store),
        Box::new(Damaged(log.reopen().reader().unwrap())),
        pins.clone(),
        log.reopen().first(),
    )
    .unwrap();
    // Four blobs a step, so the first step reads past the records it takes
    // before it meets the damage; the checkpoint is saved at every step.
    follower.set_limits(1024, 4, 0);
    let before = Lsn(DAMAGED.0 - 1);
    assert_eq!(step_to_damage(&mut follower), DAMAGED);
    assert_eq!(follower.pinned_to(), before);
    assert_eq!(store.pinned(0).unwrap(), before);
    assert_eq!(pins.pinned(), before.0);
    let check = |store: &MemBlobStore| {
        let unpinned = staged(store);
        for (lsn, blob) in (1..).zip(&blobs) {
            assert_eq!(unpinned.contains(blob), lsn >= DAMAGED.0, "record {lsn}");
        }
    };
    check(&store);
    // Tried again, it starts at the damage and pins nothing more.
    assert_eq!(step_to_damage(&mut follower), DAMAGED);
    assert_eq!(follower.pinned_to(), before);
    assert_eq!(pins.pinned(), before.0);
    check(&store);
}
