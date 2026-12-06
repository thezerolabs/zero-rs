//! One sink shared by the followers of several partitions.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use common::{Rec, deliver, of_partition, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink, MemoryHandle, MemorySink, Shared};
use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError, SinkEvent};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("shared", test)
}

#[test]
fn clones_deliver_into_one_sink() {
    let sink = MemorySink::new().named("audit");
    let seen = sink.handle();
    let shared = Shared::new(sink);
    // As the engine holds them: one boxed sink for each partition's
    // follower.
    let mut first: Box<dyn Sink> = Box::new(shared.clone());
    let mut second: Box<dyn Sink> = Box::new(shared.clone());
    assert_eq!(first.name(), "audit");
    assert_eq!(second.name(), "audit");
    assert_eq!(shared.name(), "audit");

    deliver(first.as_mut(), &run(0, 1..=2)).unwrap();
    deliver(second.as_mut(), &run(1, 1..=3)).unwrap();
    deliver(first.as_mut(), &run(0, 3..=3)).unwrap();
    deliver(second.as_mut(), &run(1, 4..=4)).unwrap();

    let expected = [run(0, 1..=2), run(1, 1..=3), run(0, 3..=3), run(1, 4..=4)].concat();
    let kept: Vec<(PartitionId, Lsn)> = seen
        .records()
        .iter()
        .map(|record| (record.partition, record.lsn))
        .collect();
    let sent: Vec<(PartitionId, Lsn)> = expected
        .iter()
        .map(|record| (record.partition, Lsn(record.lsn)))
        .collect();
    assert_eq!(kept, sent);
    // Each sees how far the other got: there is one sink.
    assert_eq!(first.position(1).unwrap(), Lsn(4));
    assert_eq!(second.position(0).unwrap(), Lsn(3));
    assert_eq!(seen.deliveries(), 4);

    // The sink lives as long as any clone of it does.
    drop(first);
    drop(shared);
    deliver(second.as_mut(), &run(0, 4..=4)).unwrap();
    assert_eq!(seen.position(0), Lsn(4));
}

#[test]
fn a_file_sink_is_shared_by_the_followers_of_its_partitions() {
    let dir = dir("file");
    let mut config = JsonlConfig::new(&dir);
    config.max_file_bytes = 800;
    let shared = Shared::new(JsonlSink::open(config.clone()).unwrap());
    assert_eq!(shared.name(), "facts");
    let mut followers: Vec<Box<dyn Sink>> = (0..3)
        .map(|_| Box::new(shared.clone()) as Box<dyn Sink>)
        .collect();

    // Each follower asks for its own partition's position and delivers its
    // own partition's records, in turn with the others.
    for (partition, follower) in followers.iter_mut().enumerate() {
        assert_eq!(
            follower.position(partition as PartitionId).unwrap(),
            Lsn::ZERO
        );
    }
    for round in 0..8u64 {
        for (partition, follower) in followers.iter_mut().enumerate() {
            let count = partition as u64 + 1;
            let from = round * count + 1;
            let batch = run(partition as PartitionId, from..=from + count - 1);
            deliver(follower.as_mut(), &batch).unwrap();
        }
    }
    for (partition, follower) in followers.iter_mut().enumerate() {
        assert_eq!(
            follower.position(partition as PartitionId).unwrap(),
            Lsn(8 * (partition as u64 + 1))
        );
    }

    // The sink itself can be read between deliveries.
    let files = shared.with(|sink| sink.file_number()).unwrap();
    assert!(files > 3, "{files} files");
    assert_eq!(shared.with(|sink| sink.repeats()).unwrap(), 0);
    assert_eq!(
        shared.with(|sink| sink.position(2)).unwrap().unwrap(),
        Lsn(24)
    );

    drop(followers);
    drop(shared);
    let records = common::read_sink(&dir, "facts");
    for partition in 0..3 {
        assert_eq!(
            of_partition(&records, partition),
            run(partition, 1..=8 * (partition as u64 + 1))
        );
    }
    // And a start after them goes on from where they all were.
    let mut sink = JsonlSink::open(config).unwrap();
    assert_eq!(sink.file_number(), files);
    for partition in 0..3 {
        assert_eq!(
            sink.position(partition).unwrap(),
            Lsn(8 * (partition as u64 + 1))
        );
    }
}

#[test]
fn a_failure_is_passed_on_and_the_sink_goes_on() {
    let sink = MemorySink::new();
    let seen = sink.handle();
    let shared = Shared::new(sink);
    let mut first = shared.clone();
    let mut second = shared.clone();

    seen.fail_next(1);
    let error = deliver(&mut first, &run(0, 1..=2)).unwrap_err();
    assert!(error.0.contains("told to fail"), "{error}");
    // The failure was the delivery's own. The other clone is not held up
    // by it, and the batch arrives when it is delivered again.
    deliver(&mut second, &run(1, 1..=1)).unwrap();
    deliver(&mut first, &run(0, 1..=2)).unwrap();
    assert_eq!(first.position(0).unwrap(), Lsn(2));
    assert_eq!(second.position(1).unwrap(), Lsn(1));
    assert_eq!((seen.deliveries(), seen.failures()), (2, 1));
}

/// A sink that panics when it is given a record whose key is `panic`.
struct Fragile {
    delivered: u64,
}

impl Sink for Fragile {
    fn name(&self) -> &str {
        "fragile"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn(self.delivered))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        for record in batch {
            // Half way through the batch, as a real fault would be.
            assert!(record.key != b"panic", "this sink was told to panic");
            self.delivered = record.lsn.0;
        }
        Ok(())
    }
}

#[test]
fn a_sink_that_panicked_is_not_used_again() {
    let shared = Shared::new(Fragile { delivered: 0 });
    let mut first = shared.clone();
    let mut second = shared.clone();
    deliver(&mut first, &run(0, 1..=2)).unwrap();
    assert_eq!(second.position(0).unwrap(), Lsn(2));

    let batch = [
        Rec::plain(0, 3),
        Rec::new(0, 4, b"panic", &[]),
        Rec::plain(0, 5),
    ];
    let panicked = catch_unwind(AssertUnwindSafe(|| deliver(&mut first, &batch)));
    assert!(panicked.is_err());

    // The sink stopped somewhere inside that batch. Nothing can tell where
    // from outside, so every clone refuses from now on, and says why.
    let errors = [
        second.position(0).unwrap_err(),
        deliver(&mut second, &run(0, 3..=5)).unwrap_err(),
        first.position(0).unwrap_err(),
        deliver(&mut first, &[]).unwrap_err(),
        shared.with(|sink| sink.delivered).unwrap_err(),
        shared.clone().position(0).unwrap_err(),
    ];
    for error in errors {
        assert!(error.0.contains("fragile"), "{error}");
        assert!(error.0.contains("panicked"), "{error}");
    }
    assert_eq!(shared.name(), "fragile");
}

#[test]
fn sinks_and_handles_can_be_moved_to_where_they_are_used() {
    // The engine moves each follower, with its sink, to the thread of its
    // partition. That these types allow it is checked when this compiles.
    fn movable<T: Send + 'static>() {}
    fn a_sink<T: Sink>() {}
    movable::<MemorySink>();
    movable::<MemoryHandle>();
    movable::<JsonlSink>();
    movable::<Shared<MemorySink>>();
    movable::<Shared<JsonlSink>>();
    a_sink::<MemorySink>();
    a_sink::<JsonlSink>();
    a_sink::<Shared<MemorySink>>();
    a_sink::<Shared<JsonlSink>>();
    a_sink::<Shared<Shared<JsonlSink>>>();
}

#[derive(Default)]
struct EventSink {
    events: Vec<SinkEvent>,
}

impl Sink for EventSink {
    fn name(&self) -> &str {
        "events"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn::ZERO)
    }

    fn deliver(&mut self, _batch: &[Committed<'_>]) -> Result<(), SinkError> {
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.events.push(event.clone());
        Ok(())
    }
}

#[test]
fn shared_forwards_events_and_default_event_refuses() {
    let event = SinkEvent::ReseedRequired {
        partition: 1,
        held: Lsn(3),
        first: Lsn(9),
        snapshot: Lsn(12),
    };
    let mut plain = Shared::new(MemorySink::new().named("plain"));
    assert!(plain.event(&event).is_err());

    let shared = Shared::new(EventSink::default());
    let mut clone = shared.clone();
    clone.event(&event).unwrap();
    let seen = shared.with(|s| s.events.clone()).unwrap();
    assert_eq!(seen, vec![event]);
}
