//! The memory sink: what it keeps, what its handle reads and steers, and
//! the limits it holds to.

mod common;

use common::{Rec, deliver, run};
use zero_rs_sinks::memory::{DEFAULT_MAX_RECORDS, MAX_PARTITIONS};
use zero_rs_sinks::{MemoryHandle, MemorySink, Record};
use zr_core::{Lsn, PartitionId, Sink, Timestamp};

/// The records as the sink should keep them.
fn records(recs: &[Rec]) -> Vec<Record> {
    recs.iter()
        .map(|rec| Record {
            partition: rec.partition,
            lsn: Lsn(rec.lsn),
            at: Timestamp(rec.at),
            key: rec.key.clone(),
            facts: rec.facts.clone(),
        })
        .collect()
}

/// The positions the handle reports for partitions 0 to 3.
fn positions(seen: &MemoryHandle) -> [u64; 4] {
    [0, 1, 2, 3].map(|partition| seen.position(partition).0)
}

#[test]
fn it_keeps_what_it_is_given_in_the_order_it_came() {
    let mut sink = MemorySink::new();
    let seen = sink.handle();
    assert!(seen.is_empty());
    assert_eq!(seen.len(), 0);
    assert_eq!(seen.records(), []);
    assert_eq!(positions(&seen), [0, 0, 0, 0]);
    assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);

    let first = [
        Rec::new(0, 1, b"account-1", &[b"opened", b"deposited 5"]),
        // No facts, and bytes that are not text: all kept as they are.
        Rec::new(0, 2, b"", &[]),
        Rec::new(0, 3, &[0, 0xFF, 0x1F], &[&[0xC3], b""]),
    ];
    let second = [Rec::plain(1, 1), Rec::plain(0, 4), Rec::plain(1, 2)];
    deliver(&mut sink, &first).unwrap();
    deliver(&mut sink, &second).unwrap();
    deliver(&mut sink, &[]).unwrap();

    let all = [&first[..], &second[..]].concat();
    assert_eq!(seen.records(), records(&all));
    assert_eq!(seen.len(), 6);
    assert!(!seen.is_empty());
    assert_eq!(positions(&seen), [4, 2, 0, 0]);
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    assert_eq!(sink.position(1).unwrap(), Lsn(2));
    assert_eq!(sink.position(2).unwrap(), Lsn::ZERO);
    assert_eq!(seen.deliveries(), 3);
    assert_eq!((seen.failures(), seen.repeats()), (0, 0));
    // Reading takes nothing away.
    assert_eq!(seen.records(), records(&all));
}

#[test]
fn the_handle_reads_a_sink_that_was_handed_over() {
    let sink = MemorySink::new();
    let seen = sink.handle();
    let also_seen = seen.clone();
    // As the engine holds it: boxed, and out of reach.
    let mut boxed: Box<dyn Sink> = Box::new(sink);
    deliver(boxed.as_mut(), &run(2, 1..=3)).unwrap();
    assert_eq!(seen.records(), records(&run(2, 1..=3)));
    assert_eq!(also_seen.position(2), Lsn(3));
    assert_eq!(boxed.position(2).unwrap(), Lsn(3));

    // And after the sink is gone.
    drop(boxed);
    assert_eq!(seen.len(), 3);
    assert_eq!(also_seen.records(), records(&run(2, 1..=3)));
}

#[test]
fn it_fails_as_many_deliveries_as_it_is_told_to() {
    let mut sink = MemorySink::new();
    let seen = sink.handle();
    deliver(&mut sink, &run(0, 1..=2)).unwrap();

    seen.fail_next(2);
    for _ in 0..2 {
        let error = deliver(&mut sink, &run(0, 3..=4)).unwrap_err();
        assert!(error.0.contains("told to fail"), "{error}");
        // Nothing of the batch is kept, and no position moves. Asking for
        // a position is not a delivery, and does not fail.
        assert_eq!(seen.records(), records(&run(0, 1..=2)));
        assert_eq!(sink.position(0).unwrap(), Lsn(2));
    }
    deliver(&mut sink, &run(0, 3..=4)).unwrap();
    assert_eq!(seen.records(), records(&run(0, 1..=4)));
    assert_eq!((seen.deliveries(), seen.failures()), (2, 2));
    // The batch that came three times was new each time it was kept.
    assert_eq!(seen.repeats(), 0);

    // A new count takes the place of the old one, and zero ends it.
    seen.fail_next(5);
    seen.fail_next(1);
    assert!(deliver(&mut sink, &run(0, 5..=5)).is_err());
    deliver(&mut sink, &run(0, 5..=5)).unwrap();
    seen.fail_next(3);
    seen.fail_next(0);
    deliver(&mut sink, &run(0, 6..=6)).unwrap();
    assert_eq!((seen.deliveries(), seen.failures()), (4, 3));

    // An empty delivery is a delivery, and fails when told to.
    seen.fail_next(1);
    assert!(deliver(&mut sink, &[]).is_err());
    deliver(&mut sink, &[]).unwrap();
    assert_eq!((seen.deliveries(), seen.failures()), (5, 4));
    assert_eq!(seen.records(), records(&run(0, 1..=6)));
}

#[test]
fn records_that_come_again_are_not_kept_twice() {
    let mut sink = MemorySink::new();
    let seen = sink.handle();
    deliver(&mut sink, &run(0, 1..=5)).unwrap();
    deliver(&mut sink, &run(1, 1..=2)).unwrap();

    // Alone, with new ones after them, and for another partition.
    deliver(&mut sink, &run(0, 1..=5)).unwrap();
    assert_eq!(seen.repeats(), 5);
    deliver(&mut sink, &run(0, 4..=7)).unwrap();
    assert_eq!(seen.repeats(), 7);
    deliver(
        &mut sink,
        &[Rec::plain(1, 2), Rec::plain(0, 8), Rec::plain(1, 3)],
    )
    .unwrap();
    assert_eq!(seen.repeats(), 8);
    // One that comes after a later record of its partition, the same one
    // twice in a batch, and a position no record has.
    deliver(
        &mut sink,
        &[
            Rec::plain(0, 10),
            Rec::plain(0, 9),
            Rec::plain(0, 10),
            Rec::plain(3, 0),
        ],
    )
    .unwrap();
    assert_eq!(seen.repeats(), 11);

    let expected = [
        run(0, 1..=5),
        run(1, 1..=2),
        run(0, 6..=7),
        run(0, 8..=8),
        run(1, 3..=3),
        run(0, 10..=10),
    ]
    .concat();
    assert_eq!(seen.records(), records(&expected));
    assert_eq!(positions(&seen), [10, 3, 0, 0]);
    assert_eq!((seen.deliveries(), seen.failures()), (6, 0));
}

#[test]
fn a_delivery_that_does_not_fit_keeps_nothing() {
    let mut sink = MemorySink::with_capacity(5);
    let seen = sink.handle();
    deliver(&mut sink, &run(0, 1..=3)).unwrap();

    // Three more do not fit. None of them is kept, and the positions are
    // where they were, also the one of a partition that was new.
    let too_many = [Rec::plain(0, 4), Rec::plain(2, 1), Rec::plain(0, 5)];
    let error = deliver(&mut sink, &too_many).unwrap_err();
    assert!(error.0.contains("full"), "{error}");
    assert!(error.0.contains('5'), "{error}");
    assert_eq!(seen.records(), records(&run(0, 1..=3)));
    assert_eq!(positions(&seen), [3, 0, 0, 0]);
    assert_eq!((seen.deliveries(), seen.failures()), (1, 1));

    // Two fit exactly, and then the sink is full.
    deliver(&mut sink, &too_many[..2]).unwrap();
    assert_eq!(seen.len(), 5);
    assert_eq!(positions(&seen), [4, 0, 1, 0]);
    assert!(deliver(&mut sink, &run(0, 5..=5)).is_err());
    assert!(deliver(&mut sink, &run(3, 1..=1)).is_err());
    assert_eq!(positions(&seen), [4, 0, 1, 0]);
    // What it has needs no room.
    deliver(&mut sink, &run(0, 1..=4)).unwrap();
    deliver(&mut sink, &[]).unwrap();
    assert_eq!(seen.repeats(), 4);

    // Taking the records out makes room. The positions stay, so what was
    // taken does not come back.
    let taken = seen.take();
    assert_eq!(
        taken,
        records(&[&run(0, 1..=4)[..], &run(2, 1..=1)[..]].concat())
    );
    assert!(seen.is_empty());
    assert_eq!(positions(&seen), [4, 0, 1, 0]);
    deliver(&mut sink, &run(0, 3..=9)).unwrap();
    assert_eq!(seen.records(), records(&run(0, 5..=9)));
    assert_eq!(seen.repeats(), 6);
    assert!(deliver(&mut sink, &run(0, 10..=10)).is_err());
    assert_eq!(seen.take().len(), 5);
    assert_eq!(seen.take(), []);
}

#[test]
fn a_sink_made_to_keep_nothing_refuses_every_record() {
    let mut sink = MemorySink::with_capacity(0);
    let seen = sink.handle();
    assert!(deliver(&mut sink, &run(0, 1..=1)).is_err());
    deliver(&mut sink, &[]).unwrap();
    assert!(seen.is_empty());
    assert_eq!(seen.position(0), Lsn::ZERO);
    assert_eq!((seen.deliveries(), seen.failures()), (1, 1));
}

#[test]
fn it_keeps_as_many_records_as_its_default_says() {
    let mut sink = MemorySink::default();
    let seen = sink.handle();
    let all = run(0, 1..=DEFAULT_MAX_RECORDS as u64);
    deliver(&mut sink, &all[..40_000]).unwrap();
    deliver(&mut sink, &all[40_000..]).unwrap();
    assert_eq!(seen.len(), DEFAULT_MAX_RECORDS);
    assert_eq!(DEFAULT_MAX_RECORDS, 65_536);
    let one_more = run(
        0,
        DEFAULT_MAX_RECORDS as u64 + 1..=DEFAULT_MAX_RECORDS as u64 + 1,
    );
    assert!(deliver(&mut sink, &one_more).is_err());
    assert_eq!(seen.position(0), Lsn(DEFAULT_MAX_RECORDS as u64));
    assert_eq!(seen.take().len(), DEFAULT_MAX_RECORDS);
    deliver(&mut sink, &one_more).unwrap();
    assert_eq!(seen.records(), records(&one_more));
}

#[test]
fn it_keeps_positions_for_a_limited_number_of_partitions() {
    let mut sink = MemorySink::with_capacity(MAX_PARTITIONS + 100);
    let seen = sink.handle();
    let one_each: Vec<Rec> = (0..MAX_PARTITIONS as PartitionId)
        .map(|partition| Rec::new(partition, 1, b"k", &[]))
        .collect();
    deliver(&mut sink, &one_each).unwrap();
    assert_eq!(seen.len(), MAX_PARTITIONS);
    assert_eq!(MAX_PARTITIONS, 65_536);

    // One partition more is refused, with whatever came in its batch.
    let last = MAX_PARTITIONS as PartitionId;
    let error = deliver(&mut sink, &[Rec::plain(7, 2), Rec::plain(last, 1)]).unwrap_err();
    assert!(error.0.contains("partitions"), "{error}");
    assert_eq!(seen.len(), MAX_PARTITIONS);
    assert_eq!(seen.position(7), Lsn(1));
    assert_eq!(seen.position(last), Lsn::ZERO);
    assert_eq!(seen.failures(), 1);

    // The partitions it knows go on.
    deliver(&mut sink, &[Rec::plain(7, 2), Rec::plain(last - 1, 2)]).unwrap();
    assert_eq!(seen.position(7), Lsn(2));
    assert_eq!(seen.position(last - 1), Lsn(2));
    assert_eq!(seen.len(), MAX_PARTITIONS + 2);
}

#[test]
fn clones_deliver_into_one_store() {
    let mut first = MemorySink::new();
    let mut second = first.clone();
    let seen = first.handle();
    deliver(&mut first, &run(0, 1..=2)).unwrap();
    deliver(&mut second, &run(1, 1..=2)).unwrap();
    deliver(&mut second, &run(0, 2..=3)).unwrap();

    let expected = [run(0, 1..=2), run(1, 1..=2), run(0, 3..=3)].concat();
    assert_eq!(seen.records(), records(&expected));
    assert_eq!(second.handle().records(), records(&expected));
    assert_eq!(first.position(1).unwrap(), Lsn(2));
    assert_eq!(second.position(0).unwrap(), Lsn(3));
    assert_eq!(seen.repeats(), 1);

    // A failure asked for through one handle meets whichever delivers next.
    second.handle().fail_next(1);
    assert!(deliver(&mut first, &run(0, 4..=4)).is_err());
    deliver(&mut second, &run(0, 4..=4)).unwrap();
    assert_eq!((seen.deliveries(), seen.failures()), (4, 1));

    // A sink made on its own shares nothing with them.
    let mut other = MemorySink::new();
    assert_eq!(other.position(0).unwrap(), Lsn::ZERO);
    assert!(other.handle().is_empty());
}

#[test]
fn a_sink_has_the_name_it_was_given() {
    assert_eq!(MemorySink::new().name(), "memory");
    assert_eq!(MemorySink::default().name(), "memory");
    assert_eq!(MemorySink::with_capacity(1).name(), "memory");
    let audit = MemorySink::new().named("audit");
    assert_eq!(audit.name(), "audit");
    // A clone keeps the name, and a rename of one leaves the other.
    let clone = audit.clone();
    assert_eq!(clone.name(), "audit");
    let mut renamed = clone.named("billing");
    assert_eq!(renamed.name(), "billing");
    assert_eq!(audit.name(), "audit");
    // Under either name they are one sink.
    deliver(&mut renamed, &run(0, 1..=1)).unwrap();
    assert_eq!(audit.handle().len(), 1);
}
