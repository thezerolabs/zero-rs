//! A gap in the positions of a partition: the file sink refuses a record
//! above the next position its partition expects.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{Rec, deliver, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_core::{Lsn, Sink};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("gap", test)
}

/// Plain records of one partition at these positions, in this order.
fn at(partition: u32, positions: &[u64]) -> Vec<Rec> {
    positions
        .iter()
        .map(|lsn| Rec::plain(partition, *lsn))
        .collect()
}

#[test]
fn a_batch_with_a_gap_is_refused_at_the_gap_and_nothing_of_it_is_written() {
    let dir = dir("refused");
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    let first = dir.join("facts-000001.jsonl");
    let empty = fs::read(&first).unwrap();
    for _ in 0..2 {
        let error = deliver(&mut sink, &at(0, &[1, 2, 4])).unwrap_err();
        assert!(error.0.contains("position 4 of partition 0"), "{error}");
        assert!(error.0.contains("expected position 3"), "{error}");
        assert_eq!(fs::read(&first).unwrap(), empty);
        assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);
        assert_eq!(sink.repeats(), 0);
    }
    // Without the gap the batch goes in.
    deliver(&mut sink, &run(0, 1..=3)).unwrap();
    let held = fs::read(&first).unwrap();

    // Above the last position written, in a partition never seen, and
    // after records given again in the same batch.
    let cases: [(Vec<Rec>, &str, &str); 4] = [
        (
            at(0, &[5]),
            "position 5 of partition 0",
            "expected position 4",
        ),
        (
            at(1, &[2]),
            "position 2 of partition 1",
            "expected position 1",
        ),
        (
            at(0, &[2, 3, 5]),
            "position 5 of partition 0",
            "expected position 4",
        ),
        (
            [at(1, &[1, 2]), at(0, &[4, 6])].concat(),
            "position 6 of partition 0",
            "expected position 5",
        ),
    ];
    for (batch, given, expected) in &cases {
        let error = deliver(&mut sink, batch).unwrap_err();
        assert!(error.0.contains(given), "{error}");
        assert!(error.0.contains(expected), "{error}");
        assert_eq!(fs::read(&first).unwrap(), held);
        assert_eq!(sink.position(0).unwrap(), Lsn(3));
        assert_eq!(sink.position(1).unwrap(), Lsn::ZERO);
        assert_eq!(sink.repeats(), 0);
    }
    drop(sink);

    // After a restart the next position comes from the files.
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    let error = deliver(&mut sink, &at(0, &[5])).unwrap_err();
    assert!(error.0.contains("expected position 4"), "{error}");
    deliver(&mut sink, &at(0, &[3, 4, 5])).unwrap();
    deliver(&mut sink, &run(1, 1..=1)).unwrap();
    assert_eq!(sink.repeats(), 1);
    drop(sink);
    let all = [run(0, 1..=5), run(1, 1..=1)].concat();
    assert_eq!(common::read_sink(&dir, "facts"), all);
}
