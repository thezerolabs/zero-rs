//! A gap in the positions of a partition: the file sink refuses a record
//! above the next position its partition expects, unless it is told to
//! accept gaps.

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

#[test]
fn a_sink_told_to_accept_gaps_takes_a_batch_with_a_gap() {
    let dir = dir("accepted");
    let mut config = JsonlConfig::new(&dir);
    assert!(!config.accept_gaps);
    config.accept_gaps = true;
    let mut sink = JsonlSink::open(config.clone()).unwrap();
    deliver(&mut sink, &at(0, &[1, 2, 4])).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    // A partition first given above position 1, and records it has, given
    // again before a gap: those are still left out.
    deliver(&mut sink, &[at(1, &[7]), at(0, &[3, 4, 9])].concat()).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(9));
    assert_eq!(sink.position(1).unwrap(), Lsn(7));
    assert_eq!(sink.repeats(), 2);
    assert_eq!(sink.config(), &config);
    drop(sink);
    let taken = [at(0, &[1, 2, 4]), at(1, &[7]), at(0, &[9])].concat();
    assert_eq!(common::read_sink(&dir, "facts"), taken);

    // The files say nothing of the setting: opened without it, the sink
    // goes on from the same positions and refuses the next gap.
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(9));
    let error = deliver(&mut sink, &at(0, &[11])).unwrap_err();
    assert!(error.0.contains("expected position 10"), "{error}");
    deliver(&mut sink, &at(0, &[10, 11])).unwrap();
    drop(sink);
    let taken = [taken, at(0, &[10, 11])].concat();
    assert_eq!(common::read_sink(&dir, "facts"), taken);
}
