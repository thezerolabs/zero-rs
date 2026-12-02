//! The lock that keeps a second sink out of a directory and name that one
//! is using.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{deliver, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_core::{Lsn, Sink};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("lock", test)
}

fn named(dir: &Path, name: &str) -> JsonlConfig {
    let mut config = JsonlConfig::new(dir);
    config.name = name.to_string();
    config
}

// The lock is taken on an open file, not by a process, so a second sink in
// this same process is refused as one in another process is. A lock that
// belonged to the process would let the second sink in, and this test would
// fail.
#[test]
fn a_second_sink_on_a_directory_in_use_is_refused() {
    let dir = dir("second");
    let mut first = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    deliver(&mut first, &run(0, 1..=2)).unwrap();
    let held = fs::read(dir.join("facts-000001.jsonl")).unwrap();

    for _ in 0..2 {
        let error = JsonlSink::open(JsonlConfig::new(&dir)).unwrap_err();
        assert!(error.0.contains(&dir.display().to_string()), "{error}");
        assert!(error.0.contains("lock"), "{error}");
    }
    // The refused sink changed nothing, and the first goes on.
    assert_eq!(fs::read(dir.join("facts-000001.jsonl")).unwrap(), held);
    deliver(&mut first, &run(0, 3..=3)).unwrap();
    assert_eq!(first.position(0).unwrap(), Lsn(3));

    // Once the first is gone, the next sink opens and goes on from it.
    drop(first);
    let mut next = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(next.position(0).unwrap(), Lsn(3));
    deliver(&mut next, &run(0, 4..=4)).unwrap();
    drop(next);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=4));
}

#[test]
fn sinks_of_other_names_share_a_directory_and_each_name_is_locked() {
    let dir = dir("names");
    let mut facts = JsonlSink::open(named(&dir, "facts")).unwrap();
    let mut europe = JsonlSink::open(named(&dir, "facts-eu")).unwrap();
    assert!(JsonlSink::open(named(&dir, "facts")).is_err());
    assert!(JsonlSink::open(named(&dir, "facts-eu")).is_err());
    deliver(&mut facts, &run(0, 1..=1)).unwrap();
    deliver(&mut europe, &run(0, 1..=2)).unwrap();

    drop(facts);
    let mut facts = JsonlSink::open(named(&dir, "facts")).unwrap();
    assert!(JsonlSink::open(named(&dir, "facts-eu")).is_err());
    assert_eq!(facts.position(0).unwrap(), Lsn(1));
    assert_eq!(europe.position(0).unwrap(), Lsn(2));
}

#[test]
fn a_lock_file_left_behind_is_neither_read_nor_in_the_way() {
    let dir = dir("left-behind");
    fs::create_dir_all(&dir).unwrap();
    // What a sink that stopped left, and something written into it since.
    fs::write(dir.join("facts.lock"), b"not a file of the sink\n").unwrap();
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.file_number(), 1);
    assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);
    assert_eq!(
        fs::read(dir.join("facts.lock")).unwrap(),
        b"not a file of the sink\n"
    );
    assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
}
