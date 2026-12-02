//! The checksum on every line of the file sink: a byte that changes after
//! it was synced is reported, not taken for where the sink goes on.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{deliver, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_core::{Lsn, Sink};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("checksum", test)
}

/// Replaces the one place where `from` stands in the line `line` (counted
/// from 1) of a file with `to`, which is as long.
fn change(path: &Path, line: usize, from: &str, to: &str) {
    assert_eq!(from.len(), to.len());
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    assert_eq!(
        lines[line - 1].matches(from).count(),
        1,
        "{}",
        lines[line - 1]
    );
    lines[line - 1] = lines[line - 1].replace(from, to);
    fs::write(path, lines.concat()).unwrap();
}

#[test]
fn a_changed_digit_of_a_position_in_a_header_is_reported_by_open() {
    for (case, to) in ["[1,13]", "[1,11]", "[1,92]"].iter().enumerate() {
        let dir = dir(&format!("header-{case}"));
        let mut config = JsonlConfig::new(&dir);
        config.max_file_bytes = 1;
        let mut sink = JsonlSink::open(config.clone()).unwrap();
        // Partition 1 has records in the first file only, so the second
        // file's header is all that says where it got to.
        deliver(&mut sink, &run(1, 1..=12)).unwrap();
        deliver(&mut sink, &run(0, 1..=3)).unwrap();
        assert_eq!(sink.file_number(), 2);
        drop(sink);
        let second = config.file_path(2);
        change(&second, 1, "[1,12]", to);
        let changed = fs::read(&second).unwrap();

        for _ in 0..2 {
            let error = JsonlSink::open(config.clone()).unwrap_err();
            assert!(error.0.contains("line 1 of"), "{error}");
            assert!(error.0.contains("facts-000002.jsonl"), "{error}");
            assert!(error.0.contains("checksum"), "{error}");
            assert_eq!(fs::read(&second).unwrap(), changed);
        }
        // Put back, it opens where it was.
        change(&second, 1, to, "[1,12]");
        let mut sink = JsonlSink::open(config).unwrap();
        assert_eq!(sink.position(1).unwrap(), Lsn(12));
        assert_eq!(sink.position(0).unwrap(), Lsn(3));
    }
}

#[test]
fn a_changed_digit_of_the_last_position_of_a_partition_is_reported_by_open() {
    for (case, to) in ["\"position\":4,", "\"position\":2,", "\"position\":9,"]
        .iter()
        .enumerate()
    {
        let dir = dir(&format!("record-{case}"));
        let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
        deliver(&mut sink, &run(0, 1..=3)).unwrap();
        deliver(&mut sink, &run(1, 1..=2)).unwrap();
        drop(sink);
        // Line 4 holds the last record of partition 0.
        let first = dir.join("facts-000001.jsonl");
        change(&first, 4, "\"position\":3,", to);
        let changed = fs::read(&first).unwrap();

        let error = JsonlSink::open(JsonlConfig::new(&dir)).unwrap_err();
        assert!(error.0.contains("line 4 of"), "{error}");
        assert!(error.0.contains("facts-000001.jsonl"), "{error}");
        assert!(error.0.contains("checksum"), "{error}");
        assert_eq!(fs::read(&first).unwrap(), changed);
    }
}
