//! The checksum on every line of the file sink: a byte that changes after
//! it was synced is reported, not taken for where the sink goes on.

mod common;

use std::collections::BTreeMap;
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

#[test]
fn a_changed_last_line_is_reported_and_not_cut_off_as_a_torn_end() {
    let dir = dir("last-line");
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    deliver(&mut sink, &run(0, 1..=3)).unwrap();
    drop(sink);
    let first = dir.join("facts-000001.jsonl");
    change(&first, 4, "\"position\":3,", "\"position\":7,");
    let changed = fs::read(&first).unwrap();
    for _ in 0..2 {
        let error = JsonlSink::open(JsonlConfig::new(&dir)).unwrap_err();
        assert!(error.0.contains("line 4 of"), "{error}");
        assert!(error.0.contains("checksum"), "{error}");
        assert_eq!(fs::read(&first).unwrap(), changed);
    }
    // Without its line feed the same line is a torn end, and cut off.
    fs::write(&first, &changed[..changed.len() - 1]).unwrap();
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=2));
    // The open says so.
    let kept = fs::read(&first).unwrap().len();
    assert_eq!(sink.cut_at_open(), (changed.len() - 1 - kept) as u64);
    assert!(sink.cut_at_open() > 0);
    assert!(!sink.mended_at_open());
}

#[test]
fn a_last_line_that_lost_only_its_line_feed_is_kept_and_its_line_feed_put_back() {
    let records = run(0, 1..=3);
    // The line feed gone, or turned into another byte, zero among them.
    let ends: [Option<u8>; 6] = [
        None,
        Some(b' '),
        Some(b'x'),
        Some(b'}'),
        Some(0),
        Some(0xFF),
    ];
    for (case, end) in ends.iter().enumerate() {
        let dir = dir(&format!("line-feed-{case}"));
        let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
        deliver(&mut sink, &records).unwrap();
        drop(sink);
        let first = dir.join("facts-000001.jsonl");
        let whole = fs::read(&first).unwrap();
        let mut changed = whole.clone();
        assert_eq!(changed.pop(), Some(b'\n'));
        changed.extend(end);
        fs::write(&first, &changed).unwrap();

        let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(3), "case {case}");
        assert_eq!(fs::read(&first).unwrap(), whole, "case {case}");
        // The open says so, and that nothing was cut.
        assert!(sink.mended_at_open(), "case {case}");
        assert_eq!(sink.cut_at_open(), 0, "case {case}");
        // The next record goes after the line kept, on a line of its own.
        deliver(&mut sink, &run(0, 3..=4)).unwrap();
        assert_eq!(sink.repeats(), 1, "case {case}");
        drop(sink);
        assert_eq!(
            common::read_sink(&dir, "facts"),
            run(0, 1..=4),
            "case {case}"
        );
        // Opened again, it finds nothing to put right.
        let before = fs::read(&first).unwrap();
        let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(4), "case {case}");
        assert_eq!(fs::read(&first).unwrap(), before, "case {case}");
        assert!(!sink.mended_at_open(), "case {case}");
        assert_eq!(sink.cut_at_open(), 0, "case {case}");
    }

    // A line of a file written before lines carried checksums cannot be
    // checked: without its line feed it is a torn end, and cut off.
    let dir = dir("line-feed-before");
    fs::create_dir_all(&dir).unwrap();
    let first = dir.join("facts-000001.jsonl");
    let header = common::header_before_checksums(&BTreeMap::new());
    let kept = format!("{header}{}", common::lines_before_checksums(&run(0, 1..=2)));
    let old = format!("{header}{}", common::lines_before_checksums(&records));
    fs::write(&first, &old.as_bytes()[..old.len() - 1]).unwrap();
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(fs::read_to_string(&first).unwrap(), kept);
    assert_eq!(sink.cut_at_open(), (old.len() - 1 - kept.len()) as u64);
    assert!(!sink.mended_at_open());
}

#[test]
fn files_written_before_checksums_are_read_and_the_sink_goes_on_in_a_new_file() {
    let dir = dir("before");
    fs::create_dir_all(&dir).unwrap();
    let first = dir.join("facts-000001.jsonl");
    // A file as a sink wrote it before lines carried checksums, ending in a
    // torn line.
    let old = format!(
        "{}{}",
        common::header_before_checksums(&BTreeMap::new()),
        common::lines_before_checksums(&[run(0, 1..=3), run(1, 1..=2)].concat())
    );
    fs::write(&first, format!("{old}{{\"partition\":0,\"posit")).unwrap();

    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.file_number(), 2);
    assert_eq!(sink.position(0).unwrap(), Lsn(3));
    assert_eq!(sink.position(1).unwrap(), Lsn(2));
    // The old file lost its torn end and nothing else, and takes no more.
    assert_eq!(fs::read_to_string(&first).unwrap(), old);
    deliver(&mut sink, &run(0, 3..=5)).unwrap();
    drop(sink);
    assert_eq!(fs::read_to_string(&first).unwrap(), old);
    // The new file carries checksums from its header on.
    let positions = BTreeMap::from([(0, 3), (1, 2)]);
    assert_eq!(
        fs::read_to_string(dir.join("facts-000002.jsonl")).unwrap(),
        format!(
            "{}{}",
            common::header(&positions),
            common::lines(&run(0, 4..=5))
        )
    );
    let all = [run(0, 1..=3), run(1, 1..=2), run(0, 4..=5)].concat();
    assert_eq!(common::read_sink(&dir, "facts"), all);

    // Opened again, it goes on in the new file.
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.file_number(), 2);
    assert_eq!(sink.position(0).unwrap(), Lsn(5));
    assert_eq!(
        common::names(&dir),
        ["facts-000001.jsonl", "facts-000002.jsonl", "facts.lock"]
    );
}

#[test]
fn a_file_written_before_checksums_and_holding_only_a_header_is_followed_by_a_new_file() {
    let dir = dir("before-empty");
    fs::create_dir_all(&dir).unwrap();
    let old = common::header_before_checksums(&BTreeMap::new());
    fs::write(dir.join("facts-000001.jsonl"), &old).unwrap();
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.file_number(), 2);
    assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);
    assert_eq!(
        fs::read_to_string(dir.join("facts-000001.jsonl")).unwrap(),
        old
    );
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=2));
}
