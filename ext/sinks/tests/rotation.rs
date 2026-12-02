//! The file sink's numbered files: when the next one is begun, what its
//! header says, and which file a start goes on from.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use common::{Rec, append, deliver, of_partition, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::{Lsn, PartitionId, Sink};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("rotation", test)
}

/// Opens a sink that begins its next file once one has reached `limit`
/// bytes.
fn open(dir: &Path, limit: u64) -> JsonlSink {
    let mut config = JsonlConfig::new(dir);
    config.max_file_bytes = limit;
    JsonlSink::open(config).unwrap()
}

fn file(dir: &Path, number: u64) -> PathBuf {
    JsonlConfig::new(dir).file_path(number)
}

/// What each file should hold, byte for byte, after these batches were
/// delivered in turn to a sink with this limit: a batch goes into the next
/// file once the one being written holds a record and has reached the
/// limit.
fn files_for(batches: &[Vec<Rec>], limit: u64) -> Vec<String> {
    let mut positions: BTreeMap<PartitionId, u64> = BTreeMap::new();
    let mut files = vec![common::header(&positions)];
    let mut records = 0;
    for batch in batches {
        if batch.is_empty() {
            continue;
        }
        let current = files.last().unwrap();
        if records > 0 && current.len() as u64 >= limit {
            files.push(common::header(&positions));
            records = 0;
        }
        let current = files.last_mut().unwrap();
        for record in batch {
            current.push_str(&common::line(record));
            positions.insert(record.partition, record.lsn);
            records += 1;
        }
    }
    files
}

/// Checks that the directory holds exactly the files those batches make,
/// and the lock file.
fn check_files(dir: &Path, batches: &[Vec<Rec>], limit: u64) {
    let expected = files_for(batches, limit);
    let mut names: Vec<String> = (1..=expected.len() as u64)
        .map(|number| format!("facts-{number:06}.jsonl"))
        .collect();
    names.push("facts.lock".to_string());
    assert_eq!(common::names(dir), names);
    for (index, text) in expected.iter().enumerate() {
        let held = fs::read(file(dir, index as u64 + 1)).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&held),
            text.as_str(),
            "file {}",
            index + 1
        );
    }
}

#[test]
fn a_file_that_has_reached_its_size_is_followed_by_the_next() {
    let dir = dir("size");
    let limit = 400;
    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 1);
    let batches: Vec<Vec<Rec>> = (1..=18).map(|lsn| run(0, lsn..=lsn)).collect();
    for batch in &batches {
        deliver(&mut sink, batch).unwrap();
    }
    assert_eq!(sink.position(0).unwrap(), Lsn(18));

    let files = common::numbered(&dir, "facts");
    assert!(files.len() >= 4, "{} files", files.len());
    assert_eq!(sink.file_number(), files.len() as u64);
    let (_, full) = files.split_last().unwrap();
    for (number, path) in full {
        // Each reached the size with its last record, and not before.
        let len = fs::metadata(path).unwrap().len();
        let (_, records) = common::read_file(path);
        let last_line = common::line(records.last().unwrap()).len() as u64;
        assert!(len >= limit, "file {number} is {len} bytes");
        assert!(len - last_line < limit, "file {number} is {len} bytes");
    }
    check_files(&dir, &batches, limit);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=18));
}

#[test]
fn a_batch_is_never_split_between_files() {
    let dir = dir("whole-batches");
    let limit = 300;
    let mut sink = open(&dir, limit);
    let batches = [
        run(0, 1..=5),
        run(0, 6..=6),
        run(0, 7..=15),
        run(0, 16..=17),
    ];
    for batch in &batches {
        deliver(&mut sink, batch).unwrap();
    }
    drop(sink);

    // The first batch alone passes the limit and stays whole. The second
    // begins a file and leaves room, so the third follows it there, all
    // nine records of it, however far past the limit that goes.
    assert_eq!(common::read_file(&file(&dir, 1)).1, run(0, 1..=5));
    assert_eq!(common::read_file(&file(&dir, 2)).1, run(0, 6..=15));
    assert_eq!(common::read_file(&file(&dir, 3)).1, run(0, 16..=17));
    assert!(fs::metadata(file(&dir, 2)).unwrap().len() > 3 * limit);
    check_files(&dir, &batches, limit);
}

#[test]
fn the_next_file_waits_for_a_first_record() {
    for limit in [0, 1] {
        let dir = dir(&format!("first-record-{limit}"));
        let mut sink = open(&dir, limit);
        // A file that holds only its header has reached such a limit
        // already, and is not left empty for that.
        deliver(&mut sink, &run(0, 1..=2)).unwrap();
        assert_eq!(sink.file_number(), 1);
        deliver(&mut sink, &run(0, 3..=3)).unwrap();
        assert_eq!(sink.file_number(), 2);
        drop(sink);

        // A start begins no file, and neither does a batch that brings
        // nothing new.
        let mut sink = open(&dir, limit);
        assert_eq!(sink.file_number(), 2);
        deliver(&mut sink, &run(0, 1..=3)).unwrap();
        deliver(&mut sink, &[]).unwrap();
        assert_eq!(sink.file_number(), 2);
        assert_eq!(sink.repeats(), 3);
        deliver(&mut sink, &run(0, 4..=6)).unwrap();
        assert_eq!(sink.file_number(), 3);
        drop(sink);

        check_files(&dir, &[run(0, 1..=2), run(0, 3..=3), run(0, 4..=6)], limit);
        assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=6));
    }
}

#[test]
fn every_header_says_where_each_partition_was() {
    let dir = dir("headers");
    let limit = 500;
    let mut sink = open(&dir, limit);
    let mut rng = Rng::new(0x4EAD);
    let mut next = [1u64; 4];
    let mut batches = Vec::new();
    for round in 0..36 {
        // Partition 3 is heard of early and then never again, so only the
        // headers carry its position on.
        let partition = if round == 1 { 3 } else { rng.below(3) as usize };
        let count = rng.range(1, 3);
        let from = next[partition];
        next[partition] += count;
        let batch = run(partition as PartitionId, from..=from + count - 1);
        deliver(&mut sink, &batch).unwrap();
        batches.push(batch);
    }
    for (partition, next) in next.iter().enumerate() {
        assert_eq!(
            sink.position(partition as PartitionId).unwrap(),
            Lsn(next - 1)
        );
    }
    assert!(sink.file_number() >= 6, "{} files", sink.file_number());
    drop(sink);

    check_files(&dir, &batches, limit);
    // The reader that checks each header against the records before it.
    let records = common::read_sink(&dir, "facts");
    for (partition, next) in next.iter().enumerate() {
        assert_eq!(
            of_partition(&records, partition as PartitionId),
            run(partition as PartitionId, 1..=next - 1)
        );
    }
    let (header, _) = common::read_file(&common::numbered(&dir, "facts").last().unwrap().1);
    assert_eq!(header.get(&3), Some(&(next[3] - 1)));
}

#[test]
fn a_start_goes_on_from_the_newest_file() {
    let dir = dir("newest");
    let limit = 250;
    let mut batches: Vec<Vec<Rec>> = (1..=7).map(|lsn| run(0, lsn..=lsn)).collect();
    let mut sink = open(&dir, limit);
    for batch in &batches {
        deliver(&mut sink, batch).unwrap();
    }
    let newest = sink.file_number();
    assert_eq!(newest, 3);
    assert_eq!(common::read_file(&file(&dir, 3)).1, run(0, 7..=7));
    drop(sink);

    // The newest file is found, and since it is not full it is the one
    // that goes on being written.
    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 3);
    assert_eq!(sink.position(0).unwrap(), Lsn(7));
    batches.push(run(0, 8..=8));
    deliver(&mut sink, &batches[7]).unwrap();
    assert_eq!(sink.file_number(), 3);
    assert_eq!(common::read_file(&file(&dir, 3)).1, run(0, 7..=8));
    drop(sink);
    check_files(&dir, &batches, limit);

    // The limit is the one of the sink that is running: a larger one keeps
    // to the file, a smaller one leaves it at once.
    let mut sink = open(&dir, 1 << 20);
    deliver(&mut sink, &run(0, 9..=12)).unwrap();
    assert_eq!(sink.file_number(), 3);
    drop(sink);
    let mut sink = open(&dir, 10);
    assert_eq!(sink.file_number(), 3);
    deliver(&mut sink, &run(0, 13..=13)).unwrap();
    assert_eq!(sink.file_number(), 4);
    drop(sink);
    assert_eq!(common::read_file(&file(&dir, 3)).1, run(0, 7..=12));
    assert_eq!(common::read_file(&file(&dir, 4)).1, run(0, 13..=13));
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=13));
}

#[test]
fn older_files_can_be_taken_away() {
    let dir = dir("older-gone");
    let limit = 200;
    let mut sink = open(&dir, limit);
    // Partition 1 is in the first file and in no later one.
    deliver(&mut sink, &run(1, 1..=3)).unwrap();
    for lsn in 1..=6 {
        deliver(&mut sink, &run(0, lsn..=lsn)).unwrap();
    }
    let newest = sink.file_number();
    assert!(newest >= 3, "{newest} files");
    drop(sink);
    for number in 1..newest {
        fs::remove_file(file(&dir, number)).unwrap();
    }

    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), newest);
    assert_eq!(sink.position(0).unwrap(), Lsn(6));
    assert_eq!(sink.position(1).unwrap(), Lsn(3));
    // What it had is still left out, and what is new goes on from there.
    deliver(&mut sink, &run(1, 2..=4)).unwrap();
    assert_eq!(sink.repeats(), 2);
    deliver(&mut sink, &run(0, 5..=7)).unwrap();
    assert_eq!(sink.repeats(), 4);
    assert_eq!(sink.position(0).unwrap(), Lsn(7));
    assert_eq!(sink.position(1).unwrap(), Lsn(4));
    drop(sink);

    let files = common::numbered(&dir, "facts");
    assert_eq!(files[0].0, newest);
    let (header, _) = common::read_file(&files[0].1);
    assert_eq!(header.get(&1), Some(&3));
    let left = common::read_sink(&dir, "facts");
    assert_eq!(of_partition(&left, 1), run(1, 4..=4));
    assert_eq!(of_partition(&left, 0).last(), Some(&Rec::plain(0, 7)));
}

#[test]
fn file_numbers_go_on_past_six_digits() {
    let dir = dir("numbers");
    let limit = 100;
    let mut sink = open(&dir, limit);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);
    fs::rename(file(&dir, 1), file(&dir, 999_999)).unwrap();

    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 999_999);
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    deliver(&mut sink, &run(0, 3..=3)).unwrap();
    assert_eq!(sink.file_number(), 1_000_000);
    deliver(&mut sink, &run(0, 4..=4)).unwrap();
    assert_eq!(sink.file_number(), 1_000_001);
    drop(sink);
    assert_eq!(
        common::names(&dir),
        [
            "facts-1000000.jsonl",
            "facts-1000001.jsonl",
            "facts-999999.jsonl",
            "facts.lock"
        ]
    );

    // The newest is the highest number, not the last name in order.
    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 1_000_001);
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    deliver(&mut sink, &run(0, 5..=5)).unwrap();
    assert_eq!(sink.file_number(), 1_000_002);
    drop(sink);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=5));
}

#[test]
fn a_file_left_under_its_temporary_name_is_replaced() {
    // Left by a crash while the very first file was being made.
    let dir = dir("temporary");
    fs::create_dir_all(&dir).unwrap();
    let first_tmp = dir.join("facts-000001.jsonl.tmp");
    fs::write(&first_tmp, "{\"posit").unwrap();
    let limit = 100;
    let mut sink = open(&dir, limit);
    assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);

    // Left by a crash while the next file was being made: the start goes
    // on from the file before it, and the next file is made afresh.
    let second_tmp = dir.join("facts-000002.jsonl.tmp");
    let junk = "{\"positions\":[[0,999]]}\n".repeat(50);
    fs::write(&second_tmp, &junk).unwrap();
    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 1);
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(fs::read_to_string(&second_tmp).unwrap(), junk);
    deliver(&mut sink, &run(0, 3..=3)).unwrap();
    assert_eq!(sink.file_number(), 2);
    drop(sink);
    assert_eq!(
        common::names(&dir),
        ["facts-000001.jsonl", "facts-000002.jsonl", "facts.lock"]
    );
    check_files(&dir, &[run(0, 1..=2), run(0, 3..=3)], limit);
}

#[test]
fn a_file_that_holds_only_its_header_is_the_newest() {
    // A crash after the next file was begun and before a record reached it.
    let dir = dir("header-only");
    let limit = 100;
    let mut sink = open(&dir, limit);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    deliver(&mut sink, &run(2, 1..=1)).unwrap();
    assert_eq!(sink.file_number(), 2);
    drop(sink);
    let positions = BTreeMap::from([(0, 2), (2, 1)]);
    fs::write(file(&dir, 3), common::header(&positions)).unwrap();

    let mut sink = open(&dir, limit);
    assert_eq!(sink.file_number(), 3);
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(sink.position(1).unwrap(), Lsn::ZERO);
    assert_eq!(sink.position(2).unwrap(), Lsn(1));
    // It is written into, not passed over.
    deliver(&mut sink, &run(0, 3..=3)).unwrap();
    assert_eq!(sink.file_number(), 3);
    deliver(&mut sink, &run(2, 2..=2)).unwrap();
    assert_eq!(sink.file_number(), 4);
    drop(sink);
    check_files(
        &dir,
        &[run(0, 1..=2), run(2, 1..=1), run(0, 3..=3), run(2, 2..=2)],
        limit,
    );
    // The files as they would be had the third been begun for its batch:
    // the same records, each once.
    let records = common::read_sink(&dir, "facts");
    assert_eq!(of_partition(&records, 0), run(0, 1..=3));
    assert_eq!(of_partition(&records, 2), run(2, 1..=2));
}

#[test]
fn something_in_the_way_of_the_next_file_stops_the_sink_until_it_is_gone() {
    for obstacle in ["a directory", "an empty file", "a file of something else"] {
        let dir = dir(&format!("in-the-way-{}", obstacle.replace(' ', "-")));
        let limit = 100;
        let mut sink = open(&dir, limit);
        deliver(&mut sink, &run(0, 1..=2)).unwrap();
        let held = fs::read(file(&dir, 1)).unwrap();

        let next = file(&dir, 2);
        match obstacle {
            "a directory" => fs::create_dir(&next).unwrap(),
            "an empty file" => fs::write(&next, "").unwrap(),
            _ => fs::write(&next, "{\"not\":\"a header\"}\n").unwrap(),
        }
        let in_the_way = || match obstacle {
            "a directory" => Vec::new(),
            _ => fs::read(&next).unwrap(),
        };
        let before = in_the_way();

        // The batch that needs the next file fails, nothing of it is kept,
        // and what is in the way is left as it is.
        let error = deliver(&mut sink, &run(0, 3..=4)).unwrap_err();
        assert!(
            error.0.contains("facts-000002.jsonl"),
            "{obstacle}: {error}"
        );
        assert!(error.0.contains("in the way"), "{obstacle}: {error}");
        assert_eq!(fs::read(file(&dir, 1)).unwrap(), held);
        assert_eq!(in_the_way(), before);

        // While it is there the sink says so whatever it is asked, rather
        // than report a position it cannot stand behind.
        assert!(sink.position(0).is_err(), "{obstacle}");
        assert!(deliver(&mut sink, &run(0, 3..=4)).is_err(), "{obstacle}");
        assert!(deliver(&mut sink, &[]).is_err(), "{obstacle}");
        assert_eq!(fs::read(file(&dir, 1)).unwrap(), held);
        assert_eq!(in_the_way(), before);
        assert_eq!(next.is_dir(), obstacle == "a directory");

        // Bytes that reached the file without ever being synced, whole
        // lines among them, do not count: the sink never said they were
        // delivered.
        append(&file(&dir, 1), common::lines(&run(0, 3..=4)).as_bytes());
        append(&file(&dir, 1), b"{\"partition\":0,\"posit");

        // Once the way is clear the sink goes on by itself, and the batch
        // arrives when the follower delivers it again.
        if obstacle == "a directory" {
            fs::remove_dir(&next).unwrap();
        } else {
            fs::remove_file(&next).unwrap();
        }
        assert_eq!(sink.position(0).unwrap(), Lsn(2), "{obstacle}");
        assert_eq!(fs::read(file(&dir, 1)).unwrap(), held);
        deliver(&mut sink, &run(0, 3..=4)).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(4));
        assert_eq!(sink.file_number(), 2);
        assert_eq!(sink.repeats(), 0);
        drop(sink);
        check_files(&dir, &[run(0, 1..=2), run(0, 3..=4)], limit);
    }
}

#[test]
fn a_start_with_something_in_place_of_the_newest_file_fails_and_touches_nothing() {
    let dir = dir("newest-not-a-file");
    let limit = 100;
    let mut sink = open(&dir, limit);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);
    let held = fs::read(file(&dir, 1)).unwrap();

    // A directory under the name of a later file: the sink cannot tell
    // what became of the records that file should hold, and does not guess.
    fs::create_dir(file(&dir, 2)).unwrap();
    let mut config = JsonlConfig::new(&dir);
    config.max_file_bytes = limit;
    let error = JsonlSink::open(config.clone()).unwrap_err();
    assert!(error.0.contains("facts-000002.jsonl"), "{error}");
    assert_eq!(fs::read(file(&dir, 1)).unwrap(), held);
    assert!(file(&dir, 2).is_dir());

    fs::remove_dir(file(&dir, 2)).unwrap();
    let mut sink = JsonlSink::open(config).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(sink.file_number(), 1);
}
