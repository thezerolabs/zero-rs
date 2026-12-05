//! The file sink across restarts and crashes: where it goes on, what it
//! cuts off, and what it refuses to touch.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{Rec, append, deliver, run};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::{Lsn, Sink};

const HEADER: &str = "{\"positions\":[],\"crc32c\":\"c7dd1acc\"}\n";

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("restart", test)
}

fn open(dir: &Path) -> JsonlSink {
    JsonlSink::open(JsonlConfig::new(dir)).unwrap()
}

fn first(dir: &Path) -> PathBuf {
    dir.join("facts-000001.jsonl")
}

/// The configuration of a sink that accepts gaps in the positions of a
/// partition, as one of these tests delivers them.
fn accepting_gaps(dir: &Path) -> JsonlConfig {
    JsonlConfig {
        accept_gaps: true,
        ..JsonlConfig::new(dir)
    }
}

/// A directory whose first file holds these records, delivered by a sink
/// that has since stopped.
fn holding(test: &str, records: &[Rec]) -> PathBuf {
    let dir = dir(test);
    let mut sink = open(&dir);
    deliver(&mut sink, records).unwrap();
    dir
}

/// The positions a sink reports for partitions 0 to 3.
fn positions(sink: &mut JsonlSink) -> [u64; 4] {
    [0, 1, 2, 3].map(|partition| sink.position(partition).unwrap().0)
}

#[test]
fn the_position_survives_a_restart() {
    let dir = dir("position");
    let mut sink = open(&dir);
    assert_eq!(positions(&mut sink), [0, 0, 0, 0]);
    deliver(&mut sink, &run(0, 1..=3)).unwrap();
    deliver(&mut sink, &run(1, 1..=2)).unwrap();
    assert_eq!(positions(&mut sink), [3, 2, 0, 0]);
    drop(sink);

    let mut sink = open(&dir);
    assert_eq!(positions(&mut sink), [3, 2, 0, 0]);
    assert_eq!(sink.file_number(), 1);
    deliver(&mut sink, &run(0, 4..=5)).unwrap();
    deliver(&mut sink, &run(3, 1..=1)).unwrap();
    assert_eq!(positions(&mut sink), [5, 2, 0, 1]);
    drop(sink);

    // A start changes nothing in the files, however often it happens.
    let before = fs::read(first(&dir)).unwrap();
    for _ in 0..3 {
        let mut sink = open(&dir);
        assert_eq!(positions(&mut sink), [5, 2, 0, 1]);
        assert_eq!(sink.repeats(), 0);
    }
    assert_eq!(fs::read(first(&dir)).unwrap(), before);
    assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);

    let all = [run(0, 1..=3), run(1, 1..=2), run(0, 4..=5), run(3, 1..=1)].concat();
    assert_eq!(common::read_sink(&dir, "facts"), all);
    assert_eq!(
        common::text_of(&dir, "facts-000001.jsonl"),
        format!("{HEADER}{}", common::lines(&all))
    );
}

#[test]
fn a_torn_final_line_is_cut_off() {
    let whole = run(0, 1..=3);
    let next = common::line(&Rec::plain(0, 4));
    let pieces: [&[u8]; 7] = [
        b"{",
        &next.as_bytes()[..14],
        &next.as_bytes()[..next.len() / 2],
        &next.as_bytes()[..next.len() - 2],
        b"\xFF\xFE not even text",
        b" ",
        b"]}",
    ];
    for (case, piece) in pieces.iter().enumerate() {
        let dir = holding(&format!("torn-{case}"), &whole);
        let before = fs::read(first(&dir)).unwrap();
        append(&first(&dir), piece);

        let mut sink = open(&dir);
        assert_eq!(sink.position(0).unwrap(), Lsn(3), "piece {case}");
        assert_eq!(fs::read(first(&dir)).unwrap(), before, "piece {case}");
        assert_eq!(sink.cut_at_open(), piece.len() as u64, "piece {case}");
        assert!(!sink.mended_at_open(), "piece {case}");

        // The record whose line was torn comes again and is written whole.
        deliver(&mut sink, &[Rec::plain(0, 4)]).unwrap();
        assert_eq!(sink.repeats(), 0);
        assert_eq!(sink.position(0).unwrap(), Lsn(4));
        drop(sink);
        assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=4));
    }

    // All of the line but its line feed is no torn end: its checksum shows
    // it whole, so it is kept and its line feed put back.
    let dir = holding("torn-line-feed", &whole);
    append(&first(&dir), &next.as_bytes()[..next.len() - 1]);
    let mut sink = open(&dir);
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    assert_eq!(sink.cut_at_open(), 0);
    assert!(sink.mended_at_open());
    deliver(&mut sink, &[Rec::plain(0, 4)]).unwrap();
    assert_eq!(sink.repeats(), 1);
    drop(sink);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=4));
}

#[test]
fn a_newest_file_written_without_padding_takes_no_more_and_the_next_file_is_begun() {
    // A file as a sink wrote it before its batches were padded to the
    // write unit: lines with checksums, and no spaces before a line feed.
    // Its last unit holds acknowledged records, so nothing more goes into
    // it (D498).
    let dir = dir("unpadded");
    fs::create_dir_all(&dir).unwrap();
    let old = format!(
        "{}{}",
        common::header(&std::collections::BTreeMap::new()),
        common::lines(&run(0, 1..=3))
    );
    fs::write(first(&dir), &old).unwrap();

    let mut sink = open(&dir);
    assert_eq!(sink.position(0).unwrap(), Lsn(3));
    assert_eq!(sink.file_number(), 2);
    assert_eq!((sink.cut_at_open(), sink.mended_at_open()), (0, false));
    deliver(&mut sink, &run(0, 3..=5)).unwrap();
    assert_eq!(sink.repeats(), 1);
    drop(sink);
    assert_eq!(fs::read_to_string(first(&dir)).unwrap(), old);
    let positions = std::collections::BTreeMap::from([(0, 3)]);
    assert_eq!(
        common::text_of(&dir, "facts-000002.jsonl"),
        format!(
            "{}{}",
            common::header(&positions),
            common::lines(&run(0, 4..=5))
        )
    );
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=5));

    // Opened again, it goes on in the new file, which ends on the unit.
    let sink = open(&dir);
    assert_eq!(sink.file_number(), 2);
    assert_eq!(fs::read_to_string(first(&dir)).unwrap(), old);
    assert_eq!(
        common::names(&dir),
        ["facts-000001.jsonl", "facts-000002.jsonl", "facts.lock"]
    );
}

#[test]
fn whole_lines_found_at_a_start_count_as_delivered() {
    // The sink stopped after two lines of a batch of three had reached the
    // file and before it could say so.
    let dir = holding("unacknowledged", &run(0, 1..=3));
    let mut left = common::lines(&run(0, 4..=5)).into_bytes();
    let torn = common::line(&Rec::plain(0, 6));
    left.extend_from_slice(&torn.as_bytes()[..torn.len() - 9]);
    append(&first(&dir), &left);

    let mut sink = open(&dir);
    assert_eq!(sink.position(0).unwrap(), Lsn(5));
    assert_eq!(
        common::text_of(&dir, "facts-000001.jsonl"),
        format!("{HEADER}{}", common::lines(&run(0, 1..=5)))
    );
    // The file now ends inside a write unit, where the next batch would go
    // into the unit that holds the lines found: it takes no more, and the
    // next file is begun.
    assert_eq!(sink.file_number(), 2);
    // Given the whole batch again, it takes only the record it lacks.
    deliver(&mut sink, &run(0, 4..=6)).unwrap();
    assert_eq!(sink.repeats(), 2);
    drop(sink);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=6));
}

#[test]
fn every_truncation_of_a_file_opens_at_its_last_whole_line() {
    let records = [
        Rec {
            at: 7,
            ..Rec::new(0, 1, b"a", &[b"x"])
        },
        Rec {
            at: 8,
            ..Rec::new(2, 1, b"", &[])
        },
        Rec {
            at: 9,
            ..Rec::new(0, 2, b"b", &[b"\0"])
        },
        Rec {
            at: 10,
            ..Rec::new(1, 1, b"c", &[b"y", b"z"])
        },
        Rec {
            at: 11,
            ..Rec::new(2, 2, b"d", &[])
        },
    ];
    let source = holding("truncation-source", &records);
    let unit = common::unit_in(&source) as usize;
    let bytes = fs::read(first(&source)).unwrap();
    assert_eq!(
        common::unpadded(&bytes, unit as u64),
        format!("{HEADER}{}", common::lines(&records))
    );
    // The header and the batch, each padded to the unit.
    assert_eq!(bytes.len(), 2 * unit);
    let ends: Vec<usize> = (0..bytes.len())
        .filter(|at| bytes[*at] == b'\n')
        .map(|at| at + 1)
        .collect();
    assert_eq!(ends.len(), records.len() + 1);
    assert_eq!((ends[0], ends[records.len()]), (unit, 2 * unit));
    // Every cut but those inside the runs of spaces that pad the header and
    // the last line, of which one in 61 and the last two of each.
    let padding = |at: usize| bytes[at..].iter().take_while(|b| **b == b' ').count();
    let cuts: Vec<usize> = (0..bytes.len())
        .filter(|cut| {
            let spaces = padding(*cut);
            *cut == 0 || bytes[*cut - 1] != b' ' || spaces < 2 || cut % 61 == 0
        })
        .collect();
    assert!(cuts.len() < bytes.len() / 4);
    // Where the last record ends and the spaces that pad it begin.
    let last = ends[records.len()] - 1;
    let record_end = last
        - bytes[..last]
            .iter()
            .rev()
            .take_while(|b| **b == b' ')
            .count();

    let dir = dir("truncation");
    fs::create_dir_all(&dir).unwrap();
    let second = dir.join("facts-000002.jsonl");
    for cut in cuts {
        if second.exists() {
            fs::remove_file(&second).unwrap();
        }
        fs::write(first(&dir), &bytes[..cut]).unwrap();
        let opened = JsonlSink::open(JsonlConfig::new(&dir));
        if cut < ends[0] {
            // Without a whole header nothing can be read, and nothing is
            // changed.
            assert!(opened.is_err(), "cut at {cut}");
            assert_eq!(fs::read(first(&dir)).unwrap(), &bytes[..cut]);
            continue;
        }
        let mut sink = opened.unwrap_or_else(|error| panic!("cut at {cut}: {error}"));
        // A last record that lacks only its line feed is kept, and its line
        // feed put back. So is the last of the batch cut where its padding
        // begins, or one byte into it, which is then read as its line feed:
        // the line ends where the record does.
        let mended_last = cut == record_end || cut == record_end + 1;
        let mended = mended_last || ends[1..].contains(&(cut + 1));
        let whole = match mended_last {
            true => records.len(),
            false => {
                ends.iter()
                    .filter(|end| **end <= cut + usize::from(mended))
                    .count()
                    - 1
            }
        };
        let kept = match mended_last {
            true => [&bytes[..record_end], b"\n"].concat(),
            false => bytes[..ends[whole]].to_vec(),
        };
        let mut expected = [0u64; 4];
        for record in &records[..whole] {
            expected[record.partition as usize] = record.lsn;
        }
        assert_eq!(positions(&mut sink), expected, "cut at {cut}");
        assert_eq!(fs::read(first(&dir)).unwrap(), kept, "cut at {cut}");
        assert_eq!(sink.mended_at_open(), mended, "cut at {cut}");
        let cut_off = if mended { 0 } else { cut - ends[whole] };
        assert_eq!(sink.cut_at_open(), cut_off as u64, "cut at {cut}");
        // Kept to the end of a line inside a write unit, the file takes no
        // more, and the next file is begun.
        let on_unit = kept.len().is_multiple_of(unit);
        let names: &[&str] = match on_unit {
            true => &["facts-000001.jsonl", "facts.lock"],
            false => &["facts-000001.jsonl", "facts-000002.jsonl", "facts.lock"],
        };
        assert_eq!(common::names(&dir), names, "cut at {cut}");
        // Now and then the records that were lost come again, and the files
        // hold every record; the first comes out as it was if it went on.
        if cut % 8 == 0 {
            deliver(&mut sink, &records[whole..]).unwrap();
            assert_eq!(sink.repeats(), 0);
            if on_unit {
                assert_eq!(fs::read(first(&dir)).unwrap(), bytes, "cut at {cut}");
            }
            drop(sink);
            assert_eq!(common::read_sink(&dir, "facts"), records, "cut at {cut}");
        }
    }
}

#[test]
fn zero_bytes_left_by_a_power_failure_are_cut_off() {
    let whole = run(0, 1..=2);
    let line = common::line(&Rec::plain(0, 3));
    let later = common::line(&Rec::plain(0, 4));
    let half = &line.as_bytes()[..line.len() / 2];
    let tails: [Vec<u8>; 6] = [
        vec![0; 1],
        vec![0; 4096],
        [half, &[0; 100][..]].concat(),
        // A hole where a line should be, and a whole line after it.
        [&[0; 64][..], b"\n", later.as_bytes()].concat(),
        [half, &[0; 64][..], b"\n", later.as_bytes()].concat(),
        // The end of a line lost, and its line feed kept.
        [half, &[0; 3][..], b"\n"].concat(),
    ];
    for (case, tail) in tails.iter().enumerate() {
        let dir = holding(&format!("zeros-{case}"), &whole);
        let before = fs::read(first(&dir)).unwrap();
        append(&first(&dir), tail);

        let mut sink = open(&dir);
        assert_eq!(sink.position(0).unwrap(), Lsn(2), "tail {case}");
        assert_eq!(fs::read(first(&dir)).unwrap(), before, "tail {case}");
        assert_eq!(sink.cut_at_open(), tail.len() as u64, "tail {case}");
        deliver(&mut sink, &run(0, 3..=4)).unwrap();
        drop(sink);
        assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=4));
    }
}

#[test]
fn a_whole_line_that_is_not_a_record_is_refused_and_the_file_left_alone() {
    let whole = run(0, 1..=3);
    let again = common::line(&Rec::plain(0, 3));
    let earlier = common::line(&Rec::plain(0, 2));
    let lines: [&str; 9] = [
        "\n",
        "{}\n",
        "not json at all\n",
        HEADER,
        // Records, but not in rising order of position.
        &again,
        &earlier,
        "{\"partition\":1,\"position\":0,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
        // Written as another program might write the same record.
        "{\"partition\": 0, \"position\": 4, \"time\": 1, \"key\": \"\", \"facts\": []}\n",
        "{\"partition\":0,\"position\":4,\"time\":1,\"key\":\"\",\"facts\":[]}\r\n",
    ];
    for (case, line) in lines.iter().enumerate() {
        let dir = holding(&format!("refused-{case}"), &whole);
        append(&first(&dir), line.as_bytes());
        // Also when a good line follows the bad one.
        if case % 2 == 0 {
            append(&first(&dir), common::line(&Rec::plain(0, 9)).as_bytes());
        }
        let before = fs::read(first(&dir)).unwrap();
        for _ in 0..2 {
            let error = JsonlSink::open(JsonlConfig::new(&dir)).unwrap_err();
            assert!(error.0.contains("line 5"), "{error}");
            assert!(error.0.contains("facts-000001.jsonl"), "{error}");
            assert_eq!(fs::read(first(&dir)).unwrap(), before, "line {case}");
        }
        assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    }
}

#[test]
fn a_file_that_does_not_begin_with_a_header_is_refused_and_left_alone() {
    let headers: [&[u8]; 9] = [
        b"",
        b"\n",
        b"{\"positions\":[]}",
        b"{\"positions\":[]",
        b"{\"positions\": []}\n",
        b"{\"positions\":[[0,0]]}\n",
        b"{\"positions\":[[1,5],[0,5]]}\n",
        b"{\"partition\":0,\"position\":1,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
        b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\n",
    ];
    for (case, header) in headers.iter().enumerate() {
        let dir = dir(&format!("header-{case}"));
        fs::create_dir_all(&dir).unwrap();
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(common::lines(&run(0, 1..=2)).as_bytes());
        fs::write(first(&dir), &bytes).unwrap();
        let error = JsonlSink::open(JsonlConfig::new(&dir)).unwrap_err();
        assert!(error.0.contains("header"), "{error}");
        assert_eq!(fs::read(first(&dir)).unwrap(), bytes, "header {case}");
        assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    }
}

/// Opens a sink over a file that holds `bytes`, and checks that the file
/// was left alone if the sink refused it and cut at the end of a line if
/// the sink took it. Returns whether it was taken.
///
/// A file taken that ends inside a write unit takes no more, and the next
/// file is begun; it is removed before the next call.
fn open_over(dir: &Path, bytes: &[u8]) -> bool {
    let second = dir.join("facts-000002.jsonl");
    if second.exists() {
        fs::remove_file(&second).unwrap();
    }
    fs::write(first(dir), bytes).unwrap();
    let opened = JsonlSink::open(JsonlConfig::new(dir));
    let after = fs::read(first(dir)).unwrap();
    match opened {
        Err(_) => {
            assert_eq!(common::names(dir), ["facts-000001.jsonl", "facts.lock"]);
            assert_eq!(after, bytes);
            false
        }
        Ok(mut sink) => {
            let on_unit = (after.len() as u64).is_multiple_of(common::unit_in(dir));
            let names: &[&str] = match on_unit {
                true => &["facts-000001.jsonl", "facts.lock"],
                false => &["facts-000001.jsonl", "facts-000002.jsonl", "facts.lock"],
            };
            assert_eq!(common::names(dir), names);
            // What it kept is the start of what it found, but for the line
            // feed of a last record that lost it, which it put back.
            assert_eq!(after.last(), Some(&b'\n'));
            if sink.mended_at_open() {
                let kept = &after[..after.len() - 1];
                assert!(bytes.starts_with(kept));
                assert!(bytes.len() - kept.len() <= 1);
                assert_ne!(bytes.last(), Some(&b'\n'));
                assert_eq!(sink.cut_at_open(), 0);
            } else {
                assert!(bytes.starts_with(&after));
                assert_eq!(sink.cut_at_open(), (bytes.len() - after.len()) as u64);
            }
            // What it kept is a file a reader of JSON can read, and its
            // positions are the ones in it.
            let (header, records) = common::read_file(&first(dir));
            let mut held = header;
            for record in records {
                held.insert(record.partition, record.lsn);
            }
            for (partition, lsn) in held {
                assert_eq!(sink.position(partition).unwrap(), Lsn(lsn));
            }
            true
        }
    }
}

#[test]
fn garbage_is_refused_or_cut_off_and_never_does_harm() {
    let records = [
        Rec::new(0, 1, b"k", &[b"fact"]),
        Rec::new(1, 1, b"\x01", &[]),
        Rec::new(0, 2, b"", &[b"a", b"b"]),
    ];
    let source = holding("garbage-source", &records);
    let valid = fs::read(first(&source)).unwrap();
    // The header, padded to the write unit.
    let header = common::unit_in(&source) as usize;
    let dir = dir("garbage");
    fs::create_dir_all(&dir).unwrap();
    let mut rng = Rng::new(0x06A2_BA6E);
    let (mut taken, mut refused) = (0, 0);
    let mut count = |was_taken: bool| {
        if was_taken {
            taken += 1;
        } else {
            refused += 1;
        }
    };

    // Nothing but noise.
    for _ in 0..200 {
        let mut noise = vec![0u8; rng.below(300) as usize];
        rng.fill(&mut noise);
        count(open_over(&dir, &noise));
    }
    // Noise after a header, and after whole records.
    for round in 0..80 {
        let mut noise = vec![0u8; rng.range(1, 120) as usize];
        rng.fill(&mut noise);
        if round % 3 == 0 {
            for byte in &mut noise {
                *byte = 0x20 + *byte % 0x5F;
            }
            noise.push(b'\n');
        }
        let keep = if round % 2 == 0 { header } else { valid.len() };
        count(open_over(&dir, &[&valid[..keep], &noise[..]].concat()));
    }
    // A whole file with a few bytes of it overwritten by noise, taken out,
    // or put in.
    for round in 0..120 {
        let mut bytes = valid.clone();
        let at = rng.below(bytes.len() as u64) as usize;
        let end = (at + rng.range(1, 6) as usize).min(bytes.len());
        let mut noise = vec![0u8; end - at];
        rng.fill(&mut noise);
        match round % 3 {
            0 => bytes[at..end].copy_from_slice(&noise),
            1 => drop(bytes.drain(at..end)),
            _ => drop(bytes.splice(at..at, noise)),
        }
        count(open_over(&dir, &bytes));
    }
    assert!(taken > 20, "{taken}");
    assert!(refused > 200, "{refused}");
}

#[test]
fn several_partitions_share_one_sink() {
    let dir = dir("partitions");
    let mut sink = open(&dir);
    let batches = [
        run(0, 1..=2),
        run(7, 1..=1),
        run(1, 1..=3),
        run(0, 3..=3),
        run(7, 2..=4),
        run(4_000_000_000, 1..=2),
        run(1, 4..=4),
    ];
    for batch in &batches {
        deliver(&mut sink, batch).unwrap();
    }
    let check = |sink: &mut JsonlSink| {
        assert_eq!(sink.position(0).unwrap(), Lsn(3));
        assert_eq!(sink.position(1).unwrap(), Lsn(4));
        assert_eq!(sink.position(7).unwrap(), Lsn(4));
        assert_eq!(sink.position(4_000_000_000).unwrap(), Lsn(2));
        assert_eq!(sink.position(2).unwrap(), Lsn::ZERO);
    };
    check(&mut sink);
    drop(sink);
    let mut sink = open(&dir);
    check(&mut sink);

    // The lines stand in the order they were delivered, each partition's
    // in its own order among them.
    let all = batches.concat();
    assert_eq!(
        common::text_of(&dir, "facts-000001.jsonl"),
        format!("{HEADER}{}", common::lines(&all))
    );
    let found = common::read_sink(&dir, "facts");
    assert_eq!(common::of_partition(&found, 7), run(7, 1..=4));
    assert_eq!(common::of_partition(&found, 1), run(1, 1..=4));
}

#[test]
fn a_batch_may_hold_records_of_several_partitions() {
    let dir = dir("mixed-batch");
    let mut sink = open(&dir);
    let batch = [
        Rec::plain(2, 1),
        Rec::plain(0, 1),
        Rec::plain(2, 2),
        Rec::plain(1, 1),
        Rec::plain(0, 2),
    ];
    deliver(&mut sink, &batch).unwrap();
    assert_eq!(positions(&mut sink), [2, 1, 2, 0]);
    // Again, with one new record of each partition after the old ones.
    let more = [
        Rec::plain(2, 2),
        Rec::plain(2, 3),
        Rec::plain(0, 1),
        Rec::plain(1, 2),
        Rec::plain(0, 3),
    ];
    deliver(&mut sink, &more).unwrap();
    assert_eq!(sink.repeats(), 2);
    assert_eq!(positions(&mut sink), [3, 2, 3, 0]);
    drop(sink);
    let written = [&batch[..], &more[1..2], &more[3..]].concat();
    assert_eq!(common::read_sink(&dir, "facts"), written);
    assert_eq!(positions(&mut open(&dir)), [3, 2, 3, 0]);
}

#[test]
fn records_delivered_again_are_left_out() {
    let dir = dir("again");
    let mut sink = open(&dir);
    deliver(&mut sink, &run(0, 1..=5)).unwrap();
    let five = fs::read(first(&dir)).unwrap();

    // Records the sink has, alone: nothing is written.
    deliver(&mut sink, &run(0, 1..=5)).unwrap();
    deliver(&mut sink, &run(0, 5..=5)).unwrap();
    assert_eq!(sink.repeats(), 6);
    assert_eq!(fs::read(first(&dir)).unwrap(), five);
    assert_eq!(sink.position(0).unwrap(), Lsn(5));

    // Old records with new ones after them: the new ones are written.
    deliver(&mut sink, &run(0, 3..=8)).unwrap();
    assert_eq!(sink.repeats(), 9);
    assert_eq!(sink.position(0).unwrap(), Lsn(8));

    // The same holds after a restart, when the sink knows its position
    // only from the file.
    drop(sink);
    // It accepts gaps, as 12 below comes before 11 does.
    let mut sink = JsonlSink::open(accepting_gaps(&dir)).unwrap();
    deliver(&mut sink, &run(0, 7..=10)).unwrap();
    assert_eq!(sink.repeats(), 2);
    // A record that comes after a later one of its partition is behind the
    // position by then, and is left out too.
    deliver(&mut sink, &[Rec::plain(0, 12), Rec::plain(0, 11)]).unwrap();
    assert_eq!(sink.repeats(), 3);
    assert_eq!(sink.position(0).unwrap(), Lsn(12));
    drop(sink);

    let expected = [run(0, 1..=10), run(0, 12..=12)].concat();
    assert_eq!(common::read_sink(&dir, "facts"), expected);
}

#[test]
fn an_empty_batch_changes_nothing() {
    let dir = dir("empty-batch");
    let mut sink = open(&dir);
    deliver(&mut sink, &[]).unwrap();
    assert_eq!(common::text_of(&dir, "facts-000001.jsonl"), HEADER);
    deliver(&mut sink, &run(0, 1..=1)).unwrap();
    let before = fs::read(first(&dir)).unwrap();
    deliver(&mut sink, &[]).unwrap();
    assert_eq!(fs::read(first(&dir)).unwrap(), before);
    assert_eq!(sink.position(0).unwrap(), Lsn(1));
    assert_eq!(sink.repeats(), 0);
}

#[test]
fn the_partition_limit_is_kept() {
    let dir = dir("partition-limit");
    let mut config = JsonlConfig::new(&dir);
    config.max_partitions = 2;
    let mut sink = JsonlSink::open(config.clone()).unwrap();
    deliver(&mut sink, &run(5, 1..=2)).unwrap();
    deliver(&mut sink, &run(9, 1..=1)).unwrap();
    let before = fs::read(first(&dir)).unwrap();

    // A third partition is refused, and with it the whole of its batch.
    let error = deliver(&mut sink, &run(7, 1..=1)).unwrap_err();
    assert!(error.0.contains("2 partitions"), "{error}");
    let mixed = [Rec::plain(5, 3), Rec::plain(7, 1), Rec::plain(9, 2)];
    assert!(deliver(&mut sink, &mixed).is_err());
    assert_eq!(fs::read(first(&dir)).unwrap(), before);
    assert_eq!(sink.position(5).unwrap(), Lsn(2));
    assert_eq!(sink.position(9).unwrap(), Lsn(1));
    // Asking about a partition is not keeping one.
    assert_eq!(sink.position(7).unwrap(), Lsn::ZERO);
    assert_eq!(sink.position(8).unwrap(), Lsn::ZERO);

    // The two partitions it has go on.
    deliver(&mut sink, &[Rec::plain(5, 3), Rec::plain(9, 2)]).unwrap();
    drop(sink);
    let mut sink = JsonlSink::open(config.clone()).unwrap();
    assert_eq!(sink.position(5).unwrap(), Lsn(3));
    assert_eq!(sink.position(9).unwrap(), Lsn(2));
    assert!(deliver(&mut sink, &run(7, 1..=1)).is_err());
    drop(sink);

    // Files with more partitions than a sink may keep are not opened by it.
    config.max_partitions = 1;
    let before = fs::read(first(&dir)).unwrap();
    let error = JsonlSink::open(config).unwrap_err();
    assert!(error.0.contains("partitions"), "{error}");
    assert_eq!(fs::read(first(&dir)).unwrap(), before);
}

#[test]
fn a_configuration_that_is_not_valid_is_refused() {
    let dir = dir("configuration");
    for name in ["", ".hidden", "a/b", "../up", "two words", "caf\u{e9}"] {
        let mut config = JsonlConfig::new(&dir);
        config.name = name.to_string();
        let error = JsonlSink::open(config).unwrap_err();
        assert!(error.0.contains("name"), "{error}");
    }
    for max_partitions in [0, 65_537] {
        let mut config = JsonlConfig::new(&dir);
        config.max_partitions = max_partitions;
        let error = JsonlSink::open(config).unwrap_err();
        assert!(error.0.contains("max_partitions"), "{error}");
    }
    // Nothing was made for any of them.
    assert!(!dir.exists());
}

#[test]
fn the_name_of_a_sink_begins_the_names_of_its_files() {
    let dir = dir("names");
    let named = |name: &str| {
        let mut config = JsonlConfig::new(&dir);
        config.name = name.to_string();
        config
    };
    // Two sinks in one directory, the name of one beginning the other's.
    let mut facts = JsonlSink::open(named("facts")).unwrap();
    let mut europe = JsonlSink::open(named("facts-eu.v2")).unwrap();
    assert_eq!(facts.name(), "facts");
    assert_eq!(europe.name(), "facts-eu.v2");
    deliver(&mut facts, &run(0, 1..=3)).unwrap();
    deliver(&mut europe, &run(0, 1..=1)).unwrap();
    deliver(&mut europe, &run(1, 1..=2)).unwrap();
    assert_eq!(
        common::names(&dir),
        [
            "facts-000001.jsonl",
            "facts-eu.v2-000001.jsonl",
            "facts-eu.v2.lock",
            "facts.lock"
        ]
    );
    drop((facts, europe));

    let mut facts = JsonlSink::open(named("facts")).unwrap();
    let mut europe = JsonlSink::open(named("facts-eu.v2")).unwrap();
    assert_eq!(positions(&mut facts), [3, 0, 0, 0]);
    assert_eq!(positions(&mut europe), [1, 2, 0, 0]);
    assert_eq!(common::read_sink(&dir, "facts"), run(0, 1..=3));
    assert_eq!(
        common::read_sink(&dir, "facts-eu.v2"),
        [run(0, 1..=1), run(1, 1..=2)].concat()
    );
}

#[test]
fn files_of_other_names_are_left_alone() {
    let dir = dir("other-files");
    fs::create_dir_all(dir.join("facts-old")).unwrap();
    let others = [
        "notes.txt",
        "other-000009.jsonl",
        "facts-1.jsonl",
        "facts-0000002.jsonl",
        "facts-000002.json",
        "facts-000003.jsonl.tmp",
        "facts-000004.jsonl.bak",
    ];
    for name in others {
        fs::write(dir.join(name), b"not a file of this sink\n").unwrap();
    }
    let mut sink = open(&dir);
    assert_eq!(sink.file_number(), 1);
    deliver(&mut sink, &run(0, 1..=2)).unwrap();
    drop(sink);
    let mut sink = open(&dir);
    assert_eq!(sink.file_number(), 1);
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    for name in others {
        assert_eq!(
            fs::read(dir.join(name)).unwrap(),
            b"not a file of this sink\n"
        );
    }
    assert!(dir.join("facts-old").is_dir());
    assert_eq!(common::names(&dir).len(), others.len() + 3);
    assert!(dir.join("facts.lock").is_file());
    assert_eq!(common::read_file(&first(&dir)).1, run(0, 1..=2));
}

#[test]
fn the_directory_is_made_with_those_above_it() {
    let top = dir("directories");
    let dir = top.join("a").join("b").join("c");
    let mut sink = open(&dir);
    deliver(&mut sink, &run(0, 1..=1)).unwrap();
    drop(sink);
    assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    assert_eq!(open(&dir).position(0).unwrap(), Lsn(1));

    // Where the directory should be there is a file: nothing can be made.
    let blocked = top.join("file");
    fs::write(&blocked, b"in the way").unwrap();
    assert!(JsonlSink::open(JsonlConfig::new(&blocked)).is_err());
    assert!(JsonlSink::open(JsonlConfig::new(blocked.join("below"))).is_err());
    assert_eq!(fs::read(&blocked).unwrap(), b"in the way");
}
