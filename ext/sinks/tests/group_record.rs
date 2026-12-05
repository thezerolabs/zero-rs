//! A group record, the system's own record of a change of the members of a
//! partition's replication group, in the file sink. To a sink it is a
//! record with a time, an empty key and no facts, and it is written as one:
//! a line of its own at its position, the same line an application's record
//! with no key and no facts is, so the positions of the file have no gap
//! where it stands.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{Rec, TIME, deliver};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_core::record::{RecordView, RecordWriter, put_group_record};
use zr_core::{Committed, Lsn, Sink, Timestamp};

const HEADER: &str = "{\"positions\":[],\"crc32c\":\"c7dd1acc\"}\n";

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("group-record", test)
}

/// A group record made at `at`, as the log holds it.
fn group_record(at: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_group_record(&mut out, Timestamp(at), body).unwrap();
    out
}

/// An application's record made at `at` with this key and these facts, as
/// the log holds it.
fn record(at: u64, key: &[u8], facts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(&mut out, Timestamp(at), None, None, key, b"reply");
    for fact in facts {
        writer.fact(|out| out.extend_from_slice(fact));
    }
    writer.finish();
    out
}

/// The record at `lsn` of partition 0 as a sink is given it: what whoever
/// follows the log takes from the record's bytes, which for every record is
/// its time, its key and its facts.
fn committed(lsn: u64, payload: &[u8]) -> Committed<'_> {
    let view = RecordView::parse(payload).expect("a record of the log");
    Committed {
        partition: 0,
        lsn: Lsn(lsn),
        at: view.at,
        key: view.key,
        facts: view.facts().collect(),
    }
}

/// The lines of the sink's first file after its header, without the
/// padding.
fn lines(dir: &Path) -> Vec<String> {
    let text = common::text_of(dir, "facts-000001.jsonl");
    text.strip_prefix(HEADER)
        .expect("the file begins with its header")
        .split_inclusive('\n')
        .map(str::to_string)
        .collect()
}

#[test]
fn a_group_record_is_a_line_with_an_empty_key_and_no_facts() {
    let dir = dir("line");
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    let body: Vec<u8> = (0..=255).collect();
    let payload = group_record(TIME + 2, &body);
    let given = committed(1, &payload);
    assert!(given.key.is_empty() && given.facts.is_empty());
    sink.deliver(&[given]).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(1));

    let lines = lines(&dir);
    assert_eq!(lines.len(), 1);
    // The five fields of every record's line, and nothing of the body.
    assert_eq!(
        common::unchecked(&lines[0]),
        format!(
            "{{\"partition\":0,\"position\":1,\"time\":{},\"key\":\"\",\"facts\":[]}}\n",
            TIME + 2
        )
    );
    assert_eq!(
        common::decode(&lines[0]),
        Rec {
            partition: 0,
            lsn: 1,
            at: TIME + 2,
            key: Vec::new(),
            facts: Vec::new(),
        }
    );
}

#[test]
fn a_group_record_is_written_as_an_applications_record_with_no_key_and_no_facts_is() {
    // The same position and the same time, once as a group record and once
    // as a record an application left: a command that caused no facts.
    let group = group_record(TIME + 7, b"the members");
    let plain = record(TIME + 7, b"", &[]);
    assert_ne!(group, plain);

    let mut files = Vec::new();
    let mut unit = 0;
    for (name, payload) in [("as-group", &group), ("as-plain", &plain)] {
        let dir = dir(name);
        let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
        sink.deliver(&[committed(1, payload)]).unwrap();
        files.push(fs::read(dir.join("facts-000001.jsonl")).unwrap());
        unit = common::unit_in(&dir);
    }
    assert_eq!(
        files[0], files[1],
        "byte for byte, checksum and padding included"
    );
    assert_eq!(
        common::unpadded(&files[0], unit),
        format!(
            "{HEADER}{}",
            common::line(&Rec {
                partition: 0,
                lsn: 1,
                at: TIME + 7,
                key: Vec::new(),
                facts: Vec::new(),
            })
        )
    );
}

#[test]
fn a_group_record_between_other_records_is_never_skipped() {
    let dir = dir("between");
    let payloads = [
        record(TIME + 1, b"account-1", &[b"opened", b"deposited 5"]),
        group_record(TIME + 2, b"one member more"),
        record(TIME + 3, b"account-2", &[b"opened"]),
        group_record(TIME + 4, b"one member fewer"),
    ];
    let expected = [
        Rec {
            partition: 0,
            lsn: 1,
            at: TIME + 1,
            key: b"account-1".to_vec(),
            facts: vec![b"opened".to_vec(), b"deposited 5".to_vec()],
        },
        Rec {
            partition: 0,
            lsn: 2,
            at: TIME + 2,
            key: Vec::new(),
            facts: Vec::new(),
        },
        Rec {
            partition: 0,
            lsn: 3,
            at: TIME + 3,
            key: b"account-2".to_vec(),
            facts: vec![b"opened".to_vec()],
        },
        Rec {
            partition: 0,
            lsn: 4,
            at: TIME + 4,
            key: Vec::new(),
            facts: Vec::new(),
        },
    ];

    // This sink takes no gap in the positions of a partition: were a group
    // record passed over, the record after it would be refused.
    let config = JsonlConfig::new(&dir);
    assert!(!config.accept_gaps);
    let mut sink = JsonlSink::open(config).unwrap();
    // One batch holds a group record in its middle, the next is one alone.
    let batch: Vec<Committed<'_>> = (1..=3)
        .map(|lsn| committed(lsn, &payloads[lsn as usize - 1]))
        .collect();
    sink.deliver(&batch).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(3));
    sink.deliver(&[committed(4, &payloads[3])]).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    drop(sink);

    // Every position has its line, in order.
    let lines = lines(&dir);
    assert_eq!(lines, expected.iter().map(common::line).collect::<Vec<_>>());
    let read: Vec<Rec> = lines
        .iter()
        .map(String::as_str)
        .map(common::decode)
        .collect();
    assert_eq!(read, expected);

    // A sink opened on the file again stands at the group record that ends
    // it, and takes the record after it and no other.
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(4));
    let error = deliver(&mut sink, &[Rec::plain(0, 6)]).unwrap_err();
    assert!(error.0.contains("position 6 of partition 0"), "{error}");
    assert!(error.0.contains("expected position 5"), "{error}");
    deliver(&mut sink, &[Rec::plain(0, 5)]).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(5));
}
