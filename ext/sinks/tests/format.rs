//! The text the file sink writes.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{Rec, TIME, deliver};
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::{Lsn, Sink};

const HEADER: &str = "{\"positions\":[],\"crc32c\":\"c7dd1acc\"}\n";

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("format", test)
}

/// The configuration of a sink that accepts gaps in the positions of a
/// partition, as some of these tests deliver them.
fn accepting_gaps(dir: &Path) -> JsonlConfig {
    JsonlConfig {
        accept_gaps: true,
        ..JsonlConfig::new(dir)
    }
}

/// Delivers the records to a new sink as one batch, and returns the text of
/// its file after the header, with the padding taken out and the checksum
/// of each line checked and taken out.
fn written(test: &str, records: &[Rec]) -> String {
    written_by(JsonlConfig::new(dir(test)), records)
}

/// What [`written`] returns, from a new sink with this configuration.
fn written_by(config: JsonlConfig, records: &[Rec]) -> String {
    let dir = config.dir.clone();
    let mut sink = JsonlSink::open(config).unwrap();
    deliver(&mut sink, records).unwrap();
    let text = common::text_of(&dir, "facts-000001.jsonl");
    text.strip_prefix(HEADER)
        .expect("the file begins with its header")
        .split_inclusive('\n')
        .map(common::unchecked)
        .collect()
}

/// The text one fact is written as: the part of its line between the
/// brackets.
fn fact_text(line: &str) -> &str {
    let start = line.find("\"facts\":[").expect("a line has facts") + 9;
    line[start..]
        .strip_suffix("]}")
        .expect("a line ends after its facts")
}

#[test]
fn a_new_sink_begins_its_first_file_with_an_empty_header() {
    let dir = dir("first-file");
    assert!(!dir.exists());
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.name(), "facts");
    assert_eq!(sink.file_number(), 1);
    assert_eq!(sink.repeats(), 0);
    assert_eq!(sink.position(0).unwrap(), Lsn::ZERO);
    assert_eq!(sink.position(u32::MAX).unwrap(), Lsn::ZERO);
    assert_eq!(common::names(&dir), ["facts-000001.jsonl", "facts.lock"]);
    // The header, padded to the write unit.
    let unit = common::unit_in(&dir);
    let file = fs::read_to_string(dir.join("facts-000001.jsonl")).unwrap();
    assert_eq!(file.len() as u64, unit);
    assert_eq!(common::unpadded(file.as_bytes(), unit), HEADER);
    assert_eq!(sink.config(), &JsonlConfig::new(&dir));
}

#[test]
fn a_record_is_one_line_with_its_five_fields_in_order_and_its_checksum_last() {
    let records = [
        Rec {
            partition: 3,
            lsn: 1,
            at: TIME,
            key: b"account-1".to_vec(),
            facts: vec![b"opened".to_vec(), b"deposited 5".to_vec()],
        },
        Rec {
            partition: 3,
            lsn: 2,
            at: 0,
            key: Vec::new(),
            facts: Vec::new(),
        },
        Rec {
            partition: u32::MAX,
            lsn: u64::MAX,
            at: u64::MAX,
            key: b"k".to_vec(),
            facts: vec![
                Vec::new(),
                b"after an empty fact".to_vec(),
                vec![0, 1, 2, 255],
            ],
        },
    ];
    // It accepts gaps, as the largest partition is first seen at the largest
    // position.
    assert_eq!(
        written_by(accepting_gaps(&dir("one-line")), &records),
        concat!(
            "{\"partition\":3,\"position\":1,\"time\":1764460800000000000,",
            "\"key\":\"account-1\",\"facts\":[\"opened\",\"deposited 5\"]}\n",
            "{\"partition\":3,\"position\":2,\"time\":0,\"key\":\"\",\"facts\":[]}\n",
            "{\"partition\":4294967295,\"position\":18446744073709551615,",
            "\"time\":18446744073709551615,\"key\":\"k\",",
            "\"facts\":[\"\",\"after an empty fact\",{\"b64\":\"AAEC/w==\"}]}\n",
        )
    );
}

#[test]
fn text_is_a_string_escaped_only_where_it_must_be() {
    let cases: [(&str, &str); 16] = [
        ("plain text", "\"plain text\""),
        ("", "\"\""),
        (" ", "\" \""),
        ("say \"hi\"", "\"say \\\"hi\\\"\""),
        ("a\\b", "\"a\\\\b\""),
        ("\\\"", "\"\\\\\\\"\""),
        ("a/b <tag> & 'x' ~", "\"a/b <tag> & 'x' ~\""),
        ("{\"json\":[1,true]}", "\"{\\\"json\\\":[1,true]}\""),
        ("{\"b64\":\"AAEC\"}", "\"{\\\"b64\\\":\\\"AAEC\\\"}\""),
        ("gr\u{fc}\u{df}e", "\"gr\u{fc}\u{df}e\""),
        ("\u{65e5}\u{672c}\u{8a9e}", "\"\u{65e5}\u{672c}\u{8a9e}\""),
        ("\u{1f600}", "\"\u{1f600}\""),
        // Not control characters, though they do not show.
        ("a\u{a0}b\u{200b}c\u{feff}", "\"a\u{a0}b\u{200b}c\u{feff}\""),
        // The two separators that some readers of lines break at.
        ("a\u{2028}b", "\"a\\u2028b\""),
        ("\u{2029}", "\"\\u2029\""),
        ("\u{2027}\u{202a}", "\"\u{2027}\u{202a}\""),
    ];
    let records: Vec<Rec> = cases
        .iter()
        .enumerate()
        .map(|(index, (fact, _))| Rec::new(0, index as u64 + 1, b"k", &[fact.as_bytes()]))
        .collect();
    let text = written("strings", &records);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), cases.len());
    for ((fact, expected), line) in cases.iter().zip(&lines) {
        assert_eq!(fact_text(line), *expected, "{fact:?}");
        assert_eq!(
            common::decode_before_checksums(line).facts,
            [fact.as_bytes().to_vec()]
        );
    }
}

#[test]
fn bytes_that_are_not_plain_text_are_base64() {
    let cases: [(&[u8], &str); 18] = [
        // Control characters, also the ones a string could have escaped.
        (b"a\nb", "YQpi"),
        (b"a\tb", "YQli"),
        (b"\r", "DQ=="),
        (b"\0", "AA=="),
        (b"tenant\x1Fkey", "dGVuYW50H2tleQ=="),
        (b"\x7F", "fw=="),
        ("\u{85}".as_bytes(), "woU="),
        ("\u{9f}".as_bytes(), "wp8="),
        // Not UTF-8.
        (&[0xFF], "/w=="),
        (&[0xC3], "ww=="),
        (&[b'a', 0xC3, 0x28], "YcMo"),
        (&[0xED, 0xA0, 0x80], "7aCA"),
        (&[0xF4, 0x90, 0x80, 0x80], "9JCAgA=="),
        (&[0xC0, 0xAF], "wK8="),
        // Every kind of ending, and both letters that are not in base64url.
        (&[0, 1, 2], "AAEC"),
        (&[0, 1, 2, 255], "AAEC/w=="),
        (&[0xFB, 0xEF, 0xBE], "++++"),
        (&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF], "//////8="),
    ];
    let records: Vec<Rec> = cases
        .iter()
        .enumerate()
        .map(|(index, (bytes, _))| Rec::new(0, index as u64 + 1, bytes, &[bytes]))
        .collect();
    let text = written("base64", &records);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), cases.len());
    for (index, ((bytes, expected), line)) in cases.iter().zip(&lines).enumerate() {
        let wrapped = format!("{{\"b64\":\"{expected}\"}}");
        assert_eq!(fact_text(line), wrapped, "{bytes:?}");
        assert_eq!(
            *line,
            format!(
                "{{\"partition\":0,\"position\":{},\"time\":{},\"key\":{wrapped},\"facts\":[{wrapped}]}}",
                index + 1,
                TIME + index as u64 + 1
            )
        );
        let read = common::decode_before_checksums(line);
        assert_eq!(read.key, *bytes);
        assert_eq!(read.facts, [bytes.to_vec()]);
    }
}

/// Characters that text is made of in these tests: plain ones, ones that
/// need escaping, ones that look as if they did, and ones of two, three and
/// four bytes.
const LETTERS: [char; 24] = [
    'a',
    'Z',
    '0',
    ' ',
    '"',
    '\\',
    '/',
    '{',
    '}',
    '[',
    ']',
    ',',
    ':',
    '\'',
    'u',
    'n',
    '\u{e9}',
    '\u{df}',
    '\u{65e5}',
    '\u{2028}',
    '\u{2029}',
    '\u{feff}',
    '\u{1f600}',
    '\u{10ffff}',
];

/// Control characters, each of which makes text into bytes.
const CONTROLS: [char; 8] = [
    '\0', '\t', '\n', '\r', '\u{1b}', '\u{1f}', '\u{7f}', '\u{85}',
];

fn text(rng: &mut Rng, len: u64) -> String {
    (0..len)
        .map(|_| LETTERS[rng.below(LETTERS.len() as u64) as usize])
        .collect()
}

/// A key or a fact of one of every kind there is.
fn any_bytes(rng: &mut Rng) -> Vec<u8> {
    match rng.below(9) {
        0 => Vec::new(),
        1 | 2 => {
            let len = rng.below(40);
            text(rng, len).into_bytes()
        }
        3 => {
            let len = rng.range(1, 12);
            let mut bytes = text(rng, len);
            let control = CONTROLS[rng.below(CONTROLS.len() as u64) as usize];
            let at = bytes
                .char_indices()
                .map(|(at, _)| at)
                .nth(rng.below(len) as usize)
                .unwrap();
            bytes.insert(at, control);
            bytes.into_bytes()
        }
        4 | 5 => {
            let mut bytes = vec![0u8; rng.range(1, 60) as usize];
            rng.fill(&mut bytes);
            bytes
        }
        6 => {
            // Text cut inside a character, or with a stray byte after it.
            let len = rng.below(10);
            let mut bytes = text(rng, len).into_bytes();
            bytes.extend_from_slice(&"\u{65e5}".as_bytes()[..rng.range(1, 2) as usize]);
            bytes
        }
        7 => {
            let mut bytes = vec![0u8; rng.range(700, 3_000) as usize];
            rng.fill(&mut bytes);
            bytes
        }
        _ => {
            let len = rng.range(700, 3_000);
            text(rng, len).into_bytes()
        }
    }
}

#[test]
fn every_line_reads_back_as_what_was_delivered() {
    let dir = dir("round-trip");
    // It accepts gaps, as the positions below go up in steps of 1 or 2.
    let mut sink = JsonlSink::open(accepting_gaps(&dir)).unwrap();
    let mut rng = Rng::new(0xF0_12_A7);
    let mut next = [1u64; 4];
    let mut delivered: Vec<Rec> = Vec::new();
    for _ in 0..30 {
        let partition = rng.below(4) as usize;
        let batch: Vec<Rec> = (0..rng.range(1, 12))
            .map(|_| {
                let lsn = next[partition];
                next[partition] += rng.range(1, 3);
                Rec {
                    partition: partition as u32,
                    lsn,
                    at: rng.next_u64(),
                    key: any_bytes(&mut rng),
                    facts: (0..rng.below(4)).map(|_| any_bytes(&mut rng)).collect(),
                }
            })
            .collect();
        deliver(&mut sink, &batch).unwrap();
        delivered.extend(batch);
    }
    drop(sink);

    let path = dir.join("facts-000001.jsonl");
    let raw = fs::read(&path).unwrap();
    let text = common::unpadded(&raw, common::unit_in(&dir));
    // The sink wrote what the slow and obvious writer writes, and padding.
    assert_eq!(text, format!("{HEADER}{}", common::lines(&delivered)));
    // Lines end with a line feed and hold no other control character, nor a
    // separator that a reader of lines might break at.
    assert!(text.ends_with('\n'));
    assert_eq!(text.lines().count(), delivered.len() + 1);
    assert!(
        text.chars()
            .all(|letter| letter == '\n' || !letter.is_control())
    );
    assert!(!text.contains(['\u{2028}', '\u{2029}']));
    // Any reader of JSON gets back the bytes that went in.
    let (header, read) = common::read_file(&path);
    assert!(header.is_empty());
    assert_eq!(read, delivered);
    // Something of every kind was there.
    assert!(text.contains("\\u2028") && text.contains("\\\\") && text.contains("\\\""));
    assert!(text.contains("{\"b64\":\"") && text.contains("=\"}") && text.contains("==\"}"));
    assert!(text.contains("\"facts\":[]") && text.contains("\"key\":\"\""));

    // The sink reads its own file back at a start.
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    for (partition, next) in next.iter().enumerate() {
        let last = common::of_partition(&delivered, partition as u32)
            .last()
            .map_or(0, |record| record.lsn);
        assert!(last < *next);
        assert_eq!(sink.position(partition as u32).unwrap(), Lsn(last));
    }
    assert_eq!(fs::read(&path).unwrap(), raw);
}

#[test]
fn large_keys_and_facts_are_written_whole() {
    let dir = dir("large");
    let mut rng = Rng::new(0x1A_26E);
    let mut raw = vec![0u8; 300_001];
    rng.fill(&mut raw);
    let long_text = text(&mut rng, 80_000).into_bytes();
    let records = [
        Rec::new(0, 1, &raw[..70_000], &[&raw, b"small", &long_text]),
        Rec::new(
            1,
            1,
            &long_text[..1_000],
            &[&raw[..1], &raw[..2], &raw[..3]],
        ),
        Rec::new(0, 2, b"after", &[&long_text, &raw[..65_537]]),
    ];
    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    deliver(&mut sink, &records[..2]).unwrap();
    deliver(&mut sink, &records[2..]).unwrap();
    drop(sink);

    let path = dir.join("facts-000001.jsonl");
    let written = fs::read(&path).unwrap();
    assert_eq!(
        common::unpadded(&written, common::unit_in(&dir)),
        format!("{HEADER}{}", common::lines(&records))
    );
    assert_eq!(common::read_file(&path).1, records);

    let mut sink = JsonlSink::open(JsonlConfig::new(&dir)).unwrap();
    assert_eq!(sink.position(0).unwrap(), Lsn(2));
    assert_eq!(sink.position(1).unwrap(), Lsn(1));
    assert_eq!(fs::read(&path).unwrap(), written);
}

#[test]
fn a_record_with_no_facts_is_still_written() {
    let records = [
        Rec::new(0, 1, b"k", &[]),
        Rec::new(0, 2, b"", &[]),
        Rec::new(0, 3, b"k", &[b""]),
    ];
    assert_eq!(
        written("no-facts", &records),
        format!(
            "{{\"partition\":0,\"position\":1,\"time\":{},\"key\":\"k\",\"facts\":[]}}\n\
             {{\"partition\":0,\"position\":2,\"time\":{},\"key\":\"\",\"facts\":[]}}\n\
             {{\"partition\":0,\"position\":3,\"time\":{},\"key\":\"k\",\"facts\":[\"\"]}}\n",
            TIME + 1,
            TIME + 2,
            TIME + 3
        )
    );
}
