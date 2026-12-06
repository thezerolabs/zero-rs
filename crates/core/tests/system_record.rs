//! The system record: entries the system keeps beside a partition's state,
//! each a key and the time it ends, under a kind. Flag bit 3 says a record
//! is one. No application writes one: whatever a record is begun with, and
//! whatever the encoders of its facts do, the finished record has the flags
//! it was begun with. A reader refuses the flag beside another, in a record
//! of version 2, and a body that is not exactly a kind and whole entries.

use zero_rs_core::record::{
    RecordView, RecordWriter, SYSTEM_BODY_MAX, SYSTEM_KEY_MAX, SYSTEM_RECORD_MAX, put_system_record,
};
use zero_rs_core::{IdemKey, Timestamp};

/// An entry of a system record: its key and its end.
type Entry<'a> = (&'a [u8], Timestamp);

/// The flag of a system record.
const SYSTEM: u8 = 0x08;

/// A system record as [`put_system_record`] writes it.
fn system(at: u64, kind: u8, entries: &[(&[u8], u64)]) -> Vec<u8> {
    let entries: Vec<(&[u8], Timestamp)> =
        entries.iter().map(|(k, e)| (*k, Timestamp(*e))).collect();
    let mut out = Vec::new();
    put_system_record(&mut out, Timestamp(at), kind, &entries).expect("a system record");
    out
}

/// A record laid out by hand as a system record is: the version, the
/// flags, the time, the length of the body in two bytes, the body.
fn by_hand(version: u8, flags: u8, at: u64, len: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![version, flags];
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A body: the kind, then each key's length, the key and its end.
fn body(kind: u8, entries: &[(&[u8], u64)]) -> Vec<u8> {
    let mut out = vec![kind];
    for (key, end) in entries {
        out.push(key.len() as u8);
        out.extend_from_slice(key);
        out.extend_from_slice(&end.to_le_bytes());
    }
    out
}

fn why(bytes: &[u8]) -> String {
    RecordView::parse(bytes)
        .expect_err("the record is refused")
        .to_string()
}

#[test]
fn a_system_record_is_its_time_its_kind_and_its_entries_byte_for_byte() {
    let entries: [(&[u8], u64); 3] = [
        (&[7u8; 16], 0x0102_0304_0506_0708),
        (b"k", 0),
        (&[0xee; SYSTEM_KEY_MAX], u64::MAX),
    ];
    let record = system(0x1122_3344_5566_7788, 9, &entries);
    let b = body(9, &entries);
    assert_eq!(
        record,
        by_hand(1, SYSTEM, 0x1122_3344_5566_7788, b.len() as u16, &b)
    );
    let view = RecordView::parse(&record).expect("it reads back");
    assert_eq!(view.at, Timestamp(0x1122_3344_5566_7788));
    assert_eq!((view.idem, view.scope, view.timer), (None, None, None));
    assert_eq!((view.key, view.reply), (&b""[..], &b""[..]));
    assert_eq!(view.fact_count(), 0);
    assert!(view.body.is_none(), "a system record is no group record");
    let sys = view.system.expect("a system record");
    assert_eq!((sys.kind(), sys.len(), sys.is_empty()), (9, 3, false));
    let read: Vec<(&[u8], Timestamp)> = sys.entries().collect();
    let want: Vec<(&[u8], Timestamp)> = entries.iter().map(|(k, e)| (*k, Timestamp(*e))).collect();
    assert_eq!(read, want);
}

#[test]
fn a_record_an_application_wrote_has_no_system_body() {
    let mut out = Vec::new();
    RecordWriter::begin(&mut out, Timestamp(5), None, None, b"", b"").finish();
    let view = RecordView::parse(&out).unwrap();
    assert!(view.system.is_none() && view.body.is_none());
}

#[test]
fn a_fact_encoder_that_writes_the_system_flag_into_its_record_finds_it_gone_after_finish() {
    for (idem, timer) in [
        (None, None),
        (Some(IdemKey(7)), None),
        (None, Some(9)),
        (Some(IdemKey(7)), Some(9)),
    ] {
        let mut out = vec![0xaa, 0xbb];
        let mut writer = RecordWriter::begin(&mut out, Timestamp(5), idem, timer, b"", b"");
        writer.fact(|out| {
            out[2] = 0x01;
            out[3] = SYSTEM;
            out.extend_from_slice(b"fact");
        });
        assert_eq!(writer.finish(), 1);
        let flags = u8::from(idem.is_some()) | (u8::from(timer.is_some()) << 1);
        assert_eq!(out[2..4], [0x01, flags]);
        let view = RecordView::parse(&out[2..]).expect("the record reads back");
        assert!(view.system.is_none());
        assert!(view.facts().eq([&b"fact"[..]]));
    }
}

#[test]
fn the_system_flag_beside_another_flag_is_refused() {
    let record = system(3, 1, &[(b"id", 10)]);
    for other in [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07] {
        let mut bytes = record.clone();
        bytes[1] = SYSTEM | other;
        let said = why(&bytes);
        if other & 0x04 != 0 {
            assert_eq!(said, "a group record with another flag", "{other:#04x}");
        } else {
            assert_eq!(said, "a system record with another flag", "{other:#04x}");
        }
    }
}

#[test]
fn a_system_record_of_version_2_is_refused() {
    let mut bytes = system(3, 1, &[(b"id", 10)]);
    bytes[0] = 2;
    assert_eq!(why(&bytes), "a system record of version 2");
}

#[test]
fn the_writer_refuses_what_is_no_system_record_and_writes_nothing() {
    let long = [1u8; SYSTEM_KEY_MAX + 1];
    let key = [2u8; SYSTEM_KEY_MAX];
    // As many entries with the longest key as fit, and one more.
    let fit = (SYSTEM_BODY_MAX - 1) / (1 + SYSTEM_KEY_MAX + 8);
    let most: Vec<(&[u8], Timestamp)> = (0..fit).map(|_| (&key[..], Timestamp(1))).collect();
    let over: Vec<(&[u8], Timestamp)> = (0..=fit).map(|_| (&key[..], Timestamp(1))).collect();
    let cases: [(u8, &[Entry<'_>], &str); 5] = [
        (0, &[(b"k", Timestamp(1))], "a system record of kind 0"),
        (1, &[], "a system record with no entry"),
        (
            1,
            &[(b"", Timestamp(1))],
            "an entry of a system record with a key of 0 bytes, where it has from 1 to 64",
        ),
        (
            1,
            &[(&long, Timestamp(1))],
            "an entry of a system record with a key of 65 bytes, where it has from 1 to 64",
        ),
        (
            1,
            &over,
            "a system record with a body of 4162 bytes, where it has from 11 to 4096",
        ),
    ];
    for (kind, entries, said) in cases {
        let mut out = vec![0xaa];
        let refused = put_system_record(&mut out, Timestamp(9), kind, entries)
            .expect_err("refused")
            .to_string();
        assert_eq!(refused, said);
        assert_eq!(out, [0xaa], "something was written");
    }
    let mut out = Vec::new();
    put_system_record(&mut out, Timestamp(9), 255, &most).expect("the most entries fit");
    let view = RecordView::parse(&out).unwrap();
    assert_eq!(view.system.unwrap().len(), fit);
}

#[test]
fn a_system_body_that_is_not_a_kind_and_whole_entries_is_refused() {
    let one = body(1, &[(b"abc", 5)]);
    let mut kind_zero = one.clone();
    kind_zero[0] = 0;
    let mut empty_key = one.clone();
    empty_key[1] = 0;
    let mut long_key = vec![1, 65];
    long_key.extend_from_slice(&[0u8; 65 + 8]);
    // An entry cut short: the length says 4 bytes of key, then the end.
    let mut cut = one.clone();
    cut[1] = 4;
    // A whole entry, then a byte that starts another.
    let mut trailing = one.clone();
    trailing.push(1);
    trailing.extend_from_slice(&[0u8; 2]);
    let cases: [(&[u8], &str); 5] = [
        (&kind_zero, "a system record of kind 0"),
        (
            &empty_key,
            "an entry of a system record with a key of 0 bytes, where it has from 1 to 64",
        ),
        (
            &long_key,
            "an entry of a system record with a key of 65 bytes, where it has from 1 to 64",
        ),
        (&cut, "truncated record"),
        (&trailing, "truncated record"),
    ];
    for (b, said) in cases {
        let bytes = by_hand(1, SYSTEM, 1, b.len() as u16, b);
        assert_eq!(why(&bytes), said, "{b:?}");
    }
    // A body shorter than a kind and one entry, or longer than the most.
    for len in [0usize, 1, 10, SYSTEM_BODY_MAX + 1, 65_535] {
        let b = vec![1u8; len];
        let bytes = by_hand(1, SYSTEM, 1, len as u16, &b);
        assert_eq!(
            why(&bytes),
            format!("a system record with a body of {len} bytes, where it has from 11 to 4096")
        );
    }
}

#[test]
fn a_system_record_one_byte_short_or_one_byte_over_does_not_parse() {
    for entries in [
        &[(&b"k"[..], 1u64)][..],
        &[(&[3u8; 16][..], 2), (&b"second"[..], 0)][..],
    ] {
        let record = system(77, 1, entries);
        assert!(RecordView::parse(&record).is_ok());
        for cut in 0..record.len() {
            assert!(
                RecordView::parse(&record[..cut]).is_err(),
                "{cut} bytes of {} parse",
                record.len()
            );
        }
        let mut over = record.clone();
        over.push(0);
        assert_eq!(why(&over), "trailing bytes in record");
    }
}

#[test]
fn the_longest_system_record_is_4108_bytes() {
    assert_eq!(SYSTEM_BODY_MAX, 4_096);
    assert_eq!(SYSTEM_RECORD_MAX, 4_108);
    // Entries of the longest key are 73 bytes each, so the longest body is
    // built of 55 of them and two of 40 bytes (keys of 31).
    let long = [5u8; 64];
    let short = [6u8; 31];
    let mut entries: Vec<(&[u8], Timestamp)> = (0..55).map(|_| (&long[..], Timestamp(1))).collect();
    entries.push((&short[..], Timestamp(2)));
    entries.push((&short[..], Timestamp(0)));
    let mut out = Vec::new();
    put_system_record(&mut out, Timestamp(1), 1, &entries).expect("the longest body");
    assert_eq!(out.len(), SYSTEM_RECORD_MAX);
    assert_eq!(RecordView::parse(&out).unwrap().system.unwrap().len(), 57);
}
