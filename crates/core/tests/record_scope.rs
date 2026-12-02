//! The record format byte for byte: version 1, as every release so far has
//! written it, is written and read as it always was, and version 2 holds
//! the scope of an idempotency key after the key.

use zero_rs_core::record::{RecordView, RecordWriter, put_var};
use zero_rs_core::{IdemKey, Timestamp};

/// The idempotency key of the records here.
const IDEM: IdemKey = IdemKey(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);

/// A record of version 1 with an idempotency key, a timer and two facts,
/// laid out by hand.
const KEYED: &[u8] = &[
    0x01, // version 1
    0x03, // flags: an idempotency key and a timer
    0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // the time
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, // the idempotency key,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // low byte first
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the timer
    0x04, b'a', b'c', b'c', b't', // the routing key
    0x02, b'o', b'k', // the reply
    0x82, 0x80, 0x80, 0x00, // two facts
    0x82, 0x80, 0x80, 0x00, b'd', b'5', // the first, of two bytes
    0x80, 0x80, 0x80, 0x00, // the second, empty
];

/// A record of version 1 with no idempotency key, no timer and no fact.
const BARE: &[u8] = &[
    0x01, // version 1
    0x00, // no flag
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the time
    0x01, b'k', // the routing key
    0x00, // the reply, empty
    0x80, 0x80, 0x80, 0x00, // no fact
];

/// Writes the record [`KEYED`] holds through `begin`.
fn keyed(out: &mut Vec<u8>, begin: impl FnOnce(&mut Vec<u8>) -> RecordWriter<'_>) {
    let mut writer = begin(out);
    writer.fact(|out| out.extend_from_slice(b"d5"));
    writer.fact(|_| {});
    assert_eq!(writer.finish(), 2);
}

#[test]
fn a_record_of_the_first_version_is_written_byte_for_byte_as_before() {
    let mut out = Vec::new();
    keyed(&mut out, |out| {
        RecordWriter::begin(
            out,
            Timestamp(0x0102_0304_0506_0708),
            Some(IDEM),
            Some(9),
            b"acct",
            b"ok",
        )
    });
    assert_eq!(out, KEYED);

    let mut out = Vec::new();
    RecordWriter::begin(&mut out, Timestamp(1), None, None, b"k", b"").finish();
    assert_eq!(out, BARE);
}

#[test]
fn a_record_of_the_first_version_reads_as_before() {
    let view = RecordView::parse(KEYED).expect("a record of version 1 parses");
    assert_eq!(
        (view.at, view.idem, view.timer, view.key, view.reply),
        (
            Timestamp(0x0102_0304_0506_0708),
            Some(IDEM),
            Some(9),
            &b"acct"[..],
            &b"ok"[..]
        )
    );
    assert!(view.facts().eq([&b"d5"[..], &b""[..]]));

    let view = RecordView::parse(BARE).expect("a bare record of version 1 parses");
    assert_eq!(
        (view.at, view.idem, view.timer, view.key, view.reply),
        (Timestamp(1), None, None, &b"k"[..], &b""[..])
    );
    assert_eq!(view.fact_count(), 0);
    // Neither has a scope.
    assert_eq!(RecordView::parse(KEYED).unwrap().scope, None);
    assert_eq!(view.scope, None);
}

/// A scope as the engine makes it: the tenant `t1` after its length, then
/// the principal `alice`.
const SCOPE: &[u8] = b"\x02t1alice";

/// The record [`KEYED`] holds, of version 2 with the scope [`SCOPE`], laid
/// out by hand.
const KEYED_V2: &[u8] = &[
    0x02, // version 2
    0x03, // flags: an idempotency key and a timer
    0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // the time
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, // the idempotency key,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // low byte first
    0x08, 0x02, b't', b'1', b'a', b'l', b'i', b'c', b'e', // the scope
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the timer
    0x04, b'a', b'c', b'c', b't', // the routing key
    0x02, b'o', b'k', // the reply
    0x82, 0x80, 0x80, 0x00, // two facts
    0x82, 0x80, 0x80, 0x00, b'd', b'5', // the first, of two bytes
    0x80, 0x80, 0x80, 0x00, // the second, empty
];

/// Where the scope's length is in [`KEYED_V2`].
const SCOPE_AT: usize = 2 + 8 + 16;

#[test]
fn a_record_written_with_a_scope_is_of_the_second_version_and_holds_the_scope_after_the_key() {
    let mut out = Vec::new();
    keyed(&mut out, |out| {
        RecordWriter::begin_scoped(
            out,
            Timestamp(0x0102_0304_0506_0708),
            Some((IDEM, SCOPE)),
            Some(9),
            b"acct",
            b"ok",
        )
    });
    assert_eq!(out, KEYED_V2);
    let view = RecordView::parse(KEYED_V2).expect("a record of version 2 parses");
    assert_eq!(
        (
            view.at, view.idem, view.scope, view.timer, view.key, view.reply
        ),
        (
            Timestamp(0x0102_0304_0506_0708),
            Some(IDEM),
            Some(SCOPE),
            Some(9),
            &b"acct"[..],
            &b"ok"[..]
        )
    );
    assert!(view.facts().eq([&b"d5"[..], &b""[..]]));
}

#[test]
fn a_record_with_a_scope_and_no_idempotency_key_is_of_the_first_version_byte_for_byte() {
    let mut out = Vec::new();
    RecordWriter::begin_scoped(&mut out, Timestamp(1), None, None, b"k", b"").finish();
    assert_eq!(out, BARE);
}

#[test]
fn scopes_of_every_length_around_each_power_of_128_read_back_as_written() {
    // The empty scope too, which no caller has but the format can hold: it
    // is still of version 2, and still a scope.
    let lengths = [0usize, 1, 2, 126, 127, 128, 129, 16_383, 16_384, 16_385];
    for len in lengths {
        let scope: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let mut out = Vec::new();
        let mut writer = RecordWriter::begin_scoped(
            &mut out,
            Timestamp(3),
            Some((IDEM, &scope[..])),
            None,
            b"key",
            b"reply",
        );
        writer.fact(|out| out.extend_from_slice(b"fact"));
        writer.finish();
        assert_eq!(out[0], 2, "{len}");
        let mut length = Vec::new();
        put_var(&mut length, len as u64);
        assert_eq!(out[SCOPE_AT..SCOPE_AT + length.len()], length[..], "{len}");
        let view = RecordView::parse(&out).expect("a scoped record parses");
        assert_eq!(view.scope, Some(&scope[..]), "{len}");
        assert_eq!(
            (view.idem, view.timer, view.key, view.reply),
            (Some(IDEM), None, &b"key"[..], &b"reply"[..])
        );
        assert!(view.facts().eq([&b"fact"[..]]));
    }
}

/// Why `bytes` is refused.
fn why(bytes: &[u8]) -> String {
    RecordView::parse(bytes)
        .expect_err("the record is refused")
        .to_string()
}

#[test]
fn a_scope_whose_length_runs_past_the_end_is_refused_as_truncated() {
    // Every cut of the record is refused, those inside the scope included.
    for cut in 0..KEYED_V2.len() {
        assert!(
            RecordView::parse(&KEYED_V2[..cut]).is_err(),
            "cut at {cut} parses"
        );
    }
    let mut bytes = KEYED_V2[..SCOPE_AT].to_vec();
    bytes.extend_from_slice(&[0x08, 0x02, b't', b'1']);
    assert!(why(&bytes).contains("truncated record"), "{}", why(&bytes));
    // A length that says more than all the rest of the record.
    let mut bytes = KEYED_V2.to_vec();
    bytes[SCOPE_AT] = 0x7f;
    assert!(why(&bytes).contains("truncated record"), "{}", why(&bytes));
    let mut bytes = KEYED_V2[..SCOPE_AT].to_vec();
    bytes.extend_from_slice(&[0xff; 9]);
    bytes.push(0x01);
    assert!(why(&bytes).contains("truncated record"), "{}", why(&bytes));
}

#[test]
fn a_scope_length_in_another_form_than_its_shortest_is_refused_for_its_form() {
    // Eight in two bytes.
    let mut bytes = KEYED_V2[..SCOPE_AT].to_vec();
    bytes.extend_from_slice(&[0x88, 0x00]);
    bytes.extend_from_slice(&KEYED_V2[SCOPE_AT + 1..]);
    assert!(
        why(&bytes).contains("not in its shortest form"),
        "{}",
        why(&bytes)
    );
    // Past 64 bits.
    let mut bytes = KEYED_V2[..SCOPE_AT].to_vec();
    bytes.extend_from_slice(&[0xff; 9]);
    bytes.push(0x02);
    bytes.extend_from_slice(&KEYED_V2[SCOPE_AT + 1..]);
    assert!(why(&bytes).contains("past 64 bits"), "{}", why(&bytes));
}

#[test]
fn a_record_of_the_second_version_with_a_byte_after_its_last_fact_is_refused() {
    let mut bytes = KEYED_V2.to_vec();
    bytes.push(0x00);
    assert_eq!(why(&bytes), "trailing bytes in record");
}

#[test]
fn a_record_of_the_second_version_without_an_idempotency_key_is_refused() {
    // The bare record with the version of a scoped one: a record has one
    // form, and without a key it is of version 1.
    let mut bytes = BARE.to_vec();
    bytes[0] = 2;
    assert!(
        why(&bytes).contains("version 2 without an idempotency key"),
        "{}",
        why(&bytes)
    );
}

#[test]
fn a_record_of_neither_version_is_refused_for_its_version() {
    for version in [0u8, 3, 255] {
        for record in [KEYED, KEYED_V2, BARE] {
            let mut bytes = record.to_vec();
            bytes[0] = version;
            assert_eq!(why(&bytes), format!("unknown record version {version}"));
        }
    }
    // A record of version 1 read as one of version 2 takes the first bytes
    // after its key for a scope, and is refused.
    let mut bytes = KEYED.to_vec();
    bytes[0] = 2;
    assert!(RecordView::parse(&bytes).is_err());
    // And one of version 2 read as one of version 1 has bytes left over.
    let mut bytes = KEYED_V2.to_vec();
    bytes[0] = 1;
    assert!(RecordView::parse(&bytes).is_err());
}
