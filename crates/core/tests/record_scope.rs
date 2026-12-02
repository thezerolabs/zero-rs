//! The record format byte for byte: version 1, as every release so far has
//! written it, is written and read as it always was.

use zero_rs_core::record::{RecordView, RecordWriter};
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
}
