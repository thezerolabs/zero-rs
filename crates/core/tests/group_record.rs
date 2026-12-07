//! The flags byte of a record. Bit 2 says the record is a group record, the
//! system's own, which no application writes: whatever a record is begun
//! with, and whatever the encoders of its facts do to the buffer they are
//! handed, the finished record has the version and the flags it was begun
//! with. A reader refuses every flag it does not know, and the group flag
//! beside another.

use zero_rs_core::record::{
    GROUP_BODY_MAX, GROUP_RECORD_MAX, RecordView, RecordWriter, put_group_record,
};
use zero_rs_core::{IdemKey, Log, LogError, LogReader, Lsn, Records, Timestamp};

/// The flag of a group record.
const GROUP: u8 = 0x04;
/// The flag of a system record.
const SYSTEM: u8 = 0x08;
/// The flag of an incarnation record.
const INCARNATION: u8 = 0x10;

/// Numbers that are the same on every run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Up to `most` bytes, each with the group flag's bit as often as not.
    fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1))
            .map(|_| self.next() as u8)
            .collect()
    }
}

/// What a fact encoder may do to the buffer it is handed, which holds the
/// whole record so far and whatever its caller had there before it: append,
/// write over any byte of it, cut it, clear it, or push it along.
fn scribble(numbers: &mut Numbers, out: &mut Vec<u8>) {
    match numbers.below(10) {
        0 => out.extend_from_slice(&numbers.bytes(40)),
        1 => {
            // The group flag into every byte there is.
            for byte in out.iter_mut() {
                *byte |= GROUP;
            }
            out.push(GROUP);
        }
        2 => {
            // Any byte to any value, a few times.
            for _ in 0..8 {
                if !out.is_empty() {
                    let at = numbers.below(out.len());
                    out[at] = numbers.next() as u8;
                }
            }
        }
        3 => {
            let keep = numbers.below(out.len() + 1);
            out.truncate(keep);
            out.extend_from_slice(&numbers.bytes(40));
        }
        4 => {
            out.clear();
            out.extend_from_slice(&[0x01, GROUP]);
            out.extend_from_slice(&numbers.bytes(60));
        }
        5 => {
            let at = numbers.below(out.len() + 1);
            out.insert(at, GROUP);
        }
        6 => out.fill(0xff),
        7 => {
            // The first bytes of a group record, wherever a record may
            // begin.
            for start in 0..out.len().min(6) {
                if let Some(head) = out.get_mut(start..start + 2) {
                    head.copy_from_slice(&[0x01, GROUP]);
                }
            }
        }
        8 if !out.is_empty() => {
            out.remove(0);
        }
        _ => {}
    }
}

#[test]
fn no_arguments_of_begin_and_no_fact_encoder_leave_the_group_flag_in_a_finished_record() {
    let mut numbers = Numbers(0x5eed);
    for round in 0..20_000 {
        // A record does not have to start where its buffer does.
        let mut out = numbers.bytes(5);
        let start = out.len();
        let at = Timestamp(numbers.next());
        let idem = (numbers.below(2) == 0)
            .then(|| IdemKey((u128::from(numbers.next()) << 64) | u128::from(numbers.next())));
        let timer = (numbers.below(2) == 0).then(|| numbers.next());
        let key = numbers.bytes(20);
        let reply = numbers.bytes(20);
        let scope = numbers.bytes(20);
        let scoped = numbers.below(2) == 0;
        let mut writer = if scoped {
            RecordWriter::begin_scoped(
                &mut out,
                at,
                idem.map(|key| (key, &scope[..])),
                timer,
                &key,
                &reply,
            )
        } else {
            RecordWriter::begin(&mut out, at, idem, timer, &key, &reply)
        };
        for _ in 0..numbers.below(5) {
            writer.fact(|out| scribble(&mut numbers, out));
        }
        writer.finish();

        let version = if scoped && idem.is_some() { 2 } else { 1 };
        let flags = u8::from(idem.is_some()) | (u8::from(timer.is_some()) << 1);
        assert_eq!(
            out[start + 1] & GROUP,
            0,
            "round {round}: the group flag is in the finished record"
        );
        assert_eq!(
            out[start..start + 2],
            [version, flags],
            "round {round}: the version and the flags are not the ones the record was begun with"
        );
    }
}

#[test]
fn a_fact_encoder_that_writes_the_group_flag_into_its_record_finds_it_gone_after_finish() {
    for (idem, timer) in [
        (None, None),
        (Some(IdemKey(7)), None),
        (None, Some(9)),
        (Some(IdemKey(7)), Some(9)),
    ] {
        let mut out = vec![0xaa, 0xbb];
        let mut writer = RecordWriter::begin(&mut out, Timestamp(5), idem, timer, b"key", b"ok");
        writer.fact(|out| out.extend_from_slice(b"first"));
        writer.fact(|out| {
            out[2] = 0x01;
            out[3] = GROUP;
            out.extend_from_slice(b"second");
        });
        assert_eq!(writer.finish(), 2);
        let flags = u8::from(idem.is_some()) | (u8::from(timer.is_some()) << 1);
        assert_eq!(out[2..4], [0x01, flags]);

        // The record is the application's own, with both its facts.
        let view = RecordView::parse(&out[2..]).expect("the record reads back");
        assert_eq!((view.idem, view.timer), (idem, timer));
        assert_eq!((view.key, view.reply), (&b"key"[..], &b"ok"[..]));
        assert!(view.facts().eq([&b"first"[..], b"second"]));
    }
}

/// Records of every version and with every pair of the flags an
/// application's record may have, each with a fact, and each beside the
/// version and the flags it was written with.
fn written() -> Vec<(u8, u8, Vec<u8>)> {
    let mut records = Vec::new();
    for flags in 0..4u8 {
        let idem = (flags & 1 != 0).then_some(IdemKey(0x0102_0304));
        let timer = (flags & 2 != 0).then_some(77);
        let mut out = Vec::new();
        let mut writer = RecordWriter::begin(&mut out, Timestamp(11), idem, timer, b"k", b"r");
        writer.fact(|out| out.extend_from_slice(b"fact"));
        writer.finish();
        records.push((1, flags, out));
        if let Some(idem) = idem {
            let mut out = Vec::new();
            let mut writer = RecordWriter::begin_scoped(
                &mut out,
                Timestamp(11),
                Some((idem, b"scope")),
                timer,
                b"k",
                b"r",
            );
            writer.fact(|out| out.extend_from_slice(b"fact"));
            writer.finish();
            records.push((2, flags, out));
        }
    }
    records
}

fn why(bytes: &[u8]) -> String {
    RecordView::parse(bytes)
        .expect_err("the record is refused")
        .to_string()
}

#[test]
fn a_record_with_a_flag_above_the_system_flag_is_refused() {
    for (version, flags, record) in written() {
        assert_eq!(record[..2], [version, flags]);
        assert!(RecordView::parse(&record).is_ok());
        // Every setting of bits 5 to 7, with and without the group (bit 2),
        // system (bit 3), and incarnation (bit 4) flags.
        for high in 1..8u8 {
            for kind in [
                0,
                GROUP,
                SYSTEM,
                INCARNATION,
                GROUP | SYSTEM,
                GROUP | INCARNATION,
                SYSTEM | INCARNATION,
                GROUP | SYSTEM | INCARNATION,
            ] {
                let mut bytes = record.clone();
                bytes[1] = flags | kind | (high << 5);
                assert!(
                    RecordView::parse(&bytes).is_err(),
                    "version {version}, flags {:#04x}: parses",
                    bytes[1]
                );
                assert_eq!(
                    why(&bytes),
                    format!("unknown record flags {:#04x}", bytes[1])
                );
            }
        }
    }
}

#[test]
fn the_group_flag_beside_another_flag_is_refused() {
    let mut seen = Vec::new();
    for (version, flags, record) in written() {
        if flags == 0 {
            continue;
        }
        let mut bytes = record.clone();
        bytes[1] = flags | GROUP;
        seen.push((version, bytes[1]));
        assert!(
            RecordView::parse(&bytes).is_err(),
            "version {version}, flags {:#04x}: parses",
            bytes[1]
        );
        assert_eq!(why(&bytes), "a group record with another flag");
    }
    assert_eq!(
        seen,
        [(1, 0x05), (2, 0x05), (1, 0x06), (1, 0x07), (2, 0x07)],
        "each pairing in a record of each version that can hold it"
    );
}

/// A record laid out by hand as a group record is: the version, the flags,
/// the time, the length of the body in two bytes, the body.
fn by_hand(version: u8, flags: u8, at: u64, len: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![version, flags];
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A group record of the writer's.
fn group(at: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_group_record(&mut out, Timestamp(at), body).expect("the body is a group record's");
    out
}

/// A body of `len` bytes.
fn body_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// What the writer and the reader say of a body of `len` bytes that is none.
fn no_body(len: usize) -> String {
    format!("a group record with a body of {len} bytes, where it has from 1 to 6036")
}

#[test]
fn a_group_record_is_its_time_the_length_of_its_body_and_its_body_byte_for_byte() {
    let mut out = vec![0xaa];
    put_group_record(&mut out, Timestamp(0x0102_0304_0506_0708), b"body").unwrap();
    assert_eq!(
        out,
        [
            0xaa, // what the buffer held
            0x01, // version 1
            0x04, // the group flag and no other
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // the time
            0x04, 0x00, // the length of the body
            b'b', b'o', b'd', b'y',
        ]
    );
    assert_eq!(
        out[1..],
        by_hand(1, GROUP, 0x0102_0304_0506_0708, 4, b"body")
    );

    let view = RecordView::parse(&out[1..]).expect("a group record reads back");
    assert_eq!(view.at, Timestamp(0x0102_0304_0506_0708));
    assert_eq!(view.body, Some(&b"body"[..]));
    // To all but the replication it is a record with a time and nothing
    // else.
    assert_eq!((view.idem, view.scope, view.timer), (None, None, None));
    assert!(view.key.is_empty() && view.reply.is_empty());
    assert_eq!(view.fact_count(), 0);
    assert_eq!(view.facts().count(), 0);
}

#[test]
fn a_record_an_application_wrote_has_no_body() {
    for (_, _, record) in written() {
        assert_eq!(RecordView::parse(&record).unwrap().body, None);
    }
    // Not even one with no key, no reply and no fact, which is all a group
    // record is to those who do not read its body.
    let mut out = Vec::new();
    RecordWriter::begin(&mut out, Timestamp(3), None, None, b"", b"").finish();
    let view = RecordView::parse(&out).unwrap();
    assert_eq!(view.body, None);
    assert_eq!(view.fact_count(), 0);
}

#[test]
fn the_writer_refuses_a_body_that_is_empty_or_too_long_and_writes_nothing() {
    for len in [0, GROUP_BODY_MAX + 1, 65_535, 65_536, 70_000] {
        let mut out = vec![1, 2, 3];
        let refused = put_group_record(&mut out, Timestamp(9), &body_of(len))
            .expect_err("the body is refused");
        assert_eq!(refused.to_string(), no_body(len));
        assert_eq!(out, [1, 2, 3]);
    }
    for len in [1, 2, GROUP_BODY_MAX - 1, GROUP_BODY_MAX] {
        let body = body_of(len);
        let record = group(9, &body);
        assert_eq!(record.len(), 12 + len);
        assert_eq!(RecordView::parse(&record).unwrap().body, Some(&body[..]));
    }
}

#[test]
fn a_group_record_of_version_2_is_refused() {
    assert_eq!(
        why(&by_hand(2, GROUP, 7, 4, b"body")),
        "a group record of version 2"
    );
    // The same bytes of version 1 are a group record.
    let record = by_hand(1, GROUP, 7, 4, b"body");
    assert_eq!(RecordView::parse(&record).unwrap().body, Some(&b"body"[..]));
    // And no other version has one.
    for version in [0, 3, 4, 255] {
        assert_eq!(
            why(&by_hand(version, GROUP, 7, 4, b"body")),
            format!("unknown record version {version}")
        );
    }
}

#[test]
fn a_group_record_whose_body_is_empty_or_longer_than_the_most_is_refused() {
    assert_eq!(why(&by_hand(1, GROUP, 7, 0, b"")), no_body(0));
    for len in [GROUP_BODY_MAX + 1, 10_000, 65_535] {
        // All its bytes are there: it is the length that is refused.
        let record = by_hand(1, GROUP, 7, len as u16, &body_of(len));
        assert_eq!(why(&record), no_body(len));
    }
    let most = by_hand(1, GROUP, 7, GROUP_BODY_MAX as u16, &body_of(GROUP_BODY_MAX));
    assert!(RecordView::parse(&most).is_ok());
}

#[test]
fn a_group_record_with_fewer_bytes_than_it_says_is_refused() {
    for len in [1, 2, 300, GROUP_BODY_MAX] {
        let record = group(7, &body_of(len));
        // Cut anywhere: in the time, in the length, in the body.
        for cut in 0..record.len() {
            assert_eq!(
                why(&record[..cut]),
                "truncated record",
                "cut to {cut} of {}",
                record.len()
            );
        }
    }
    // A length that says more than is there.
    assert_eq!(why(&by_hand(1, GROUP, 7, 5, b"body")), "truncated record");
}

#[test]
fn a_group_record_with_bytes_after_its_body_is_refused() {
    for len in [1, 2, 300, GROUP_BODY_MAX] {
        let record = group(7, &body_of(len));
        for more in [1, 2, 12, 5000] {
            let mut longer = record.clone();
            longer.resize(record.len() + more, 0);
            assert_eq!(why(&longer), "trailing bytes in record");
        }
    }
    // A second record after the first is no part of it.
    let mut two = group(7, b"one");
    two.extend_from_slice(&group(8, b"two"));
    assert_eq!(why(&two), "trailing bytes in record");
    // A length that says less than is there.
    assert_eq!(
        why(&by_hand(1, GROUP, 7, 3, b"body")),
        "trailing bytes in record"
    );
}

/// Writes what every reader but the replication takes from a record as an
/// application's record: its time, key, reply and facts.
fn rewritten(view: &RecordView<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(
        &mut out, view.at, view.idem, view.timer, view.key, view.reply,
    );
    for fact in view.facts() {
        writer.fact(|out| out.extend_from_slice(fact));
    }
    assert_eq!(writer.finish(), view.fact_count());
    out
}

#[test]
fn a_group_record_one_byte_short_or_one_byte_over_does_not_parse() {
    for len in [1, 2, 3, 400, GROUP_BODY_MAX] {
        let record = group(0x1122_3344, &body_of(len));
        let view = RecordView::parse(&record).expect("a group record reads back");
        assert!(RecordView::parse(&record[..record.len() - 1]).is_err());
        let mut longer = record.clone();
        longer.push(0);
        assert!(RecordView::parse(&longer).is_err());

        // Written again without its body it is one record, in one way,
        // which reads back with the same time, key, reply and facts.
        let once = rewritten(&view);
        let again = RecordView::parse(&once).expect("a written record reads back");
        assert_eq!(
            (view.at, view.idem, view.timer, view.key, view.reply),
            (again.at, again.idem, again.timer, again.key, again.reply)
        );
        assert_eq!(view.fact_count(), again.fact_count());
        assert!(view.facts().eq(again.facts()));
        assert_eq!(rewritten(&again), once);
        // That one is an application's record: the body did not go with it.
        assert_eq!(again.body, None);
    }
}

#[test]
fn the_longest_group_record_is_6048_bytes_and_6052_as_a_log_counts_its_batch() {
    // Fifteen members of at most 401 bytes each, after 21 bytes.
    assert_eq!(GROUP_BODY_MAX, 21 + 15 * 401);
    assert_eq!(GROUP_BODY_MAX, 6_036);
    assert_eq!(GROUP_RECORD_MAX, 6_048);
    let record = group(u64::MAX, &body_of(GROUP_BODY_MAX));
    assert_eq!(record.len(), GROUP_RECORD_MAX);
    let mut batch = Records::new();
    batch.push(&record);
    assert_eq!(batch.framed_len(), 6_052);
}

/// A log that leaves `begin_change` as the trait has it.
struct Plain {
    appends: usize,
}

impl Log for Plain {
    fn last(&self) -> Lsn {
        Lsn(0)
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn begin_append(&mut self, _: &Records) -> Result<(), LogError> {
        self.appends += 1;
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        None
    }

    fn replay(
        &mut self,
        _: Lsn,
        _: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Err(LogError::Stopped)
    }
}

#[test]
fn a_log_that_does_not_say_otherwise_takes_no_group_record() {
    let mut log = Plain { appends: 0 };
    let record = group(7, b"body");
    for _ in 0..2 {
        match log.begin_change(&record) {
            Err(LogError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
                assert_eq!(
                    e.to_string(),
                    "this log takes no change of a group's members"
                );
            }
            other => panic!("the log answered {other:?}"),
        }
    }
    // Nothing was written, and nothing is in flight.
    assert_eq!(log.appends, 0);
    assert!(log.poll_append().is_none());
}
