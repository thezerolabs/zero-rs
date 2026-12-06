//! The varints and lengths of the record format: each value has one
//! encoding, and what the writer writes reads back as it was written.

use zero_rs_core::record::{RecordView, RecordWriter, VarRefusal, get_var, put_var, read_var};
use zero_rs_core::{IdemKey, Timestamp};

/// `v` as an unsigned LEB128 integer of exactly `n` bytes, which is longer
/// than its shortest form when `n` is: the groups past the value are zero.
fn padded(v: u64, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| {
            let group = if 7 * i < 64 {
                (v >> (7 * i)) as u8 & 0x7f
            } else {
                0
            };
            if i + 1 < n { group | 0x80 } else { group }
        })
        .collect()
}

#[test]
fn every_overlong_encoding_of_the_values_below_16384_is_refused() {
    for v in 0..16_384u64 {
        let mut shortest = Vec::new();
        put_var(&mut shortest, v);
        assert_eq!(padded(v, shortest.len()), shortest);
        assert_eq!(get_var(&shortest), Some((v, shortest.len())));
        for n in shortest.len() + 1..=10 {
            let mut overlong = padded(v, n);
            assert_eq!(
                get_var(&overlong),
                None,
                "{v} in {n} bytes: {overlong:02x?}"
            );
            // Nor when more follows it.
            overlong.push(0x05);
            assert_eq!(get_var(&overlong), None, "{v} in {n} bytes, and more");
        }
    }
}

#[test]
fn a_tenth_byte_above_one_is_refused() {
    let mut nine = vec![0xff; 9];
    nine.push(0x01);
    assert_eq!(get_var(&nine), Some((u64::MAX, 10)));
    let mut top = vec![0x80; 9];
    top.push(0x01);
    assert_eq!(get_var(&top), Some((1 << 63, 10)));
    for last in 2..=u8::MAX {
        for low in [0x80, 0xff] {
            let mut bytes = vec![low; 9];
            bytes.push(last);
            assert_eq!(get_var(&bytes), None, "a tenth byte of {last:#04x}");
        }
    }
}

#[test]
fn every_value_reads_back_in_its_shortest_form() {
    let mut values = vec![0, u64::MAX];
    for bits in 1..64 {
        let p = 1u64 << bits;
        values.extend([p - 1, p, p + 1]);
    }
    for v in values {
        let mut b = Vec::new();
        put_var(&mut b, v);
        assert_eq!(
            b.len(),
            (64 - v.leading_zeros() as usize).div_ceil(7).max(1)
        );
        assert_eq!(get_var(&b), Some((v, b.len())), "{v}");
        assert_eq!(get_var(&b[..b.len() - 1]), None, "{v} cut short");
    }
}

#[test]
fn read_var_takes_what_get_var_takes_and_says_why_it_refuses_the_rest() {
    for v in [0, 1, 127, 128, 16_383, 16_384, 1 << 63, u64::MAX] {
        let mut b = Vec::new();
        put_var(&mut b, v);
        let n = b.len();
        assert_eq!(read_var(&b), Ok((v, n)), "{v}");
        b.push(0x05);
        assert_eq!(read_var(&b), Ok((v, n)), "{v}, and more");
        for cut in 0..n {
            assert_eq!(
                read_var(&b[..cut]),
                Err(VarRefusal::EndsFirst),
                "{v} cut to {cut} bytes"
            );
        }
    }
    // A longer form than the shortest, up to ten bytes, whatever follows.
    for v in [0, 1, 127, 128, 16_383] {
        let mut shortest = Vec::new();
        put_var(&mut shortest, v);
        for n in shortest.len() + 1..=10 {
            let mut overlong = padded(v, n);
            assert_eq!(
                read_var(&overlong),
                Err(VarRefusal::NotShortest),
                "{v} in {n} bytes"
            );
            overlong.push(0x05);
            assert_eq!(
                read_var(&overlong),
                Err(VarRefusal::NotShortest),
                "{v} in {n} bytes, and more"
            );
        }
    }
    // A tenth byte above one, or one that says more follows.
    for last in 2..=u8::MAX {
        for low in [0x80, 0xff] {
            let mut bytes = vec![low; 9];
            bytes.push(last);
            assert_eq!(
                read_var(&bytes),
                Err(VarRefusal::Past64),
                "a tenth byte of {last:#04x}"
            );
            bytes.push(0x05);
            assert_eq!(
                read_var(&bytes),
                Err(VarRefusal::Past64),
                "{last:#04x}, and more"
            );
        }
    }
    assert_eq!(read_var(&[0xff; 9]), Err(VarRefusal::EndsFirst));
    assert_eq!(read_var(&[0xff; 11]), Err(VarRefusal::Past64));
    // Every input of two bytes, each told apart.
    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            let want = match (a & 0x80, b) {
                (0, _) => Ok((u64::from(a), 1)),
                (_, 0) => Err(VarRefusal::NotShortest),
                (_, 0x80..) => Err(VarRefusal::EndsFirst),
                _ => Ok((u64::from(a & 0x7f) | (u64::from(b) << 7), 2)),
            };
            assert_eq!(read_var(&[a, b]), want, "{a:#04x} {b:#04x}");
            assert_eq!(read_var(&[a, b]).ok(), get_var(&[a, b]));
        }
    }
}

/// Lengths on each side of each power of 128 a record can hold.
fn lengths() -> Vec<usize> {
    let mut out = vec![0];
    for p in [1usize, 128, 128 * 128, 128 * 128 * 128] {
        out.extend([p - 1, p, p + 1]);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Writes a record of `facts` and checks that it parses to what was written.
fn round_trip(
    idem: Option<IdemKey>,
    timer: Option<u64>,
    key: &[u8],
    reply: &[u8],
    facts: &[Vec<u8>],
) {
    let mut out = vec![0x5a];
    let mut writer = RecordWriter::begin(&mut out, Timestamp(42), idem, timer, key, reply);
    for fact in facts {
        writer.fact(|b| b.extend_from_slice(fact));
    }
    assert_eq!(writer.finish() as usize, facts.len());
    let view = RecordView::parse(&out[1..]).expect("a written record parses");
    assert_eq!(
        (view.at, view.idem, view.timer, view.key, view.reply),
        (Timestamp(42), idem, timer, key, reply)
    );
    assert_eq!(view.fact_count() as usize, facts.len());
    assert!(
        view.facts().eq(facts.iter().map(Vec::as_slice)),
        "the facts read back otherwise"
    );
}

#[test]
fn records_of_no_one_and_many_facts_read_back_as_written() {
    round_trip(None, None, b"", b"", &[]);
    round_trip(Some(IdemKey(u128::MAX)), Some(u64::MAX), b"k", b"r", &[]);
    round_trip(None, None, b"k", b"", &[b"one".to_vec()]);
    round_trip(Some(IdemKey(9)), None, b"k", b"r", &[Vec::new()]);
    let many: Vec<Vec<u8>> = (0..1000u32)
        .map(|i| vec![i as u8; (i % 300) as usize])
        .collect();
    round_trip(Some(IdemKey(1)), Some(2), b"many", b"ok", &many);
}

#[test]
fn facts_keys_and_replies_of_lengths_around_each_power_of_128_read_back_as_written() {
    for len in lengths() {
        let bytes = vec![0xc3; len];
        round_trip(None, None, b"k", b"", std::slice::from_ref(&bytes));
        if len < 1 << 16 {
            round_trip(Some(IdemKey(3)), None, &bytes, &bytes, &[b"f".to_vec()]);
        }
    }
    let all: Vec<Vec<u8>> = lengths().into_iter().map(|len| vec![7; len]).collect();
    round_trip(None, Some(5), b"k", b"r", &all);
}

/// A record whose key length, fact count and facts are given as bytes.
fn by_hand(key_len: &[u8], count: &[u8], facts: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = vec![1, 0];
    out.extend_from_slice(&7u64.to_le_bytes());
    out.extend_from_slice(key_len);
    out.push(b'k');
    out.push(0);
    out.extend_from_slice(count);
    for (len, bytes) in facts {
        out.extend_from_slice(len);
        out.extend_from_slice(bytes);
    }
    out
}

#[test]
fn a_fact_count_or_length_in_any_form_but_the_four_bytes_the_writer_writes_is_refused() {
    let one: &[u8] = &[0x81, 0x80, 0x80, 0x00];
    let three: &[u8] = &[0x83, 0x80, 0x80, 0x00];
    let good = by_hand(&[1], one, &[(three, b"abc")]);
    let mut written = Vec::new();
    let mut writer = RecordWriter::begin(&mut written, Timestamp(7), None, None, b"k", b"");
    writer.fact(|b| b.extend_from_slice(b"abc"));
    writer.finish();
    assert_eq!(good, written, "the record built by hand is the one written");
    let view = RecordView::parse(&good).unwrap();
    assert_eq!((view.key, view.fact_count()), (&b"k"[..], 1));
    assert_eq!(view.facts().next(), Some(&b"abc"[..]));

    let refused = [
        (
            "a count in its shortest form",
            by_hand(&[1], &[1], &[(three, b"abc")]),
        ),
        (
            "a length in its shortest form",
            by_hand(&[1], one, &[(&[3], b"abc")]),
        ),
        (
            "a count in five bytes",
            by_hand(&[1], &[0x81, 0x80, 0x80, 0x80, 0x00], &[(three, b"abc")]),
        ),
        (
            "a length in five bytes",
            by_hand(&[1], one, &[(&[0x83, 0x80, 0x80, 0x80, 0x00], b"abc")]),
        ),
        (
            "a count in two bytes",
            by_hand(&[1], &[0x81, 0x00], &[(three, b"abc")]),
        ),
        (
            "a key length in two bytes",
            by_hand(&[0x81, 0x00], one, &[(three, b"abc")]),
        ),
    ];
    for (what, bytes) in refused {
        assert!(RecordView::parse(&bytes).is_err(), "{what} parses");
    }
}

#[test]
fn a_length_in_another_form_is_refused_for_its_form_and_a_record_cut_short_as_truncated() {
    let one: &[u8] = &[0x81, 0x80, 0x80, 0x00];
    let three: &[u8] = &[0x83, 0x80, 0x80, 0x00];
    fn why(bytes: &[u8]) -> String {
        RecordView::parse(bytes)
            .expect_err("the record is refused")
            .to_string()
    }
    let overlong = why(&by_hand(&[0x81, 0x00], one, &[(three, b"abc")]));
    assert!(overlong.contains("shortest form"), "{overlong}");
    let mut wide = vec![0x80; 9];
    wide.push(0x02);
    let wide = why(&by_hand(&wide, one, &[(three, b"abc")]));
    assert!(wide.contains("past 64 bits"), "{wide}");
    for record in [
        by_hand(&[1], &[1], &[(three, b"abc")]),
        by_hand(&[1], one, &[(&[0x83, 0x80, 0x80, 0x80, 0x00], b"abc")]),
        by_hand(&[1], one, &[(&[3, 0x80, 0x80, 0x00], b"abc")]),
    ] {
        let not_four = why(&record);
        assert!(not_four.contains("four-byte form"), "{not_four}");
    }
    let good = by_hand(&[1], one, &[(three, b"abc")]);
    assert!(RecordView::parse(&good).is_ok());
    for end in 0..good.len() {
        let cut = why(&good[..end]);
        assert!(cut.contains("truncated"), "cut at {end}: {cut}");
    }
}

#[test]
fn a_fact_written_by_taking_away_bytes_written_before_it_never_panics_and_is_never_read() {
    // Where the second fact begins.
    let start = {
        let mut out = Vec::new();
        let mut writer = RecordWriter::begin(
            &mut out,
            Timestamp(1),
            Some(IdemKey(3)),
            None,
            b"key",
            b"reply",
        );
        writer.fact(|b| b.extend_from_slice(b"first"));
        writer.fact(|b| b.extend_from_slice(b"second"));
        writer.finish();
        out.len() - b"second".len()
    };
    // What the fill writes after it has cut the record short.
    let tails: [&[u8]; 3] = [b"", b"\x00", b"\x81\x80"];
    for keep in 0..start {
        for and_then in tails {
            let mut out = Vec::new();
            let mut writer = RecordWriter::begin(
                &mut out,
                Timestamp(1),
                Some(IdemKey(3)),
                None,
                b"key",
                b"reply",
            );
            writer.fact(|b| b.extend_from_slice(b"first"));
            writer.fact(|b| {
                b.truncate(keep);
                b.extend_from_slice(&and_then[..and_then.len().min(start - 1 - keep)]);
            });
            writer.fact(|b| b.extend_from_slice(b"after"));
            assert_eq!(writer.finish(), 3);
            assert!(
                RecordView::parse(&out).is_err(),
                "a record whose second fact cut it to {keep} bytes parses"
            );
        }
    }
}

/// The most bytes the engine lets a record take with its frame: what four
/// bytes of seven bits each can count.
const LARGEST: usize = (1 << 28) - 1;

#[test]
fn a_fact_too_long_for_its_length_is_written_without_a_panic_and_never_read() {
    // This test holds a record of 256 MiB.
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(&mut out, Timestamp(1), None, None, b"k", b"");
    writer.fact(|b| b.resize(b.len() + (1 << 28), 0xab));
    assert_eq!(writer.finish(), 1);
    assert!(out.len() > LARGEST, "the record is longer than any record");
    assert!(
        RecordView::parse(&out).is_err(),
        "a record whose fact length could not be written parses"
    );
}
