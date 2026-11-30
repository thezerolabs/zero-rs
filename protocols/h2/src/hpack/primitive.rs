//! The integer and string primitives (RFC 7541 section 5).

use bytes::Bytes;

use super::DecodeError;

/// The largest integer accepted. Nothing in HTTP/2 needs more.
const MAX_INTEGER: u64 = u32::MAX as u64;

/// The most octets an integer may take after its prefix.
const MAX_CONTINUATION: u32 = 5;

/// Appends `value` as an integer with a prefix of `prefix` bits.
///
/// `pattern` gives the bits of the first octet that lie before the prefix;
/// its other bits are ignored. `prefix` is between 1 and 8; a value outside
/// that range is taken as the nearest end of it.
pub fn encode_integer(value: usize, prefix: u8, pattern: u8, out: &mut Vec<u8>) {
    let limit = (1usize << prefix.clamp(1, 8)) - 1;
    let pattern = pattern & !(limit as u8);
    if value < limit {
        out.push(pattern | value as u8);
        return;
    }
    out.push(pattern | limit as u8);
    let mut rest = value - limit;
    while rest >= 128 {
        out.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    out.push(rest as u8);
}

/// Reads an integer with a prefix of `prefix` bits from `input` at `*pos`,
/// and moves `*pos` past it.
///
/// `prefix` is treated as in [`encode_integer`]. Values above `u32::MAX`, and
/// encodings with more than five octets after the prefix, are refused.
pub fn decode_integer(input: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, DecodeError> {
    let limit = (1u64 << prefix.clamp(1, 8)) - 1;
    let first = *input.get(*pos).ok_or(DecodeError::Truncated)?;
    *pos += 1;
    let mut value = u64::from(first) & limit;
    if value == limit {
        let mut octets = 0;
        loop {
            if octets == MAX_CONTINUATION {
                return Err(DecodeError::IntegerOverflow);
            }
            let octet = *input.get(*pos).ok_or(DecodeError::Truncated)?;
            *pos += 1;
            value += u64::from(octet & 0x7f) << (7 * octets);
            octets += 1;
            if octet & 0x80 == 0 {
                break;
            }
        }
    }
    if value > MAX_INTEGER {
        return Err(DecodeError::IntegerOverflow);
    }
    usize::try_from(value).map_err(|_| DecodeError::IntegerOverflow)
}

/// Appends `value` as a string literal, Huffman coded when that is shorter.
pub fn encode_string(value: &[u8], out: &mut Vec<u8>) {
    let coded = zr_hcodec::encoded_len(value);
    if coded < value.len() {
        encode_integer(coded, 7, 0x80, out);
        zr_hcodec::encode(value, out);
    } else {
        encode_integer(value.len(), 7, 0x00, out);
        out.extend_from_slice(value);
    }
}

/// Reads a string literal from `input` at `*pos`, and moves `*pos` past it.
///
/// `scratch` is working space for Huffman decoding. Its content on entry does
/// not matter, and passing the same buffer to every call saves allocations.
pub fn decode_string(
    input: &[u8],
    pos: &mut usize,
    scratch: &mut Vec<u8>,
) -> Result<Bytes, DecodeError> {
    let huffman = *input.get(*pos).ok_or(DecodeError::Truncated)? & 0x80 != 0;
    let len = decode_integer(input, pos, 7)?;
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= input.len())
        .ok_or(DecodeError::Truncated)?;
    let raw = &input[*pos..end];
    *pos = end;
    if !huffman {
        return Ok(Bytes::copy_from_slice(raw));
    }
    scratch.clear();
    zr_hcodec::decode(raw, scratch).map_err(DecodeError::Huffman)?;
    Ok(Bytes::copy_from_slice(scratch))
}

#[cfg(test)]
mod tests {
    use super::super::examples::INTEGERS;
    use super::*;

    fn encoded(value: usize, prefix: u8, pattern: u8) -> Vec<u8> {
        let mut out = Vec::new();
        encode_integer(value, prefix, pattern, &mut out);
        out
    }

    #[test]
    fn the_integer_examples_of_the_rfc() {
        for (value, prefix, octets) in INTEGERS {
            assert_eq!(encoded(value as usize, prefix, 0), octets);
            let mut pos = 0;
            assert_eq!(decode_integer(octets, &mut pos, prefix), Ok(value as usize));
            assert_eq!(pos, octets.len());
        }
    }

    #[test]
    fn integers_round_trip_with_every_prefix() {
        let values = [
            0usize,
            1,
            6,
            7,
            8,
            30,
            31,
            32,
            62,
            63,
            64,
            126,
            127,
            128,
            254,
            255,
            256,
            1337,
            16_383,
            16_384,
            65_535,
            1 << 21,
            (1 << 28) + 5,
            u32::MAX as usize - 1,
            u32::MAX as usize,
        ];
        for prefix in 1..=8u8 {
            let pattern = if prefix == 8 { 0 } else { 0xffu8 << prefix };
            for value in values {
                let mut out = encoded(value, prefix, pattern);
                assert_eq!(out[0] & pattern, pattern, "pattern bits are kept");
                out.push(0xaa);
                let mut pos = 0;
                assert_eq!(decode_integer(&out, &mut pos, prefix), Ok(value));
                assert_eq!(pos, out.len() - 1, "stops after the integer");
            }
        }
    }

    #[test]
    fn a_pattern_cannot_reach_into_the_prefix() {
        assert_eq!(encoded(3, 5, 0xff), [0xe3]);
        assert_eq!(encoded(3, 8, 0xff), [0x03]);
    }

    #[test]
    fn a_prefix_out_of_range_is_taken_as_the_nearest() {
        assert_eq!(encoded(300, 0, 0), encoded(300, 1, 0));
        assert_eq!(encoded(300, 200, 0), encoded(300, 8, 0));
        let mut pos = 0;
        assert_eq!(decode_integer(&[0x2a], &mut pos, 99), Ok(42));
    }

    #[test]
    fn integers_that_are_too_large_or_too_long_are_refused() {
        let cases: [&[u8]; 4] = [
            // One more than u32::MAX with an 8-bit prefix.
            &[0xff, 0x81, 0xfe, 0xff, 0xff, 0x0f],
            // Six octets after the prefix.
            &[0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
            // Five octets that carry more than 32 bits.
            &[0x7f, 0xff, 0xff, 0xff, 0xff, 0x7f],
            // An endless run.
            &[0xff; 64],
        ];
        for (prefix, case) in [8, 5, 7, 8].into_iter().zip(cases) {
            let mut pos = 0;
            assert_eq!(
                decode_integer(case, &mut pos, prefix),
                Err(DecodeError::IntegerOverflow),
                "{case:02x?}"
            );
        }
        // The largest value itself is fine.
        let mut pos = 0;
        let top = encoded(u32::MAX as usize, 8, 0);
        assert_eq!(decode_integer(&top, &mut pos, 8), Ok(u32::MAX as usize));
    }

    #[test]
    fn a_cut_integer_is_truncated() {
        let whole = encoded(1 << 21, 5, 0);
        for cut in 0..whole.len() {
            let mut pos = 0;
            assert_eq!(
                decode_integer(&whole[..cut], &mut pos, 5),
                Err(DecodeError::Truncated)
            );
        }
        let mut pos = 7;
        assert_eq!(
            decode_integer(&whole, &mut pos, 5),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn strings_round_trip_and_take_the_shorter_coding() {
        let mut scratch = Vec::new();
        let all: Vec<u8> = (0..=255).collect();
        let cases: [&[u8]; 6] = [
            b"",
            b"a",
            b"www.example.com",
            b"no-cache",
            b"\x00\x01\x02\xff\xfe",
            &all,
        ];
        for case in cases {
            let mut out = Vec::new();
            encode_string(case, &mut out);
            let coded = zr_hcodec::encoded_len(case);
            assert_eq!(out[0] & 0x80 != 0, coded < case.len(), "{case:02x?}");
            assert!(out.len() <= case.len() + 3);
            let mut pos = 0;
            assert_eq!(decode_string(&out, &mut pos, &mut scratch).unwrap(), case);
            assert_eq!(pos, out.len());
        }
    }

    #[test]
    fn the_string_codings_of_the_rfc() {
        // C.4.1: the Huffman coding of "www.example.com".
        let mut out = Vec::new();
        encode_string(b"www.example.com", &mut out);
        assert_eq!(
            out,
            [
                0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
    }

    #[test]
    fn a_cut_string_is_truncated() {
        let mut scratch = Vec::new();
        for text in [&b"custom-header"[..], b"\x00\x01\x02\x03"] {
            let mut whole = Vec::new();
            encode_string(text, &mut whole);
            for cut in 0..whole.len() {
                let mut pos = 0;
                assert_eq!(
                    decode_string(&whole[..cut], &mut pos, &mut scratch),
                    Err(DecodeError::Truncated)
                );
            }
        }
    }

    #[test]
    fn a_string_length_past_the_end_does_not_wrap() {
        let mut scratch = Vec::new();
        let mut input = Vec::new();
        encode_integer(u32::MAX as usize, 7, 0, &mut input);
        input.extend_from_slice(b"abc");
        let mut pos = 0;
        assert_eq!(
            decode_string(&input, &mut pos, &mut scratch),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn invalid_huffman_strings_are_refused() {
        use zr_hcodec::HuffmanError;
        let mut scratch = Vec::new();
        // Padding longer than seven bits, padding with a zero bit, and the
        // end-of-string symbol.
        let cases: [(&[u8], HuffmanError); 3] = [
            (&[0x82, 0x1f, 0xff], HuffmanError::Padding),
            (&[0x81, 0x18], HuffmanError::Padding),
            (&[0x84, 0xff, 0xff, 0xff, 0xff], HuffmanError::EndOfString),
        ];
        for (input, error) in cases {
            let mut pos = 0;
            assert_eq!(
                decode_string(input, &mut pos, &mut scratch),
                Err(DecodeError::Huffman(error)),
                "{input:02x?}"
            );
        }
    }
}
