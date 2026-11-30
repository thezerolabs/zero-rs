//! Prefixed integers and string literals (RFC 9204, section 4.1; RFC 7541,
//! sections 5.1 and 5.2).
//!
//! An integer starts in the low bits of a byte, the prefix, whose other bits
//! belong to whatever the integer is part of. A value too large for the
//! prefix fills it with ones and continues in the following bytes, seven
//! bits at a time, least significant first.

use bytes::Bytes;

use super::DecodeError;

/// The largest integer QPACK requires an implementation to decode: 62 bits.
pub const MAX_INT: u64 = (1 << 62) - 1;

/// The largest value a prefix of `prefix_bits` bits can hold, which marks an
/// integer that continues.
fn prefix_max(prefix_bits: u8) -> u64 {
    (1u64 << prefix_bits.clamp(1, 8)) - 1
}

/// Appends `value` as an integer with a prefix of `prefix_bits` bits, which
/// must be between 1 and 8. `flags` are the other bits of the first byte.
pub fn encode_int(value: u64, prefix_bits: u8, flags: u8, out: &mut Vec<u8>) {
    let max = prefix_max(prefix_bits);
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    let mut rest = value - max;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Reads one prefixed integer a byte at a time, for input that arrives in
/// pieces.
#[derive(Clone, Debug, Default)]
pub struct IntReader {
    value: u64,
    shift: u32,
}

impl IntReader {
    /// A reader. It holds nothing until [`IntReader::begin`] is called.
    pub const fn new() -> IntReader {
        IntReader { value: 0, shift: 0 }
    }

    /// Starts an integer with its first byte, of which the low `prefix_bits`
    /// bits belong to the integer.
    ///
    /// Returns the value if the prefix holds all of it. Otherwise the
    /// following bytes go to [`IntReader::advance`].
    pub fn begin(&mut self, first: u8, prefix_bits: u8) -> Option<u64> {
        let max = prefix_max(prefix_bits);
        let value = u64::from(first) & max;
        if value < max {
            return Some(value);
        }
        self.value = max;
        self.shift = 0;
        None
    }

    /// Takes the next byte of an integer that did not fit its prefix.
    ///
    /// Returns the value if this was its last byte. Fails if the integer is
    /// larger than [`MAX_INT`], or is padded to more bytes than an integer
    /// of that size can need.
    pub fn advance(&mut self, byte: u8) -> Result<Option<u64>, DecodeError> {
        // Nine bytes of seven bits each already carry 63 bits.
        if self.shift > 56 {
            return Err(DecodeError::IntegerOverflow);
        }
        self.value += u64::from(byte & 0x7f) << self.shift;
        if self.value > MAX_INT {
            return Err(DecodeError::IntegerOverflow);
        }
        self.shift += 7;
        Ok((byte & 0x80 == 0).then_some(self.value))
    }
}

/// Decodes an integer with a prefix of `prefix_bits` bits from the front of
/// `input`. Returns the value and the number of bytes it took.
pub fn decode_int(input: &[u8], prefix_bits: u8) -> Result<(u64, usize), DecodeError> {
    let (&first, rest) = input.split_first().ok_or(DecodeError::Truncated)?;
    let mut reader = IntReader::new();
    if let Some(value) = reader.begin(first, prefix_bits) {
        return Ok((value, 1));
    }
    for (at, &byte) in rest.iter().enumerate() {
        if let Some(value) = reader.advance(byte)? {
            return Ok((value, at + 2));
        }
    }
    Err(DecodeError::Truncated)
}

/// Appends `string` as a string literal whose length has a prefix of
/// `prefix_bits` bits, which must be between 1 and 7. The bit above the
/// prefix says whether the string is Huffman-coded, which it is whenever
/// that is shorter. `flags` are the bits above that one.
pub fn encode_string(string: &[u8], prefix_bits: u8, flags: u8, out: &mut Vec<u8>) {
    let prefix_bits = prefix_bits.clamp(1, 7);
    let coded = zr_hcodec::encoded_len(string);
    if coded < string.len() {
        encode_int(coded as u64, prefix_bits, flags | (1 << prefix_bits), out);
        zr_hcodec::encode(string, out);
    } else {
        encode_int(string.len() as u64, prefix_bits, flags, out);
        out.extend_from_slice(string);
    }
}

/// Decodes a string literal whose length has a prefix of `prefix_bits` bits
/// from the front of `input`. Returns the string and the number of bytes the
/// literal took.
///
/// Fails with [`DecodeError::TooLarge`] if the string is longer than
/// `max_len` bytes.
pub fn decode_string(
    input: &[u8],
    prefix_bits: u8,
    max_len: usize,
) -> Result<(Bytes, usize), DecodeError> {
    let prefix_bits = prefix_bits.clamp(1, 7);
    let first = *input.first().ok_or(DecodeError::Truncated)?;
    let huffman = first & (1 << prefix_bits) != 0;
    let (len, taken) = decode_int(input, prefix_bits)?;
    let rest = &input[taken..];
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= rest.len())
        .ok_or(DecodeError::Truncated)?;
    let raw = &rest[..len];
    let string = if huffman {
        // The shortest code is five bits long, so the decoded string has at
        // most 8/5 the length of the coded one.
        let mut decoded = Vec::with_capacity((len * 8 / 5).min(max_len));
        zr_hcodec::decode(raw, &mut decoded).map_err(|_| DecodeError::Huffman)?;
        if decoded.len() > max_len {
            return Err(DecodeError::TooLarge);
        }
        Bytes::from(decoded)
    } else {
        if len > max_len {
            return Err(DecodeError::TooLarge);
        }
        Bytes::copy_from_slice(raw)
    };
    Ok((string, taken + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(value: u64, prefix_bits: u8) -> Vec<u8> {
        let mut out = Vec::new();
        encode_int(value, prefix_bits, 0, &mut out);
        out
    }

    #[test]
    fn integers_match_the_examples_of_rfc_7541() {
        // Appendix C.1: 10 and 1337 with a 5-bit prefix, 42 with an 8-bit one.
        assert_eq!(int(10, 5), [0x0a]);
        assert_eq!(int(1337, 5), [0x1f, 0x9a, 0x0a]);
        assert_eq!(int(42, 8), [0x2a]);
        assert_eq!(decode_int(&[0x0a], 5), Ok((10, 1)));
        assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], 5), Ok((1337, 3)));
        assert_eq!(decode_int(&[0x2a], 8), Ok((42, 1)));
    }

    #[test]
    fn the_bits_above_the_prefix_are_kept_and_ignored() {
        let mut out = Vec::new();
        encode_int(1337, 5, 0xe0, &mut out);
        assert_eq!(out, [0xff, 0x9a, 0x0a]);
        assert_eq!(decode_int(&out, 5), Ok((1337, 3)));
        out.clear();
        encode_int(3, 6, 0xc0, &mut out);
        assert_eq!(out, [0xc3]);
        assert_eq!(decode_int(&out, 6), Ok((3, 1)));
    }

    #[test]
    fn integers_round_trip_for_every_prefix() {
        for prefix_bits in 1..=8u8 {
            let max = (1u64 << prefix_bits) - 1;
            let values = [
                0,
                1,
                max - 1,
                max,
                max + 1,
                max + 127,
                max + 128,
                1 << 20,
                u64::from(u32::MAX),
                MAX_INT - 1,
                MAX_INT,
            ];
            for value in values {
                let wire = int(value, prefix_bits);
                assert_eq!(
                    decode_int(&wire, prefix_bits),
                    Ok((value, wire.len())),
                    "{value} with a {prefix_bits}-bit prefix"
                );
                for cut in 0..wire.len() {
                    assert_eq!(
                        decode_int(&wire[..cut], prefix_bits),
                        Err(DecodeError::Truncated)
                    );
                }
            }
        }
    }

    #[test]
    fn integers_past_62_bits_overflow() {
        for prefix_bits in 1..=8u8 {
            let wire = int(MAX_INT + 1, prefix_bits);
            assert_eq!(
                decode_int(&wire, prefix_bits),
                Err(DecodeError::IntegerOverflow)
            );
            let wire = int(u64::MAX, prefix_bits);
            assert_eq!(
                decode_int(&wire, prefix_bits),
                Err(DecodeError::IntegerOverflow)
            );
        }
        // Endless padding is cut off rather than followed.
        let mut padded = vec![0xff];
        padded.extend_from_slice(&[0x80; 64]);
        padded.push(0x00);
        assert_eq!(decode_int(&padded, 8), Err(DecodeError::IntegerOverflow));
        // A little padding is harmless.
        assert_eq!(decode_int(&[0x1f, 0x80, 0x80, 0x00], 5), Ok((31, 4)));
    }

    #[test]
    fn the_reader_works_a_byte_at_a_time() {
        let wire = int(1337, 5);
        let mut reader = IntReader::new();
        assert_eq!(reader.begin(wire[0], 5), None);
        assert_eq!(reader.advance(wire[1]), Ok(None));
        assert_eq!(reader.advance(wire[2]), Ok(Some(1337)));
        // It can be used again.
        assert_eq!(reader.begin(0x05, 5), Some(5));
        assert_eq!(reader.begin(0x1f, 5), None);
        assert_eq!(reader.advance(0x00), Ok(Some(31)));
    }

    fn string(s: &[u8], prefix_bits: u8, flags: u8) -> Vec<u8> {
        let mut out = Vec::new();
        encode_string(s, prefix_bits, flags, &mut out);
        out
    }

    #[test]
    fn strings_are_huffman_coded_only_when_that_is_shorter() {
        // RFC 7541, appendix C.4.1: "www.example.com" Huffman-coded.
        let wire = string(b"www.example.com", 7, 0);
        assert_eq!(
            wire,
            [
                0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
        assert_eq!(
            decode_string(&wire, 7, 64),
            Ok((Bytes::from_static(b"www.example.com"), wire.len()))
        );
        // Bytes with long codes are sent as they are.
        let binary = [0x00, 0x01, 0xfe, 0xff];
        let wire = string(&binary, 7, 0);
        assert_eq!(wire, [0x04, 0x00, 0x01, 0xfe, 0xff]);
        assert_eq!(
            decode_string(&wire, 7, 64),
            Ok((Bytes::copy_from_slice(&binary), 5))
        );
        // The empty string.
        assert_eq!(string(b"", 7, 0), [0x00]);
        assert_eq!(decode_string(&[0x00], 7, 0), Ok((Bytes::new(), 1)));
    }

    #[test]
    fn strings_round_trip_with_every_prefix_and_flags() {
        let samples: [&[u8]; 5] = [
            b"",
            b"a",
            b"custom-key",
            b"/index.html?q=1&r=2",
            &[0xff; 300],
        ];
        for prefix_bits in 1..=7u8 {
            for sample in samples {
                let flags = 0xffu8.checked_shl(u32::from(prefix_bits) + 1).unwrap_or(0);
                let wire = string(sample, prefix_bits, flags);
                assert_eq!(wire[0] & flags, flags);
                assert_eq!(
                    decode_string(&wire, prefix_bits, sample.len()),
                    Ok((Bytes::copy_from_slice(sample), wire.len()))
                );
                for cut in 0..wire.len() {
                    assert!(decode_string(&wire[..cut], prefix_bits, usize::MAX).is_err());
                }
            }
        }
    }

    #[test]
    fn a_string_over_the_limit_is_too_large() {
        let plain = string(&[0x00; 10], 7, 0);
        assert_eq!(decode_string(&plain, 7, 9), Err(DecodeError::TooLarge));
        assert!(decode_string(&plain, 7, 10).is_ok());
        let coded = string(b"aaaaaaaaaa", 7, 0);
        assert!(coded[0] & 0x80 != 0);
        assert_eq!(decode_string(&coded, 7, 9), Err(DecodeError::TooLarge));
        assert!(decode_string(&coded, 7, 10).is_ok());
    }

    #[test]
    fn bad_huffman_and_bad_lengths_are_errors() {
        // A Huffman string that is only padding, and too much of it.
        assert_eq!(
            decode_string(&[0x82, 0xff, 0xff], 7, 64),
            Err(DecodeError::Huffman)
        );
        // A length that runs past the input.
        assert_eq!(
            decode_string(&[0x05, b'a', b'b'], 7, 64),
            Err(DecodeError::Truncated)
        );
        // A length too large for any input.
        let mut wire = Vec::new();
        encode_int(MAX_INT, 7, 0, &mut wire);
        assert_eq!(decode_string(&wire, 7, 64), Err(DecodeError::Truncated));
        // A length too large to decode at all.
        wire.clear();
        encode_int(MAX_INT + 1, 7, 0, &mut wire);
        assert_eq!(
            decode_string(&wire, 7, 64),
            Err(DecodeError::IntegerOverflow)
        );
    }
}
