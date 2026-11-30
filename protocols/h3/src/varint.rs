//! Variable-length integers (RFC 9000, section 16).
//!
//! The two most significant bits of the first byte say how long the encoding
//! is: 1, 2, 4 or 8 bytes. The remaining bits hold the value, most
//! significant byte first. A value may be encoded in more bytes than it
//! needs.

/// The largest value a variable-length integer can hold: 2^62 - 1.
pub const MAX: u64 = (1 << 62) - 1;

/// The number of bytes in the shortest encoding of `value`.
pub fn encoded_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

/// Appends the shortest encoding of `value` to `out`.
///
/// The format holds 62 bits. A larger value is written as [`MAX`].
pub fn encode(value: u64, out: &mut Vec<u8>) {
    let value = value.min(MAX);
    match encoded_len(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Decodes one integer from the front of `input`.
///
/// Returns the value and the number of bytes it took, or `None` if `input`
/// ends before the integer does.
pub fn decode(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &input[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, len))
}

/// Reads variable-length integers from input that arrives in pieces.
///
/// One reader reads any number of integers, one after another.
#[derive(Clone, Debug, Default)]
pub struct VarIntReader {
    /// The bits read so far.
    value: u64,
    /// How many bytes of the current integer are still to come. Zero between
    /// integers.
    missing: u8,
}

impl VarIntReader {
    /// A reader at the start of an integer.
    pub const fn new() -> VarIntReader {
        VarIntReader {
            value: 0,
            missing: 0,
        }
    }

    /// Takes bytes from the front of `input` until one integer is complete,
    /// and moves `input` past the bytes taken.
    ///
    /// Returns the integer, or `None` if `input` ran out first. In that case
    /// `input` is left empty and the next call continues the same integer.
    pub fn feed(&mut self, input: &mut &[u8]) -> Option<u64> {
        let mut bytes = *input;
        if self.missing == 0 {
            let (&first, rest) = bytes.split_first()?;
            bytes = rest;
            self.value = u64::from(first & 0x3f);
            self.missing = (1u8 << (first >> 6)) - 1;
        }
        let take = usize::from(self.missing).min(bytes.len());
        for &byte in &bytes[..take] {
            self.value = (self.value << 8) | u64::from(byte);
        }
        self.missing -= take as u8;
        *input = &bytes[take..];
        (self.missing == 0).then_some(self.value)
    }

    /// Whether the reader is in the middle of an integer.
    pub fn is_partial(&self) -> bool {
        self.missing != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of RFC 9000, appendix A.1.
    const VECTORS: [(&[u8], u64); 5] = [
        (
            &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            151_288_809_941_952_652,
        ),
        (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
        (&[0x7b, 0xbd], 15_293),
        (&[0x25], 37),
        (&[0x40, 0x25], 37),
    ];

    #[test]
    fn decodes_the_rfc_examples() {
        for (bytes, value) in VECTORS {
            assert_eq!(decode(bytes), Some((value, bytes.len())));
            // Bytes after the integer are left alone.
            let mut longer = bytes.to_vec();
            longer.extend_from_slice(&[0xff, 0xff]);
            assert_eq!(decode(&longer), Some((value, bytes.len())));
        }
    }

    #[test]
    fn encodes_the_rfc_examples_in_their_shortest_form() {
        for (bytes, value) in VECTORS {
            let mut out = Vec::new();
            encode(value, &mut out);
            if bytes == [0x40, 0x25] {
                // The two-byte form of 37 is legal but not the shortest.
                assert_eq!(out, [0x25]);
            } else {
                assert_eq!(out, bytes);
            }
            assert_eq!(out.len(), encoded_len(value));
        }
    }

    #[test]
    fn round_trips_at_every_length_boundary() {
        let values = [
            0,
            1,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            MAX - 1,
            MAX,
        ];
        for value in values {
            let mut out = Vec::new();
            encode(value, &mut out);
            assert_eq!(out.len(), encoded_len(value));
            assert_eq!(decode(&out), Some((value, out.len())), "{value}");
        }
    }

    #[test]
    fn a_value_past_the_format_is_written_as_the_maximum() {
        let mut out = Vec::new();
        encode(u64::MAX, &mut out);
        assert_eq!(out, [0xff; 8]);
        assert_eq!(decode(&out), Some((MAX, 8)));
    }

    #[test]
    fn every_truncation_is_reported_as_incomplete() {
        for (bytes, _) in VECTORS {
            for cut in 0..bytes.len() {
                assert_eq!(decode(&bytes[..cut]), None);
            }
        }
    }

    #[test]
    fn the_reader_accepts_any_split() {
        for (bytes, value) in VECTORS {
            for cut in 0..=bytes.len() {
                let mut reader = VarIntReader::new();
                let mut first = &bytes[..cut];
                let mut second = &bytes[cut..];
                let early = reader.feed(&mut first);
                assert!(first.is_empty());
                if cut == bytes.len() {
                    assert_eq!(early, Some(value));
                    assert!(!reader.is_partial());
                    continue;
                }
                assert_eq!(early, None);
                assert_eq!(reader.is_partial(), cut > 0);
                assert_eq!(reader.feed(&mut second), Some(value));
                assert!(second.is_empty() && !reader.is_partial());
            }
        }
    }

    #[test]
    fn the_reader_reads_one_byte_at_a_time_and_then_the_next_integer() {
        let mut stream = Vec::new();
        for (bytes, _) in VECTORS {
            stream.extend_from_slice(bytes);
        }
        let mut reader = VarIntReader::new();
        let mut seen = Vec::new();
        for byte in &stream {
            let mut input = std::slice::from_ref(byte);
            if let Some(value) = reader.feed(&mut input) {
                seen.push(value);
            }
            assert!(input.is_empty());
        }
        assert_eq!(seen, VECTORS.map(|(_, value)| value));
        // Fed whole, it stops after each integer and leaves the rest.
        let mut input = &stream[..];
        assert_eq!(reader.feed(&mut input), Some(VECTORS[0].1));
        assert_eq!(input.len(), stream.len() - 8);
        assert_eq!(reader.feed(&mut input), Some(VECTORS[1].1));
    }

    #[test]
    fn empty_input_changes_nothing() {
        let mut reader = VarIntReader::new();
        let mut input: &[u8] = &[];
        assert_eq!(reader.feed(&mut input), None);
        assert!(!reader.is_partial());
    }
}
