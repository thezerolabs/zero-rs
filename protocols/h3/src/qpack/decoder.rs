//! Decoding field sections (RFC 9204, section 4.5).

use std::fmt;

use bytes::Bytes;

use super::prefix::{decode_int, decode_string};
use super::static_entry;

/// One field line: a name and a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The field name, as it was sent.
    pub name: Bytes,
    /// The field value, as it was sent.
    pub value: Bytes,
}

impl Field {
    /// A field with the given name and value.
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Field {
        Field {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Why a field section, or a piece of one, could not be decoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ends in the middle of the prefix or of a field line.
    Truncated,
    /// An integer is larger than 62 bits, the most an implementation has to
    /// decode, or is padded beyond the length such an integer can need.
    IntegerOverflow,
    /// The section needs the dynamic table, which is empty: its Required
    /// Insert Count is not zero, its Base is negative, or a field line
    /// refers to a dynamic entry.
    DynamicTable,
    /// A field line refers to a static table entry that does not exist.
    StaticIndex,
    /// A Huffman-coded string is not valid.
    Huffman,
    /// The decoded fields are larger than the limit the caller gave.
    TooLarge,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "field section ends early",
            DecodeError::IntegerOverflow => "integer too large",
            DecodeError::DynamicTable => "reference to the dynamic table",
            DecodeError::StaticIndex => "static table index out of range",
            DecodeError::Huffman => "invalid Huffman coding",
            DecodeError::TooLarge => "field section too large",
        })
    }
}

impl std::error::Error for DecodeError {}

/// What each field adds to the size of a field section on top of its name
/// and value (RFC 9114, section 4.2.2).
const FIELD_OVERHEAD: usize = 32;

/// Decodes a whole encoded field section, as carried by one HEADERS frame.
///
/// `max_size` limits the size of the decoded section, counted as RFC 9114
/// counts it for `SETTINGS_MAX_FIELD_SECTION_SIZE`: the length of each name
/// and value plus 32 bytes for each field. Decoding stops with
/// [`DecodeError::TooLarge`] as soon as the limit is passed.
///
/// The dynamic table is empty, so a section that depends on it is an error.
pub fn decode_field_section(input: &[u8], max_size: usize) -> Result<Vec<Field>, DecodeError> {
    // The prefix: the Required Insert Count, then a sign bit and the Delta
    // Base. With an empty table the count can only be zero, and with a count
    // of zero a set sign bit would put the Base below zero.
    let (required_insert_count, taken) = decode_int(input, 8)?;
    if required_insert_count != 0 {
        return Err(DecodeError::DynamicTable);
    }
    let mut rest = &input[taken..];
    let sign = *rest.first().ok_or(DecodeError::Truncated)? & 0x80 != 0;
    let (_delta_base, taken) = decode_int(rest, 7)?;
    if sign {
        return Err(DecodeError::DynamicTable);
    }
    rest = &rest[taken..];

    let mut fields = Vec::new();
    let mut size = 0usize;
    while let Some(&first) = rest.first() {
        // What the name and value of this field may still add.
        let room = max_size
            .checked_sub(size + FIELD_OVERHEAD)
            .ok_or(DecodeError::TooLarge)?;
        let field = if first & 0x80 != 0 {
            // Indexed field line: 1 T index(6+).
            if first & 0x40 == 0 {
                return Err(DecodeError::DynamicTable);
            }
            let (index, taken) = decode_int(rest, 6)?;
            rest = &rest[taken..];
            let (name, value) = static_entry(index).ok_or(DecodeError::StaticIndex)?;
            Field::new(name, value)
        } else if first & 0x40 != 0 {
            // Literal field line with name reference: 0 1 N T index(4+),
            // then the value.
            if first & 0x10 == 0 {
                return Err(DecodeError::DynamicTable);
            }
            let (index, taken) = decode_int(rest, 4)?;
            rest = &rest[taken..];
            let (name, _) = static_entry(index).ok_or(DecodeError::StaticIndex)?;
            let (value, taken) = decode_string(rest, 7, room)?;
            rest = &rest[taken..];
            Field::new(name, value)
        } else if first & 0x20 != 0 {
            // Literal field line with literal name: 0 0 1 N, then the name
            // with a 3-bit length prefix, then the value.
            let (name, taken) = decode_string(rest, 3, room)?;
            rest = &rest[taken..];
            let (value, taken) = decode_string(rest, 7, room)?;
            rest = &rest[taken..];
            Field { name, value }
        } else {
            // 0 0 0 1: indexed field line with post-base index.
            // 0 0 0 0: literal field line with post-base name reference.
            return Err(DecodeError::DynamicTable);
        };
        size += FIELD_OVERHEAD + field.name.len() + field.value.len();
        if size > max_size {
            return Err(DecodeError::TooLarge);
        }
        fields.push(field);
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::super::prefix::{encode_int, encode_string};
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| (b as char).to_digit(16).unwrap() as u8)
            .collect();
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect()
    }

    fn field(name: &'static str, value: &'static str) -> Field {
        Field::new(name, value)
    }

    #[test]
    fn decodes_the_example_of_rfc_9204_appendix_b1() {
        // Stream 0: Required Insert Count 0, Base 0, then a literal field
        // line with a static name reference: ":path: /index.html".
        let wire = hex("0000 510b 2f69 6e64 6578 2e68 746d 6c");
        assert_eq!(
            decode_field_section(&wire, 4096),
            Ok(vec![field(":path", "/index.html")])
        );
    }

    #[test]
    fn rejects_the_later_examples_which_use_the_dynamic_table() {
        // B.2: Required Insert Count 2, two dynamic references.
        assert_eq!(
            decode_field_section(&hex("0381 10 11"), 4096),
            Err(DecodeError::DynamicTable)
        );
        // B.4: Required Insert Count 4, Base 0.
        assert_eq!(
            decode_field_section(&hex("0500 80 c1 81"), 4096),
            Err(DecodeError::DynamicTable)
        );
    }

    #[test]
    fn decodes_every_kind_of_static_and_literal_line() {
        let mut wire = vec![0, 0];
        // Indexed, static: ":method: GET" and one that needs a second byte.
        wire.push(0xc0 | 17);
        encode_int(98, 6, 0xc0, &mut wire);
        // Literal with static name reference, plain and never-indexed.
        encode_int(1, 4, 0x50, &mut wire);
        encode_string(b"/a", 7, 0, &mut wire);
        encode_int(84, 4, 0x70, &mut wire);
        encode_string(b"Bearer abc", 7, 0, &mut wire);
        // Literal with literal name, plain and never-indexed.
        encode_string(b"x-custom", 3, 0x20, &mut wire);
        encode_string(b"1", 7, 0, &mut wire);
        encode_string(b"x-secret", 3, 0x30, &mut wire);
        encode_string(b"", 7, 0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Ok(vec![
                field(":method", "GET"),
                field("x-frame-options", "sameorigin"),
                field(":path", "/a"),
                field("authorization", "Bearer abc"),
                field("x-custom", "1"),
                field("x-secret", ""),
            ])
        );
        // Every truncation is an error or a shorter list of whole fields.
        for cut in 0..wire.len() {
            match decode_field_section(&wire[..cut], 4096) {
                Ok(fields) => assert!(fields.len() < 6, "cut at {cut}"),
                Err(e) => assert_eq!(e, DecodeError::Truncated, "cut at {cut}"),
            }
        }
    }

    #[test]
    fn an_empty_section_has_no_fields_but_needs_its_prefix() {
        assert_eq!(decode_field_section(&[0, 0], 0), Ok(vec![]));
        assert_eq!(decode_field_section(&[], 64), Err(DecodeError::Truncated));
        assert_eq!(decode_field_section(&[0], 64), Err(DecodeError::Truncated));
    }

    #[test]
    fn a_base_is_accepted_only_if_it_is_not_negative() {
        // Sign 0 with a Delta Base is a Base at or above the insert count.
        assert_eq!(
            decode_field_section(&[0x00, 0x05, 0xc0 | 25], 64),
            Ok(vec![field(":status", "200")])
        );
        // Sign 1 puts the Base below a Required Insert Count of zero.
        assert_eq!(
            decode_field_section(&[0x00, 0x80, 0xc0 | 25], 64),
            Err(DecodeError::DynamicTable)
        );
        assert_eq!(
            decode_field_section(&[0x00, 0x85], 64),
            Err(DecodeError::DynamicTable)
        );
    }

    #[test]
    fn any_reference_to_the_dynamic_table_is_an_error() {
        let lines: [&[u8]; 5] = [
            // Indexed, dynamic.
            &[0x80],
            // Indexed, post-base.
            &[0x10],
            // Literal with dynamic name reference.
            &[0x40, 0x01, b'v'],
            // Literal with post-base name reference.
            &[0x00, 0x01, b'v'],
            &[0x08, 0x01, b'v'],
        ];
        for line in lines {
            let mut wire = vec![0, 0];
            wire.extend_from_slice(line);
            assert_eq!(
                decode_field_section(&wire, 4096),
                Err(DecodeError::DynamicTable),
                "{line:02x?}"
            );
        }
        // A non-zero Required Insert Count, however it is spelled.
        assert_eq!(
            decode_field_section(&[0x01, 0x00], 4096),
            Err(DecodeError::DynamicTable)
        );
        assert_eq!(
            decode_field_section(&[0xff, 0x00, 0x00], 4096),
            Err(DecodeError::DynamicTable)
        );
    }

    #[test]
    fn a_static_index_past_the_table_is_an_error() {
        let mut wire = vec![0, 0];
        encode_int(99, 6, 0xc0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::StaticIndex)
        );
        let mut wire = vec![0, 0];
        encode_int(99, 4, 0x50, &mut wire);
        encode_string(b"v", 7, 0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::StaticIndex)
        );
        let mut wire = vec![0, 0];
        encode_int(1 << 40, 6, 0xc0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::StaticIndex)
        );
    }

    #[test]
    fn integers_too_large_to_decode_are_overflows() {
        // In the Required Insert Count.
        let mut wire = Vec::new();
        encode_int(u64::MAX, 8, 0, &mut wire);
        wire.push(0);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::IntegerOverflow)
        );
        // In the Delta Base.
        let mut wire = vec![0];
        encode_int(u64::MAX, 7, 0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::IntegerOverflow)
        );
        // In an index and in a string length.
        let mut wire = vec![0, 0];
        encode_int(u64::MAX, 6, 0xc0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::IntegerOverflow)
        );
        let mut wire = vec![0, 0, 0x51];
        encode_int(u64::MAX, 7, 0, &mut wire);
        assert_eq!(
            decode_field_section(&wire, 4096),
            Err(DecodeError::IntegerOverflow)
        );
    }

    #[test]
    fn bad_huffman_coding_is_an_error() {
        // ":path" with a Huffman value that is nothing but padding.
        let wire = [0x00, 0x00, 0x51, 0x82, 0xff, 0xff];
        assert_eq!(decode_field_section(&wire, 4096), Err(DecodeError::Huffman));
    }

    #[test]
    fn the_size_limit_counts_names_values_and_32_bytes_a_field() {
        // ":status: 200" counts 7 + 3 + 32 = 42.
        let one = [0x00, 0x00, 0xc0 | 25];
        assert!(decode_field_section(&one, 42).is_ok());
        assert_eq!(decode_field_section(&one, 41), Err(DecodeError::TooLarge));
        // Many small lines add up.
        let mut many = vec![0, 0];
        many.extend(std::iter::repeat_n(0xc0 | 25, 100));
        assert!(decode_field_section(&many, 4200).is_ok());
        assert_eq!(
            decode_field_section(&many, 4199),
            Err(DecodeError::TooLarge)
        );
        // A long literal is refused before it is copied.
        let mut long = vec![0, 0];
        encode_string(b"x-long", 3, 0x20, &mut long);
        encode_string(&[0x01; 1000], 7, 0, &mut long);
        assert!(decode_field_section(&long, 1038).is_ok());
        assert_eq!(
            decode_field_section(&long, 1037),
            Err(DecodeError::TooLarge)
        );
    }

    #[test]
    fn pseudo_random_input_never_panics() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..20_000 {
            let len = (next() % 48) as usize;
            let mut input: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // Half of the inputs get a valid prefix so that field lines are
            // reached.
            if round % 2 == 0 && input.len() >= 2 {
                input[0] = 0;
                input[1] = 0;
            }
            if let Ok(fields) = decode_field_section(&input, 256) {
                let size: usize = fields
                    .iter()
                    .map(|f| f.name.len() + f.value.len() + 32)
                    .sum();
                assert!(size <= 256);
            }
        }
    }
}
