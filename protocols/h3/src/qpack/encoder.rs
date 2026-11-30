//! Encoding field sections (RFC 9204, section 4.5) without a dynamic table.

use super::prefix::{encode_int, encode_string};
use super::static_table::{BY_NAME, ENTRIES};

/// Whether a field's value should be kept out of every compression table on
/// the way, because guessing it would be worth an attacker's while
/// (RFC 9204, section 7.1).
fn is_sensitive(name: &[u8]) -> bool {
    matches!(
        name,
        b"authorization" | b"cookie" | b"proxy-authorization" | b"set-cookie"
    )
}

/// Appends the prefix of an encoded field section to `out`: a Required
/// Insert Count of zero and a Base of zero. Field lines follow it.
pub fn encode_prefix(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0]);
}

/// Appends one field line to `out`, in the shortest form the static table
/// allows:
///
/// * a field that is in the static table, name and value, as an index;
/// * a field whose name is in the static table as a literal value with a
///   name reference;
/// * anything else as a literal name and a literal value.
///
/// Literal strings are Huffman-coded when that is shorter. Credentials and
/// cookies are always sent as literals marked never to be indexed.
///
/// The name is written as given: it must already be lowercase.
pub fn encode_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    let sensitive = is_sensitive(name);
    let first = BY_NAME.partition_point(|(entry, _)| entry.as_bytes() < name);
    let mut name_index = None;
    for &(entry, index) in &BY_NAME[first..] {
        if entry.as_bytes() != name {
            break;
        }
        name_index.get_or_insert(index);
        if !sensitive && ENTRIES[usize::from(index)].1.as_bytes() == value {
            // Indexed field line: 1 T index(6+), with T set for the static
            // table.
            encode_int(u64::from(index), 6, 0xc0, out);
            return;
        }
    }
    match name_index {
        // Literal field line with name reference: 0 1 N T index(4+).
        Some(index) => {
            let never_indexed = if sensitive { 0x20 } else { 0 };
            encode_int(u64::from(index), 4, 0x50 | never_indexed, out);
        }
        // Literal field line with literal name: 0 0 1 N H length(3+).
        None => {
            let never_indexed = if sensitive { 0x10 } else { 0 };
            encode_string(name, 3, 0x20 | never_indexed, out);
        }
    }
    encode_string(value, 7, 0, out);
}

/// Appends a whole encoded field section to `out`: the prefix and one field
/// line for each name and value, in order.
pub fn encode_field_section<'a, I>(fields: I, out: &mut Vec<u8>)
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    encode_prefix(out);
    for (name, value) in fields {
        encode_field(name, value, out);
    }
}

#[cfg(test)]
mod tests {
    use super::super::decoder::{Field, decode_field_section};
    use super::*;

    fn line(name: &str, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_field(name.as_bytes(), value.as_bytes(), &mut out);
        out
    }

    #[test]
    fn an_exact_static_match_is_one_index() {
        assert_eq!(line(":status", "200"), [0xc0 | 25]);
        assert_eq!(line(":method", "GET"), [0xc0 | 17]);
        assert_eq!(line(":path", "/"), [0xc0 | 1]);
        assert_eq!(line("accept-encoding", "gzip, deflate, br"), [0xc0 | 31]);
        // An index that does not fit the 6-bit prefix.
        assert_eq!(line("x-frame-options", "sameorigin"), [0xff, 98 - 63]);
        // The empty value of an entry that has none.
        assert_eq!(line("accept-language", ""), [0xff, 72 - 63]);
    }

    #[test]
    fn a_static_name_is_referred_to_by_its_lowest_index() {
        // ":status" first appears at 24. Digits have five-bit codes, so the
        // three of them are Huffman-coded into two bytes.
        assert_eq!(line(":status", "201"), [0x5f, 24 - 15, 0x82, 0x10, 0x03]);
        // "content-length" is entry 4.
        assert_eq!(line("content-length", "7"), [0x54, 0x01, b'7']);
        // ":path" is entry 1; the value is Huffman-coded because that is
        // shorter. This is the field of RFC 9204, appendix B.1.
        let wire = line(":path", "/index.html");
        assert_eq!(wire[..2], [0x51, 0x88]);
        assert_eq!(wire.len(), 10);
    }

    #[test]
    fn an_unknown_name_is_a_literal() {
        // Too short for Huffman coding to help.
        assert_eq!(line("x", "1"), [0x21, b'x', 0x01, b'1']);
        let wire = line("custom-key", "custom-value");
        // 0 0 1 N=0 H=1, then a name of 8 Huffman bytes with a 3-bit prefix.
        assert_eq!(wire[..2], [0x2f, 0x01]);
        let mut section = vec![0, 0];
        section.extend_from_slice(&wire);
        assert_eq!(
            decode_field_section(&section, 4096),
            Ok(vec![Field::new("custom-key", "custom-value")])
        );
    }

    #[test]
    fn sensitive_fields_are_literals_marked_never_indexed() {
        // "set-cookie" is entry 14: 0 1 N=1 T=1 with a 4-bit index.
        let wire = line("set-cookie", "a=b");
        assert_eq!(wire[0], 0x70 | 14);
        // "authorization" is entry 84, past the prefix.
        let wire = line("authorization", "Basic eA==");
        assert_eq!(wire[..2], [0x7f, 84 - 15]);
        // An exact match in the static table is still sent as a literal.
        assert_eq!(line("cookie", ""), [0x70 | 5, 0x00]);
        // Not in the static table: 0 0 1 N=1 with a literal name.
        let wire = line("proxy-authorization", "Basic eA==");
        assert_eq!(wire[0] & 0xf0, 0x30);
        // Other fields are not marked.
        assert_eq!(line("content-type", "x")[0] & 0x20, 0);
        assert_eq!(line("x-other", "x")[0] & 0x10, 0);
    }

    #[test]
    fn a_section_starts_with_two_zero_bytes_and_round_trips() {
        let fields: Vec<(&[u8], &[u8])> = vec![
            (b":status", b"200"),
            (b"content-type", b"application/json"),
            (b"content-type", b"application/zero+json"),
            (b"content-length", b"1234"),
            (b"set-cookie", b"session=0123456789abcdef; Secure; HttpOnly"),
            (b"x-request-id", b"7f3a-22"),
            (b"x-empty", b""),
            (b"x-binary", &[0x80, 0xff, 0x09, 0x20]),
            (b"etag", b"\"abc\""),
        ];
        let mut wire = Vec::new();
        encode_field_section(fields.iter().copied(), &mut wire);
        assert_eq!(wire[..2], [0, 0]);
        let decoded = decode_field_section(&wire, 4096).unwrap();
        assert_eq!(decoded.len(), fields.len());
        for (field, (name, value)) in decoded.iter().zip(&fields) {
            assert_eq!((&field.name[..], &field.value[..]), (*name, *value));
        }
        // An empty section is just the prefix.
        let mut wire = Vec::new();
        encode_field_section([], &mut wire);
        assert_eq!(wire, [0, 0]);
    }

    #[test]
    fn every_static_entry_round_trips_as_itself() {
        for (index, &(name, value)) in ENTRIES
            .iter()
            .enumerate()
            .take(super::super::STATIC_TABLE_LEN)
        {
            let mut wire = vec![0, 0];
            encode_field(name.as_bytes(), value.as_bytes(), &mut wire);
            assert_eq!(
                decode_field_section(&wire, 4096),
                Ok(vec![Field::new(name, value)]),
                "entry {index}"
            );
            if !is_sensitive(name.as_bytes()) {
                assert!(wire.len() <= 4, "entry {index} is sent as an index");
            }
        }
    }

    #[test]
    fn pseudo_random_fields_round_trip() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2_000 {
            let name: Vec<u8> = (0..next() % 24)
                .map(|_| b"abcdefghijklmnopqrstuvwxyz-0123456789"[(next() % 37) as usize])
                .collect();
            let value: Vec<u8> = (0..next() % 80).map(|_| next() as u8).collect();
            let mut wire = Vec::new();
            encode_field_section([(&name[..], &value[..])], &mut wire);
            let decoded = decode_field_section(&wire, 4096).unwrap();
            assert_eq!(decoded, [Field::new(name, value)]);
        }
    }
}
