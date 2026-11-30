//! The HPACK encoder.

use super::DEFAULT_TABLE_SIZE;
use super::primitive::{encode_integer, encode_string};
use super::table::{StaticMatch, static_match};

/// Header fields whose values are secrets. They are sent as "never indexed"
/// literals, which tells every hop on the way not to put them in a
/// compression table (RFC 7541 section 7.1.3).
const SENSITIVE: [&[u8]; 4] = [
    b"authorization",
    b"cookie",
    b"proxy-authorization",
    b"set-cookie",
];

/// Encodes the header blocks of one direction of a connection.
///
/// A field found whole in the static table is sent as its index, a field
/// whose name is there as a literal that refers to the name, and anything
/// else as a literal. Strings are Huffman coded when that is shorter. The
/// dynamic table is never added to, so the only state is the table size the
/// peer has been told about.
#[derive(Debug)]
pub struct Encoder {
    /// The dynamic table size the peer's decoder is working to.
    table_size: usize,
    /// `table_size` was lowered and the peer has not been told yet.
    update_pending: bool,
}

impl Default for Encoder {
    fn default() -> Encoder {
        Encoder::new()
    }
}

impl Encoder {
    /// An encoder for a new connection.
    pub fn new() -> Encoder {
        Encoder {
            table_size: DEFAULT_TABLE_SIZE,
            update_pending: false,
        }
    }

    /// Takes note of the largest dynamic table the peer allows: its
    /// SETTINGS_HEADER_TABLE_SIZE.
    ///
    /// If that is less than the size in use, the next block begins with a
    /// dynamic table size update, as RFC 7541 section 4.2 requires. A larger
    /// limit is not taken up, since the table is not used.
    pub fn set_max_table_size(&mut self, max_table_size: usize) {
        if max_table_size < self.table_size {
            self.table_size = max_table_size;
            self.update_pending = true;
        }
    }

    /// Appends one header block holding `fields`, each a name and a value,
    /// to `out`.
    ///
    /// Names are sent as given. HTTP/2 wants them in lowercase, and making
    /// them so is the caller's business.
    pub fn encode<'a, I>(&mut self, fields: I, out: &mut Vec<u8>)
    where
        I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
    {
        if self.update_pending {
            self.update_pending = false;
            encode_integer(self.table_size, 5, 0x20, out);
        }
        for (name, value) in fields {
            encode_field(name, value, out);
        }
    }
}

/// Appends one field in the cheapest representation that needs no dynamic
/// table.
fn encode_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    // Without indexing has the pattern 0000, never indexed 0001. Both leave
    // four bits for the index of the name.
    let pattern = if SENSITIVE.contains(&name) {
        0x10
    } else {
        0x00
    };
    match static_match(name, value) {
        StaticMatch::Field(index) if pattern == 0x00 => {
            encode_integer(index, 7, 0x80, out);
            return;
        }
        StaticMatch::Field(index) | StaticMatch::Name(index) => {
            encode_integer(index, 4, pattern, out);
        }
        StaticMatch::None => {
            out.push(pattern);
            encode_string(name, out);
        }
    }
    encode_string(value, out);
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use zr_base::Rng;

    use super::super::Decoder;
    use super::super::examples::SERIES;
    use super::*;

    fn encode(encoder: &mut Encoder, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        encoder.encode(
            fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut out,
        );
        out
    }

    fn decode(decoder: &mut Decoder, block: &[u8]) -> Vec<(Bytes, Bytes)> {
        let mut fields = Vec::new();
        decoder.decode(block, &mut fields).unwrap();
        fields
    }

    #[test]
    fn a_field_in_the_static_table_is_one_octet() {
        let mut encoder = Encoder::new();
        // C.2.4 of the RFC.
        assert_eq!(encode(&mut encoder, &[(":method", "GET")]), [0x82]);
        assert_eq!(encode(&mut encoder, &[(":status", "200")]), [0x88]);
        assert_eq!(encode(&mut encoder, &[(":status", "500")]), [0x8e]);
        assert_eq!(
            encode(&mut encoder, &[("accept-encoding", "gzip, deflate")]),
            [0x90]
        );
        assert_eq!(encode(&mut encoder, &[("www-authenticate", "")]), [0xbd]);
    }

    #[test]
    fn a_name_in_the_static_table_is_referred_to() {
        let mut encoder = Encoder::new();
        // C.2.2 of the RFC has this field with the value left as it is; here
        // the value is Huffman coded, which is shorter.
        let block = encode(&mut encoder, &[(":path", "/sample/path")]);
        assert_eq!(block[0], 0x04);
        assert_eq!(block[1] & 0x80, 0x80);
        // An index that does not fit the four-bit prefix.
        let block = encode(&mut encoder, &[("content-type", "a")]);
        assert_eq!(block, [0x0f, 0x10, 0x01, b'a']);
        // The first of several entries with the name is used.
        let block = encode(&mut encoder, &[(":status", "201")]);
        assert_eq!(block[0], 0x08);
    }

    #[test]
    fn other_fields_are_literals_with_a_literal_name() {
        let mut encoder = Encoder::new();
        let block = encode(&mut encoder, &[("x", "y")]);
        assert_eq!(block, [0x00, 0x01, b'x', 0x01, b'y']);
        // The Huffman coded value of C.4.1.
        let block = encode(&mut encoder, &[(":authority", "www.example.com")]);
        assert_eq!(block[..2], [0x01, 0x8c]);
        assert_eq!(block.len(), 2 + 12);
    }

    #[test]
    fn sensitive_fields_are_never_indexed() {
        let mut encoder = Encoder::new();
        let block = encode(&mut encoder, &[("set-cookie", "k=v")]);
        assert_eq!(block[..2], [0x1f, 0x28], "name index 55, never indexed");
        let block = encode(&mut encoder, &[("authorization", "x")]);
        assert_eq!(block, [0x1f, 0x08, 0x01, b'x']);
        let block = encode(&mut encoder, &[("proxy-authorization", "x")]);
        assert_eq!(block, [0x1f, 0x22, 0x01, b'x']);
        let block = encode(&mut encoder, &[("cookie", "x")]);
        assert_eq!(block, [0x1f, 0x11, 0x01, b'x']);
        // Even when the static table has the whole field.
        let block = encode(&mut encoder, &[("cookie", "")]);
        assert_eq!(block, [0x1f, 0x11, 0x00]);
        // Nothing an encoder here produces ever enters a dynamic table.
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX);
        let block = encode(&mut encoder, &[("set-cookie", "k=v"), ("x-custom", "1")]);
        assert_eq!(decode(&mut decoder, &block).len(), 2);
        assert_eq!(decoder.table_size(), 0);
    }

    #[test]
    fn the_examples_of_the_rfc_round_trip() {
        for series in &SERIES {
            let mut encoder = Encoder::new();
            let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX);
            for example in series.blocks {
                let block = encode(&mut encoder, example.fields);
                let fields = decode(&mut decoder, &block);
                let fields: Vec<(&str, &str)> = fields
                    .iter()
                    .map(|(n, v)| {
                        (
                            std::str::from_utf8(n).unwrap(),
                            std::str::from_utf8(v).unwrap(),
                        )
                    })
                    .collect();
                assert_eq!(fields, example.fields, "{}", example.section);
            }
        }
    }

    #[test]
    fn random_fields_round_trip() {
        let mut rng = Rng::new(0x726f_756e);
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX);
        let known: [&[u8]; 6] = [
            b":status",
            b"content-type",
            b"set-cookie",
            b"x-trace",
            b"",
            b":method",
        ];
        for _ in 0..2_000 {
            let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for _ in 0..rng.below(8) {
                let name = if rng.chance(1, 2) {
                    known[rng.below(known.len() as u64) as usize].to_vec()
                } else {
                    let mut name = vec![0u8; rng.below(40) as usize];
                    rng.fill(&mut name);
                    name
                };
                let mut value = vec![0u8; rng.below(300) as usize];
                rng.fill(&mut value);
                if rng.chance(1, 2) {
                    // Text, which Huffman coding shortens.
                    for octet in &mut value {
                        *octet = b'a' + *octet % 26;
                    }
                }
                fields.push((name, value));
            }
            let mut block = Vec::new();
            encoder.encode(fields.iter().map(|(n, v)| (&n[..], &v[..])), &mut block);
            let decoded = decode(&mut decoder, &block);
            assert_eq!(decoded.len(), fields.len());
            for ((name, value), (n, v)) in fields.iter().zip(&decoded) {
                assert_eq!((&name[..], &value[..]), (&n[..], &v[..]));
            }
        }
    }

    #[test]
    fn a_lower_table_size_is_announced_once_at_the_start_of_the_next_block() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX);
        assert_eq!(encode(&mut encoder, &[(":status", "200")]), [0x88]);

        encoder.set_max_table_size(0);
        decoder.set_max_table_size(0);
        let block = encode(&mut encoder, &[(":status", "200")]);
        assert_eq!(block, [0x20, 0x88]);
        assert_eq!(decode(&mut decoder, &block).len(), 1);
        assert_eq!(decoder.max_table_size(), 0);

        let block = encode(&mut encoder, &[(":status", "200")]);
        assert_eq!(block, [0x88], "announced once");
        assert_eq!(decode(&mut decoder, &block).len(), 1);
    }

    #[test]
    fn a_higher_table_size_is_not_announced() {
        let mut encoder = Encoder::new();
        encoder.set_max_table_size(65_536);
        assert_eq!(encode(&mut encoder, &[(":status", "200")]), [0x88]);
        encoder.set_max_table_size(DEFAULT_TABLE_SIZE);
        assert_eq!(encode(&mut encoder, &[(":status", "200")]), [0x88]);
    }

    #[test]
    fn of_several_changes_between_blocks_the_smallest_is_announced() {
        // Lowered twice: one update, with the lower value.
        let mut encoder = Encoder::new();
        encoder.set_max_table_size(100);
        encoder.set_max_table_size(50);
        assert_eq!(
            encode(&mut encoder, &[(":status", "200")]),
            [0x3f, 0x13, 0x88]
        );

        // Lowered, then raised again: the low value is announced and kept,
        // which the peer accepts because it is within the new limit.
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX);
        encoder.set_max_table_size(0);
        decoder.set_max_table_size(0);
        encoder.set_max_table_size(DEFAULT_TABLE_SIZE);
        decoder.set_max_table_size(DEFAULT_TABLE_SIZE);
        let block = encode(&mut encoder, &[(":status", "200")]);
        assert_eq!(block, [0x20, 0x88]);
        assert_eq!(decode(&mut decoder, &block).len(), 1);
        assert_eq!(encode(&mut encoder, &[(":status", "200")]), [0x88]);

        // An update is sent even in a block without fields.
        let mut encoder = Encoder::new();
        encoder.set_max_table_size(10);
        assert_eq!(encode(&mut encoder, &[]), [0x2a]);
    }
}
