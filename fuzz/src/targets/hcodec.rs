//! `fuzz_hcodec`: the header compression of HTTP/2 and HTTP/3, HPACK and
//! QPACK, and the Huffman code they share.
//!
//! The first byte picks what the rest goes to.
//!
//! - Huffman decoding: what decodes is no longer than 8/5 of the bytes it
//!   came from, and encodes back to exactly those bytes, since the code is a
//!   prefix code and the only padding allowed is the one the encoder writes.
//! - Huffman encoding: anything encodes to the length `encoded_len` gives
//!   and decodes back to itself.
//! - HPACK: header blocks go through one decoder in turn, as on one
//!   connection, between changes to its limits. The dynamic table stays
//!   within its limits, a block that decodes stays within the list limit,
//!   and the fields of a block encode to a block that a new decoder reads as
//!   the same fields. A fatal error would end the connection, so a new
//!   decoder takes the next block.
//! - HPACK integers and strings: what decodes encodes to something that
//!   decodes to the same, and an integer the decoder accepts round-trips.
//! - QPACK: a field section that decodes stays within its limit and encodes
//!   back to the same fields, and so does a list of fields read from the
//!   input.
//! - QPACK integers and streams: an integer that decodes encodes to no more
//!   bytes and decodes to the same, and the encoder and decoder streams
//!   answer the same however their bytes are split.
//!
//! Every run counts its allocations and holds them to a bound that grows
//! with the input (D462).

use bytes::Bytes;
use zr_h2::hpack::{self, Decoder, Encoder};
use zr_h3::qpack::{self, DecoderStream, EncoderStream, Field};

use crate::input::{Input, Script, hex, split};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 4,
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 7 {
            0 => huffman_decode(input.rest()),
            1 => huffman_encode(input.rest()),
            2 => hpack_blocks(&mut input),
            3 => hpack_primitives(&mut input),
            4 => qpack_section(&mut input),
            5 => qpack_fields(&mut input),
            _ => qpack_streams(&mut input),
        }
    });
    ALLOCATIONS.check("hcodec allocations", allocations, data.len() as u64);
}

fn huffman_decode(coded: &[u8]) {
    let mut decoded = Vec::new();
    if zr_hcodec::decode(coded, &mut decoded).is_err() {
        return;
    }
    // The shortest code is five bits long.
    assert!(
        decoded.len() * 5 <= coded.len() * 8,
        "{} bytes decoded from {}",
        decoded.len(),
        coded.len()
    );
    let mut again = Vec::new();
    zr_hcodec::encode(&decoded, &mut again);
    assert_eq!(again.len(), zr_hcodec::encoded_len(&decoded));
    assert_eq!(again, coded, "what decodes encodes back to the same bytes");
}

fn huffman_encode(plain: &[u8]) {
    let mut coded = Vec::new();
    zr_hcodec::encode(plain, &mut coded);
    assert_eq!(coded.len(), zr_hcodec::encoded_len(plain));
    let mut decoded = Vec::new();
    zr_hcodec::decode(&coded, &mut decoded).expect("what was encoded decodes");
    assert_eq!(decoded, plain);
}

/// The size of a header list, as `SETTINGS_MAX_HEADER_LIST_SIZE` counts it.
fn list_size(fields: &[(Bytes, Bytes)]) -> usize {
    fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + hpack::FIELD_OVERHEAD)
        .sum()
}

fn hpack_blocks(input: &mut Input<'_>) {
    let mut table_limit = usize::from(input.u16() % 8193);
    let mut list_limit = usize::from(input.u16()) * 4;
    let mut decoder = Decoder::new(table_limit, list_limit);
    let mut fields = Vec::new();
    while !input.is_empty() {
        match input.byte() % 8 {
            0 => {
                table_limit = usize::from(input.u16() % 8193);
                decoder.set_max_table_size(table_limit);
            }
            1 => {
                list_limit = usize::from(input.u16()) * 4;
                decoder.set_max_list_size(list_limit);
            }
            _ => {
                let block = input.piece();
                fields.clear();
                let result = decoder.decode(block, &mut fields);
                assert!(decoder.table_size() <= decoder.max_table_size());
                assert!(decoder.max_table_size() <= table_limit);
                assert!(
                    list_size(&fields) <= list_limit,
                    "a list of {} given for a limit of {list_limit}",
                    list_size(&fields)
                );
                match result {
                    Ok(()) => hpack_reencode(&fields),
                    Err(error) if error.is_fatal() => {
                        decoder = Decoder::new(table_limit, list_limit);
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

/// Encodes the fields of a block again, and checks that a new decoder reads
/// the same fields from that.
fn hpack_reencode(fields: &[(Bytes, Bytes)]) {
    let mut block = Vec::new();
    Encoder::new().encode(
        fields.iter().map(|(name, value)| (&name[..], &value[..])),
        &mut block,
    );
    let mut again = Vec::new();
    Decoder::new(hpack::DEFAULT_TABLE_SIZE, usize::MAX)
        .decode(&block, &mut again)
        .expect("what the encoder writes decodes");
    assert_eq!(again, fields);
}

fn hpack_primitives(input: &mut Input<'_>) {
    let prefix = input.byte() % 8 + 1;
    let pattern = input.byte();
    let value = input.u32() as usize;
    let mut coded = Vec::new();
    hpack::encode_integer(value, prefix, pattern, &mut coded);
    let mut pos = 0;
    assert_eq!(hpack::decode_integer(&coded, &mut pos, prefix), Ok(value));
    assert_eq!(pos, coded.len());

    let rest = input.rest();
    let mut pos = 0;
    if let Ok(value) = hpack::decode_integer(rest, &mut pos, prefix) {
        assert!(pos <= rest.len());
        let mut again = Vec::new();
        hpack::encode_integer(value, prefix, 0, &mut again);
        assert!(again.len() <= pos, "the encoder writes the shortest form");
        let mut at = 0;
        assert_eq!(hpack::decode_integer(&again, &mut at, prefix), Ok(value));
    }
    let mut pos = 0;
    let mut scratch = Vec::new();
    if let Ok(string) = hpack::decode_string(rest, &mut pos, &mut scratch) {
        assert!(pos <= rest.len());
        let mut again = Vec::new();
        hpack::encode_string(&string, &mut again);
        let mut at = 0;
        assert_eq!(
            hpack::decode_string(&again, &mut at, &mut scratch),
            Ok(string)
        );
        assert_eq!(at, again.len());
    }
}

/// The size of a field section, as `SETTINGS_MAX_FIELD_SECTION_SIZE` counts
/// it.
fn section_size(fields: &[Field]) -> usize {
    fields
        .iter()
        .map(|field| field.name.len() + field.value.len() + 32)
        .sum()
}

fn qpack_section(input: &mut Input<'_>) {
    let limit = usize::from(input.u16()) * 4;
    let section = input.rest();
    let Ok(fields) = qpack::decode_field_section(section, limit) else {
        return;
    };
    assert!(section_size(&fields) <= limit);
    qpack_reencode(&fields);
}

fn qpack_fields(input: &mut Input<'_>) {
    let count = input.byte() % 32;
    let fields: Vec<Field> = (0..count)
        .map(|_| {
            let name = Bytes::copy_from_slice(input.piece());
            Field::new(name, Bytes::copy_from_slice(input.piece()))
        })
        .collect();
    qpack_reencode(&fields);
}

/// Encodes fields as a section, and checks that it decodes to the same.
fn qpack_reencode(fields: &[Field]) {
    let mut section = Vec::new();
    qpack::encode_field_section(
        fields
            .iter()
            .map(|field| (&field.name[..], &field.value[..])),
        &mut section,
    );
    let again =
        qpack::decode_field_section(&section, usize::MAX).expect("what the encoder writes decodes");
    assert_eq!(again, fields);
}

fn qpack_streams(input: &mut Input<'_>) {
    let prefix = input.byte() % 8 + 1;
    let pattern = input.u64();
    let value = input.u64() & qpack::MAX_INT;
    let bytes = input.rest();

    let mut coded = Vec::new();
    qpack::encode_int(value, prefix, 0, &mut coded);
    assert_eq!(qpack::decode_int(&coded, prefix), Ok((value, coded.len())));
    if let Ok((value, taken)) = qpack::decode_int(bytes, prefix) {
        assert!(taken <= bytes.len());
        let mut again = Vec::new();
        qpack::encode_int(value, prefix, 0, &mut again);
        assert!(again.len() <= taken, "the encoder writes the shortest form");
        assert_eq!(qpack::decode_int(&again, prefix), Ok((value, again.len())));
    }

    let pieces = split(bytes, pattern);
    let whole = EncoderStream::new().feed(bytes).is_ok();
    let mut stream = EncoderStream::new();
    let split = pieces.iter().all(|piece| stream.feed(piece).is_ok());
    assert_eq!(whole, split, "the encoder stream, whole and in pieces");
    let whole = DecoderStream::new().feed(bytes).is_ok();
    let mut stream = DecoderStream::new();
    let split = pieces.iter().all(|piece| stream.feed(piece).is_ok());
    assert_eq!(whole, split, "the decoder stream, whole and in pieces");
}

/// The blocks of the examples of RFC 7541, appendix C, which the HPACK tests
/// decode: each list is one connection, with its dynamic table size.
pub(crate) const HPACK_EXAMPLES: &[(u16, &[&str])] = &[
    (
        4096,
        &[
            "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572",
            "040c 2f73 616d 706c 652f 7061 7468",
            "1008 7061 7373 776f 7264 0673 6563 7265 74",
            "82",
        ],
    ),
    (
        4096,
        &[
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ],
    ),
    (
        4096,
        &[
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ],
    ),
    (
        256,
        &[
            "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 \
             3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 \
             7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "4803 3330 37c1 c0bf",
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 \
             3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a \
             584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 \
             3630 303b 2076 6572 7369 6f6e 3d31",
        ],
    ),
    (
        256,
        &[
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 \
             66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
            "4883 640e ffc1 c0bf",
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a \
             839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 \
             72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        ],
    ),
];

/// A request's fields, as the HTTP/2 and HTTP/3 tests send them.
pub(crate) const REQUEST: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":path", b"/v1/orders?limit=10"),
    (b":authority", b"example.com"),
    (b"content-type", b"application/json"),
    (b"authorization", b"Bearer abc.def"),
    (b"x-custom", b"\x00\xff value"),
];

/// The inputs the corpus starts from: the RFC examples the crates' tests
/// decode, and what their encoders write for a request.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for coded in [
        "f1e3 c2e5 f23a 6ba0 ab90 f4ff",
        "a8eb 1064 9cbf",
        "25a8 49e9 5bb8 e8b4 bf",
        "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
    ] {
        seeds.push(Script::new().byte(0).raw(&hex(coded)).build());
    }
    let every_byte: Vec<u8> = (0..=255).collect();
    for plain in [
        &b"www.example.com"[..],
        b"Mon, 21 Oct 2013 20:13:21 GMT",
        &every_byte[..],
    ] {
        seeds.push(Script::new().byte(1).raw(plain).build());
    }
    for (table, blocks) in HPACK_EXAMPLES {
        let mut script = Script::new();
        script.byte(2).u16(*table).u16(1024);
        for block in *blocks {
            script.byte(2).piece(&hex(block));
        }
        seeds.push(script.build());
    }
    // Our encoder's block, then a lowered table size and the size update the
    // peer must then send.
    let mut block = Vec::new();
    Encoder::new().encode(REQUEST.iter().copied(), &mut block);
    seeds.push(
        Script::new()
            .byte(2)
            .u16(4096)
            .u16(1024)
            .byte(2)
            .piece(&block)
            .byte(0)
            .u16(0)
            .byte(2)
            .piece(&hex("20 82"))
            .byte(2)
            .piece(&hex("82"))
            .build(),
    );
    // The integer examples of RFC 7541, C.1, and a string from C.2.1.
    for (prefix, value, coded) in [(5u8, 10u32, "0a"), (5, 1337, "1f9a 0a"), (8, 42, "2a")] {
        seeds.push(
            Script::new()
                .byte(3)
                .byte(prefix - 1)
                .byte(0)
                .u32(value)
                .raw(&hex(coded))
                .build(),
        );
    }
    seeds.push(
        Script::new()
            .byte(3)
            .byte(6)
            .byte(0x80)
            .u32(u32::MAX)
            .raw(&hex("0a63 7573 746f 6d2d 6b65 79"))
            .build(),
    );
    let mut section = Vec::new();
    qpack::encode_field_section(REQUEST.iter().copied(), &mut section);
    seeds.push(Script::new().byte(4).u16(1024).raw(&section).build());
    // RFC 9204, B.1: a literal with a reference to the static table.
    seeds.push(
        Script::new()
            .byte(4)
            .u16(1024)
            .raw(&hex("0000 510b 2f69 6e64 6578 2e68 746d 6c"))
            .build(),
    );
    let mut fields = Script::new();
    fields.byte(5).byte(REQUEST.len() as u8);
    for (name, value) in REQUEST {
        fields.piece(name).piece(value);
    }
    seeds.push(fields.build());
    for (prefix, stream) in [(6u8, "20 41 7f01"), (8, "20 20"), (7, "40 7f80 01")] {
        seeds.push(
            Script::new()
                .byte(6)
                .byte(prefix - 1)
                .u64(0x0102_0300_0401_0203)
                .u64(1337)
                .raw(&hex(stream))
                .build(),
        );
    }
    seeds
}
