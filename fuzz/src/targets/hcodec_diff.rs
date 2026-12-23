//! `fuzz_hcodec_diff`: the server's HPACK and QPACK decoders held to a
//! second reader, written from the RFCs
//! ([`crate::reference::field_section`]).
//!
//! The first byte picks the format.
//!
//! - HPACK: header blocks go through a `Decoder` and the reader in turn, as
//!   on one connection, between changes to the two limits, the table's and
//!   the list's. For each block the two must agree on whether it is broken,
//!   whether its list is too large, the fields it gives, and the dynamic
//!   table after it. After a broken block both start again, as a new
//!   connection would.
//! - QPACK: one field section under a size limit. The two must agree on
//!   whether it is refused, and on the fields it gives.
//!
//! The disagreements found that lie in the server are named in [`OPEN`]; an
//! input that meets one is compared up to it.

use bytes::Bytes;
use zr_h2::hpack::{DecodeError, Decoder, Encoder};
use zr_h3::qpack;

use crate::input::{Input, Script, hex};
use crate::reference::field_section::{self, Block, Field, Hpack};
use crate::reference::{self, Open};
use crate::targets::hcodec::{HPACK_EXAMPLES, REQUEST};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 256,
    per_unit: 16,
};

/// The server takes blocks the reader refuses, and RFC 9113 has it refuse.
const OPEN: &[Open] = &[];

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        if input.byte().is_multiple_of(2) {
            hpack(&mut input);
        } else {
            qpack_section(&mut input);
        }
    });
    ALLOCATIONS.check("hcodec diff allocations", allocations, data.len() as u64);
}

/// A table limit read from the input: up to 8 KiB.
fn table_limit(input: &mut Input<'_>) -> usize {
    usize::from(input.u16() % 8193)
}

/// A list limit read from the input: up to 256 KiB, or none.
fn list_limit(input: &mut Input<'_>) -> usize {
    match input.u16() {
        u16::MAX => usize::MAX,
        n => usize::from(n) * 4,
    }
}

fn owned(fields: &[(Bytes, Bytes)]) -> Vec<Field> {
    fields
        .iter()
        .map(|(name, value)| (name.to_vec(), value.to_vec()))
        .collect()
}

fn hpack(input: &mut Input<'_>) {
    hpack_with(input, OPEN, |decoder, block, fields| {
        decoder.decode(block, fields)
    });
}

fn hpack_with(
    input: &mut Input<'_>,
    open: &'static [Open],
    mut decode_block: impl FnMut(
        &mut Decoder,
        &[u8],
        &mut Vec<(Bytes, Bytes)>,
    ) -> Result<(), DecodeError>,
) {
    let mut limit = table_limit(input);
    let mut list = list_limit(input);
    let mut decoder = Decoder::new(limit, list);
    let mut reader = Hpack::new(limit, list);
    while !input.is_empty() {
        match input.byte() % 8 {
            0 => {
                limit = table_limit(input);
                decoder.set_max_table_size(limit);
                reader.set_limit(limit);
            }
            1 => {
                list = list_limit(input);
                decoder.set_max_list_size(list);
                reader.set_list_limit(list);
            }
            _ => {
                let block = input.piece();
                let mut fields = Vec::new();
                let server = decode_block(&mut decoder, block, &mut fields);
                let expected = reader.block(block);
                let fields = owned(&fields);
                match (server, expected) {
                    (Ok(()), Block::Fields(want))
                    | (Err(DecodeError::ListTooLarge), Block::TooLarge(want)) => {
                        assert_eq!(fields, want, "the fields of the block {block:02x?}");
                        let table: Vec<Field> = decoder
                            .table()
                            .map(|(name, value)| (name.to_vec(), value.to_vec()))
                            .collect();
                        let want: Vec<Field> = reader.table().cloned().collect();
                        assert_eq!(table, want, "the table after the block {block:02x?}");
                        assert_eq!(decoder.table_size(), reader.size());
                        assert_eq!(decoder.max_table_size(), reader.max_size());
                    }
                    (Err(error), Block::Broken(_)) if error.is_fatal() => {
                        decoder = Decoder::new(limit, list);
                        reader = Hpack::new(limit, list);
                    }
                    (Ok(()) | Err(DecodeError::ListTooLarge), Block::Broken(why))
                        if reference::open("fuzz_hcodec_diff", open, why).is_some() =>
                    {
                        decoder = Decoder::new(limit, list);
                        reader = Hpack::new(limit, list);
                        continue;
                    }
                    (server, expected) => panic!(
                        "the server decodes the block {block:02x?} as {server:?}, giving \
                         {fields:02x?}, and the reader as {expected:02x?}"
                    ),
                }
            }
        }
    }
}

fn qpack_section(input: &mut Input<'_>) {
    let limit = list_limit(input);
    let section = input.rest();
    let server = qpack::decode_field_section(section, limit).map(|fields| {
        fields
            .into_iter()
            .map(|field| (field.name.to_vec(), field.value.to_vec()))
            .collect::<Vec<Field>>()
    });
    let expected = field_section::qpack_section(section, limit);
    match (server, expected) {
        (Ok(fields), Ok(want)) => {
            assert_eq!(fields, want, "the fields of the section {section:02x?}");
        }
        (Err(_), Err(_)) => {}
        (Ok(_), Err(why)) if reference::open("fuzz_hcodec_diff", OPEN, why).is_some() => {}
        (server, expected) => panic!(
            "the server decodes the section {section:02x?} as {server:02x?}, and the reader as \
             {expected:02x?}"
        ),
    }
}

/// The seeds: the HPACK examples of RFC 7541 with the limits lowered and
/// raised between blocks, and QPACK sections from RFC 9204 and the server's
/// encoder.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (table, blocks) in HPACK_EXAMPLES {
        let mut script = Script::new();
        script.byte(0).u16(*table).u16(1024);
        for block in *blocks {
            script.byte(2).piece(&hex(block));
        }
        seeds.push(script.build());
        // The same with the list limit too low for the last block, and the
        // table limit lowered before it, so that it must begin with an
        // update.
        let mut script = Script::new();
        script.byte(0).u16(*table).u16(u16::MAX);
        for (i, block) in blocks.iter().enumerate() {
            if i + 1 == blocks.len() {
                script.byte(1).u16(30).byte(0).u16(128);
                let mut lowered = hex("3f 61");
                lowered.extend(hex(block));
                script.byte(2).piece(&lowered);
            } else {
                script.byte(2).piece(&hex(block));
            }
        }
        seeds.push(script.build());
    }
    let mut block = Vec::new();
    Encoder::new().encode(REQUEST.iter().copied(), &mut block);
    seeds.push(
        Script::new()
            .byte(0)
            .u16(4096)
            .u16(1024)
            .byte(2)
            .piece(&block)
            .build(),
    );
    // The open findings: an empty block after a reduction, and a limit
    // lowered and raised again before the block.
    seeds.push(
        Script::new()
            .byte(0)
            .u16(4096)
            .u16(u16::MAX)
            .byte(0)
            .u16(100)
            .byte(2)
            .piece(&[])
            .build(),
    );
    seeds.push(
        Script::new()
            .byte(0)
            .u16(4096)
            .u16(u16::MAX)
            .byte(0)
            .u16(0)
            .byte(0)
            .u16(4096)
            .byte(2)
            .piece(&hex("3f e1 1f 82"))
            .build(),
    );
    let mut section = Vec::new();
    qpack::encode_field_section(REQUEST.iter().copied(), &mut section);
    seeds.push(Script::new().byte(1).u16(1024).raw(&section).build());
    for coded in [
        "0000 510b 2f69 6e64 6578 2e68 746d 6c",
        "0000 d1 d4 2361 6263 0378 797a",
        // :authority with www.example.com, Huffman-coded as in RFC 7541
        // C.4.1.
        "0000 508c f1e3 c2e5 f23a 6ba0 ab90 f4ff",
        "0085 d1",
        "0000 ff24",
    ] {
        seeds.push(Script::new().byte(1).u16(u16::MAX).raw(&hex(coded)).build());
    }
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::field_section::{HPACK_STATIC, QPACK_STATIC};

    /// The reader's static tables, typed from the RFCs, are the server's:
    /// a typing error in either shows here, not as a finding.
    #[test]
    fn the_static_tables_are_the_servers() {
        for (i, (name, value)) in HPACK_STATIC.iter().enumerate() {
            let mut fields = Vec::new();
            Decoder::new(0, usize::MAX)
                .decode(&[0x80 | (i as u8 + 1)], &mut fields)
                .expect("an index of the static table");
            assert_eq!(
                owned(&fields),
                vec![(name.as_bytes().to_vec(), value.as_bytes().to_vec())]
            );
        }
        assert_eq!(qpack::STATIC_TABLE_LEN, QPACK_STATIC.len());
        for (i, entry) in QPACK_STATIC.iter().enumerate() {
            assert_eq!(qpack::static_entry(i as u64), Some(*entry), "index {i}");
        }
    }

    /// All former open HPACK findings are resolved: `OPEN` is empty and the
    /// server rejects both former blocks with the matching fatal error.
    #[test]
    fn the_open_findings_are_resolved() {
        assert!(OPEN.is_empty(), "OPEN must be empty: {OPEN:?}");
        let cases: [(&[usize], Vec<u8>, &str, DecodeError); 2] = [
            (
                &[100],
                Vec::new(),
                "a block with no size update where a lowered limit needs one",
                DecodeError::MissingSizeUpdate,
            ),
            (
                &[0, 4096],
                hex("3f e1 1f 82"),
                "a first size update past the lowered limit",
                DecodeError::SizeUpdateTooLarge,
            ),
        ];
        for (limits, block, reason, want_err) in cases {
            let mut decoder = Decoder::new(4096, usize::MAX);
            let mut reader = Hpack::new(4096, usize::MAX);
            for &limit in limits {
                decoder.set_max_table_size(limit);
                reader.set_limit(limit);
            }
            assert_eq!(reader.block(&block), Block::Broken(reason));
            let mut fields = Vec::new();
            assert_eq!(
                decoder.decode(&block, &mut fields),
                Err(want_err),
                "the server must refuse {block:02x?}"
            );
        }
    }

    #[test]
    #[should_panic]
    fn regression_after_an_allow_listed_block_still_fails() {
        static SYNTHETIC_OPEN: &[Open] = &[Open {
            reason: "a block with no size update where a lowered limit needs one",
            rule: "synthetic",
            at: "synthetic",
        }];
        let mut alone = Script::new();
        alone
            .u16(4096)
            .u16(u16::MAX)
            .byte(0)
            .u16(100)
            .byte(2)
            .piece(&[]);
        let alone_bytes = alone.build();
        hpack_with(
            &mut Input::new(&alone_bytes),
            SYNTHETIC_OPEN,
            |decoder, block, fields| {
                if block.is_empty() {
                    Ok(())
                } else {
                    decoder.decode(block, fields)
                }
            },
        );

        let mut ok_after = Script::new();
        ok_after
            .u16(4096)
            .u16(u16::MAX)
            .byte(0)
            .u16(100)
            .byte(2)
            .piece(&[])
            .byte(2)
            .piece(&[0x82]);
        let ok_bytes = ok_after.build();
        hpack_with(
            &mut Input::new(&ok_bytes),
            SYNTHETIC_OPEN,
            |decoder, block, fields| {
                if block.is_empty() {
                    Ok(())
                } else {
                    decoder.decode(block, fields)
                }
            },
        );

        // Planted disagreement on the block *after* the allow-listed empty block must panic.
        hpack_with(
            &mut Input::new(&ok_bytes),
            SYNTHETIC_OPEN,
            |decoder, block, fields| {
                if block.is_empty() {
                    Ok(())
                } else {
                    fields.push((Bytes::from_static(b":method"), Bytes::from_static(b"POST")));
                    let _ = decoder;
                    Ok(())
                }
            },
        );
    }
}
