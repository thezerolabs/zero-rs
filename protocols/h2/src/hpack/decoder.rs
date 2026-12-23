//! The HPACK decoder.

use bytes::Bytes;

use super::DecodeError;
use super::primitive::{decode_integer, decode_string};
use super::table::{DynamicTable, STATIC_LEN, field_size, static_entry};

/// The largest scratch buffer kept between blocks.
const SCRATCH_KEPT: usize = 16 * 1024;

/// Decodes the header blocks of one direction of a connection.
///
/// The memory a decoder holds is bounded by the table size it was given, and
/// what one call to [`Decoder::decode`] produces is bounded by the header
/// list limit.
#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    /// The largest table size the peer may choose.
    limit: usize,
    max_list_size: usize,
    /// The lowest limit set below the table's size since the last dynamic
    /// table size update; the next block must begin with a size update to at
    /// most this value.
    required_size_update: Option<usize>,
    scratch: Vec<u8>,
}

impl Decoder {
    /// A decoder whose dynamic table may hold `max_table_size` octets, and
    /// which refuses header lists larger than `max_list_size`.
    ///
    /// Both are counted as RFC 7541 section 4.1 counts them: the length of
    /// each name and value plus 32 octets for each field.
    pub fn new(max_table_size: usize, max_list_size: usize) -> Decoder {
        Decoder {
            table: DynamicTable::new(max_table_size),
            limit: max_table_size,
            max_list_size,
            required_size_update: None,
            scratch: Vec::new(),
        }
    }

    /// Changes the largest table size the peer may choose. In HTTP/2 this is
    /// called when the peer acknowledges a SETTINGS frame that changed
    /// SETTINGS_HEADER_TABLE_SIZE.
    ///
    /// If the table is now allowed less than it had, it is cut down at once
    /// and the next block must begin with a size update (RFC 7541 section
    /// 4.2). Raising the limit changes nothing until the peer asks for more
    /// with a size update.
    pub fn set_max_table_size(&mut self, max_table_size: usize) {
        self.limit = max_table_size;
        if self.table.max_size() > max_table_size {
            self.table.set_max_size(max_table_size);
            self.required_size_update = Some(
                self.required_size_update
                    .map_or(max_table_size, |required| required.min(max_table_size)),
            );
        }
    }

    /// Changes the largest header list accepted.
    pub fn set_max_list_size(&mut self, max_list_size: usize) {
        self.max_list_size = max_list_size;
    }

    /// The entries of the dynamic table, newest first: the first one has
    /// index 62.
    pub fn table(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.table
            .iter()
            .map(|(name, value)| (&name[..], &value[..]))
    }

    /// The size of the dynamic table's entries.
    pub fn table_size(&self) -> usize {
        self.table.size()
    }

    /// The size the peer currently lets the dynamic table grow to.
    pub fn max_table_size(&self) -> usize {
        self.table.max_size()
    }

    /// Decodes one complete header block, appending its fields to `fields`.
    ///
    /// After [`DecodeError::ListTooLarge`] the decoder is still in step with
    /// the peer and `fields` holds the fields that fit within the limit.
    /// After any other error the decoder must not be used again, and the
    /// connection it serves has to be closed.
    pub fn decode(
        &mut self,
        block: &[u8],
        fields: &mut Vec<(Bytes, Bytes)>,
    ) -> Result<(), DecodeError> {
        let result = self.decode_block(block, fields);
        if self.scratch.capacity() > SCRATCH_KEPT {
            self.scratch = Vec::new();
        }
        result
    }

    fn decode_block(
        &mut self,
        block: &[u8],
        fields: &mut Vec<(Bytes, Bytes)>,
    ) -> Result<(), DecodeError> {
        let mut pos = 0;
        let mut list_size = 0usize;
        let mut too_large = false;
        let mut at_start = true;
        while let Some(&first) = block.get(pos) {
            let (name, value) = if first & 0x80 != 0 {
                // Indexed field (section 6.1).
                let index = decode_integer(block, &mut pos, 7)?;
                self.started(&mut at_start)?;
                self.entry(index)?
            } else if first & 0x40 != 0 {
                // Literal with incremental indexing (section 6.2.1).
                self.started(&mut at_start)?;
                let (name, value) = self.literal(block, &mut pos, 6)?;
                self.table.insert(name.clone(), value.clone());
                (name, value)
            } else if first & 0x20 != 0 {
                // Dynamic table size update (section 6.3).
                if !at_start {
                    return Err(DecodeError::LateSizeUpdate);
                }
                let size = decode_integer(block, &mut pos, 5)?;
                if size > self.limit {
                    return Err(DecodeError::SizeUpdateTooLarge);
                }
                if let Some(required) = self.required_size_update.take()
                    && size > required
                {
                    return Err(DecodeError::SizeUpdateTooLarge);
                }
                self.table.set_max_size(size);
                continue;
            } else {
                // Literal without indexing, or never indexed (sections 6.2.2
                // and 6.2.3). They differ only in what a proxy may do.
                self.started(&mut at_start)?;
                self.literal(block, &mut pos, 4)?
            };
            list_size = list_size.saturating_add(field_size(&name, &value));
            if list_size > self.max_list_size {
                too_large = true;
            } else {
                fields.push((name, value));
            }
        }
        if self.required_size_update.is_some() {
            return Err(DecodeError::MissingSizeUpdate);
        }
        if too_large {
            Err(DecodeError::ListTooLarge)
        } else {
            Ok(())
        }
    }

    /// Notes that a block has reached its first field.
    fn started(&mut self, at_start: &mut bool) -> Result<(), DecodeError> {
        if *at_start && self.required_size_update.is_some() {
            return Err(DecodeError::MissingSizeUpdate);
        }
        *at_start = false;
        Ok(())
    }

    /// The field with the given index in the static and dynamic tables.
    fn entry(&self, index: usize) -> Result<(Bytes, Bytes), DecodeError> {
        if index == 0 {
            return Err(DecodeError::ZeroIndex);
        }
        if let Some((name, value)) = static_entry(index) {
            return Ok((Bytes::from_static(name), Bytes::from_static(value)));
        }
        self.table
            .get(index - STATIC_LEN - 1)
            .cloned()
            .ok_or(DecodeError::UnknownIndex)
    }

    /// Reads a literal field whose name index has a prefix of `prefix` bits.
    fn literal(
        &mut self,
        block: &[u8],
        pos: &mut usize,
        prefix: u8,
    ) -> Result<(Bytes, Bytes), DecodeError> {
        let index = decode_integer(block, pos, prefix)?;
        let name = if index == 0 {
            decode_string(block, pos, &mut self.scratch)?
        } else {
            self.entry(index)?.0
        };
        let value = decode_string(block, pos, &mut self.scratch)?;
        Ok((name, value))
    }
}

#[cfg(test)]
mod tests {
    use zr_base::Rng;
    use zr_hcodec::HuffmanError;

    use super::super::examples::{Example, SERIES};
    use super::super::{DEFAULT_TABLE_SIZE, encode_integer, encode_string};
    use super::*;

    fn bytes_of(example: &Example) -> Vec<u8> {
        let hex: String = example.encoded.concat().split(' ').collect();
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn texts(fields: &[(Bytes, Bytes)]) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|(n, v)| {
                (
                    std::str::from_utf8(n).unwrap(),
                    std::str::from_utf8(v).unwrap(),
                )
            })
            .collect()
    }

    fn table_of(decoder: &Decoder) -> Vec<(&str, &str)> {
        decoder
            .table()
            .map(|(n, v)| {
                (
                    std::str::from_utf8(n).unwrap(),
                    std::str::from_utf8(v).unwrap(),
                )
            })
            .collect()
    }

    fn decode(decoder: &mut Decoder, block: &[u8]) -> Result<Vec<(Bytes, Bytes)>, DecodeError> {
        let mut fields = Vec::new();
        decoder.decode(block, &mut fields).map(|()| fields)
    }

    fn fresh() -> Decoder {
        Decoder::new(DEFAULT_TABLE_SIZE, usize::MAX)
    }

    /// A literal with incremental indexing and a literal name.
    fn indexed_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x40];
        encode_string(name, &mut out);
        encode_string(value, &mut out);
        out
    }

    fn size_update(size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        encode_integer(size, 5, 0x20, &mut out);
        out
    }

    #[test]
    fn every_example_of_the_rfc_decodes_to_its_list_and_table() {
        let mut blocks = 0;
        for series in &SERIES {
            let mut decoder = Decoder::new(series.max_table_size, usize::MAX);
            assert!(series.section.starts_with("C."));
            for example in series.blocks {
                let fields = decode(&mut decoder, &bytes_of(example))
                    .unwrap_or_else(|e| panic!("{}: {e}", example.section));
                assert_eq!(texts(&fields), example.fields, "{}", example.section);
                assert_eq!(table_of(&decoder), example.table, "{}", example.section);
                assert_eq!(
                    decoder.table_size(),
                    example.table_size,
                    "{}",
                    example.section
                );
                assert_eq!(decoder.max_table_size(), series.max_table_size);
                blocks += 1;
            }
        }
        assert_eq!(blocks, 16);
    }

    #[test]
    fn every_truncation_of_an_example_is_an_error_or_a_shorter_list() {
        for series in &SERIES {
            for (i, example) in series.blocks.iter().enumerate() {
                let block = bytes_of(example);
                for cut in 0..block.len() {
                    // Bring a decoder to the state the block expects.
                    let mut decoder = Decoder::new(series.max_table_size, usize::MAX);
                    for earlier in &series.blocks[..i] {
                        decode(&mut decoder, &bytes_of(earlier)).unwrap();
                    }
                    let mut fields = Vec::new();
                    match decoder.decode(&block[..cut], &mut fields) {
                        Ok(()) => assert!(fields.len() < example.fields.len()),
                        Err(e) => assert_eq!(e, DecodeError::Truncated, "{}", example.section),
                    }
                    assert!(texts(&fields).iter().eq(&example.fields[..fields.len()]));
                }
            }
        }
    }

    #[test]
    fn index_zero_is_refused() {
        assert_eq!(decode(&mut fresh(), &[0x80]), Err(DecodeError::ZeroIndex));
        // A literal whose value follows a name index of zero is a literal
        // name, not an error.
        assert!(decode(&mut fresh(), &[0x00, 0x01, b'a', 0x01, b'b']).is_ok());
    }

    #[test]
    fn indices_beyond_the_tables_are_refused() {
        // 62 is the first dynamic entry, and the table is empty.
        assert_eq!(
            decode(&mut fresh(), &[0xbe]),
            Err(DecodeError::UnknownIndex)
        );
        assert_eq!(
            decode(&mut fresh(), &[0xff, 0x80, 0x01]),
            Err(DecodeError::UnknownIndex)
        );
        // The same as a name reference, in each literal form.
        for first in [0x7e, 0x0f, 0x1f] {
            let mut block = vec![first];
            if first != 0x7e {
                block.push(0x2f);
            }
            block.extend_from_slice(&[0x01, b'v']);
            assert_eq!(
                decode(&mut fresh(), &block),
                Err(DecodeError::UnknownIndex),
                "{first:02x}"
            );
        }
        // With one entry, 62 works and 63 does not.
        let mut decoder = fresh();
        decode(&mut decoder, &indexed_literal(b"a", b"b")).unwrap();
        assert_eq!(texts(&decode(&mut decoder, &[0xbe]).unwrap()), [("a", "b")]);
        assert_eq!(
            decode(&mut decoder, &[0xbf]),
            Err(DecodeError::UnknownIndex)
        );
    }

    #[test]
    fn integers_that_overflow_are_refused() {
        let block = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::IntegerOverflow)
        );
        let block = [0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::IntegerOverflow)
        );
    }

    #[test]
    fn invalid_huffman_coding_is_refused() {
        // A literal value with padding of more than seven bits.
        let block = [0x00, 0x01, b'a', 0x82, 0x1f, 0xff];
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::Huffman(HuffmanError::Padding))
        );
        // A literal name holding the end-of-string symbol.
        let block = [0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x01, b'v'];
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::Huffman(HuffmanError::EndOfString))
        );
    }

    #[test]
    fn size_updates_are_applied_at_the_start_of_a_block() {
        let mut decoder = fresh();
        decode(&mut decoder, &indexed_literal(b"aaaa", b"1111")).unwrap();
        decode(&mut decoder, &indexed_literal(b"bbbb", b"2222")).unwrap();
        assert_eq!(decoder.table_size(), 80);

        // Shrinking to 40 evicts the older entry.
        let mut block = size_update(40);
        block.push(0x82);
        assert_eq!(
            texts(&decode(&mut decoder, &block).unwrap()),
            [(":method", "GET")]
        );
        assert_eq!((decoder.table_size(), decoder.max_table_size()), (40, 40));
        assert_eq!(table_of(&decoder), [("bbbb", "2222")]);

        // Several updates in a row: down to nothing, then up again.
        let mut block = size_update(0);
        block.extend_from_slice(&size_update(DEFAULT_TABLE_SIZE));
        block.extend_from_slice(&indexed_literal(b"cccc", b"3333"));
        decode(&mut decoder, &block).unwrap();
        assert_eq!(
            (decoder.table_size(), decoder.max_table_size()),
            (40, DEFAULT_TABLE_SIZE)
        );
        assert_eq!(table_of(&decoder), [("cccc", "3333")]);

        // A block made of nothing but an update is fine.
        assert_eq!(decode(&mut decoder, &size_update(100)), Ok(Vec::new()));
        assert_eq!(decoder.max_table_size(), 100);
    }

    #[test]
    fn a_size_update_after_a_field_is_refused() {
        let mut block = vec![0x82];
        block.extend_from_slice(&size_update(0));
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::LateSizeUpdate)
        );
        let mut block = indexed_literal(b"a", b"b");
        block.extend_from_slice(&size_update(100));
        assert_eq!(
            decode(&mut fresh(), &block),
            Err(DecodeError::LateSizeUpdate)
        );
    }

    #[test]
    fn a_size_update_above_the_limit_is_refused() {
        let mut decoder = fresh();
        assert_eq!(
            decode(&mut decoder, &size_update(DEFAULT_TABLE_SIZE)),
            Ok(Vec::new())
        );
        assert_eq!(
            decode(&mut decoder, &size_update(DEFAULT_TABLE_SIZE + 1)),
            Err(DecodeError::SizeUpdateTooLarge)
        );
        // The limit that counts is the one in force, not the first one.
        let mut decoder = fresh();
        decoder.set_max_table_size(8192);
        assert_eq!(
            decoder.max_table_size(),
            DEFAULT_TABLE_SIZE,
            "not raised until asked"
        );
        assert_eq!(decode(&mut decoder, &size_update(8192)), Ok(Vec::new()));
        assert_eq!(decoder.max_table_size(), 8192);
        assert_eq!(
            decode(&mut decoder, &size_update(8193)),
            Err(DecodeError::SizeUpdateTooLarge)
        );
    }

    #[test]
    fn a_lowered_limit_cuts_the_table_and_demands_an_update() {
        let mut decoder = fresh();
        decode(&mut decoder, &indexed_literal(b"aaaa", b"1111")).unwrap();
        decode(&mut decoder, &indexed_literal(b"bbbb", b"2222")).unwrap();
        decoder.set_max_table_size(50);
        assert_eq!((decoder.table_size(), decoder.max_table_size()), (40, 50));

        // An empty block does not settle it; neither does a block of fields
        // without the update.
        assert_eq!(
            decode(&mut decoder, &[]),
            Err(DecodeError::MissingSizeUpdate)
        );
        assert_eq!(
            decode(&mut decoder, &[0x82]),
            Err(DecodeError::MissingSizeUpdate)
        );

        let mut decoder = fresh();
        decoder.set_max_table_size(50);
        let mut block = size_update(50);
        block.push(0x82);
        assert!(decode(&mut decoder, &block).is_ok());
        assert!(
            decode(&mut decoder, &[0x82]).is_ok(),
            "one update is enough"
        );

        // Lowering then raising keeps the lowest lowered limit required for
        // the first update; a second update may raise back up to the new limit.
        let mut decoder = fresh();
        decoder.set_max_table_size(100);
        decoder.set_max_table_size(300);
        assert_eq!(
            decode(&mut decoder, &size_update(200)),
            Err(DecodeError::SizeUpdateTooLarge)
        );
        let mut decoder = fresh();
        decoder.set_max_table_size(100);
        decoder.set_max_table_size(300);
        let mut block = size_update(100);
        block.extend_from_slice(&size_update(300));
        block.push(0x82);
        assert!(decode(&mut decoder, &block).is_ok());
        assert_eq!(decoder.max_table_size(), 300);

        // Lowering to a value the table already respects asks for nothing.
        let mut decoder = Decoder::new(100, usize::MAX);
        decoder.set_max_table_size(100);
        decoder.set_max_table_size(200);
        assert!(decode(&mut decoder, &[0x82]).is_ok());
    }

    #[test]
    fn an_entry_larger_than_the_table_empties_it_and_is_still_decoded() {
        let mut decoder = Decoder::new(64, usize::MAX);
        decode(&mut decoder, &indexed_literal(b"aaaa", b"1111")).unwrap();
        assert_eq!(decoder.table_size(), 40);
        let big = [b'x'; 40];
        let fields = decode(&mut decoder, &indexed_literal(b"big", &big)).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].1, &big[..]);
        assert_eq!((decoder.table_size(), decoder.table().count()), (0, 0));
    }

    #[test]
    fn a_new_entry_may_take_its_name_from_the_entry_it_evicts() {
        let mut decoder = Decoder::new(64, usize::MAX);
        decode(&mut decoder, &indexed_literal(b"name", b"old-value")).unwrap();
        // Index 62 names the only entry; adding the new field evicts it.
        let mut block = vec![0x7e];
        encode_string(b"a-much-longer-value", &mut block);
        let fields = decode(&mut decoder, &block).unwrap();
        assert_eq!(texts(&fields), [("name", "a-much-longer-value")]);
        assert_eq!(table_of(&decoder), [("name", "a-much-longer-value")]);
        assert_eq!(decoder.table_size(), 4 + 19 + 32);
    }

    #[test]
    fn a_list_over_the_limit_is_reported_after_the_whole_block_is_decoded() {
        // Three fields of 40 octets each, the last two remembered.
        let mut block = vec![0x00];
        encode_string(b"aaaa", &mut block);
        encode_string(b"1111", &mut block);
        block.extend_from_slice(&indexed_literal(b"bbbb", b"2222"));
        block.extend_from_slice(&indexed_literal(b"cccc", b"3333"));

        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, 100);
        let mut fields = Vec::new();
        assert_eq!(
            decoder.decode(&block, &mut fields),
            Err(DecodeError::ListTooLarge)
        );
        assert!(!DecodeError::ListTooLarge.is_fatal());
        assert_eq!(texts(&fields), [("aaaa", "1111"), ("bbbb", "2222")]);
        // The table took every entry, so later blocks still decode.
        assert_eq!(table_of(&decoder), [("cccc", "3333"), ("bbbb", "2222")]);
        assert_eq!(
            texts(&decode(&mut decoder, &[0xbe, 0xbf]).unwrap()),
            [("cccc", "3333"), ("bbbb", "2222")]
        );

        // Exactly at the limit is accepted.
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, 120);
        assert_eq!(decode(&mut decoder, &block).unwrap().len(), 3);
        decoder.set_max_list_size(119);
        assert_eq!(decode(&mut decoder, &block), Err(DecodeError::ListTooLarge));
    }

    #[test]
    fn many_references_to_one_entry_cannot_build_a_large_list() {
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE, 64 * 1024);
        let value = vec![b'v'; 4000];
        decode(&mut decoder, &indexed_literal(b"n", &value)).unwrap();
        let block = vec![0xbe; 16 * 1024];
        let mut fields = Vec::new();
        assert_eq!(
            decoder.decode(&block, &mut fields),
            Err(DecodeError::ListTooLarge)
        );
        assert_eq!(fields.len(), 64 * 1024 / (1 + 4000 + 32));
    }

    #[test]
    fn every_error_but_one_is_fatal() {
        let errors = [
            DecodeError::Truncated,
            DecodeError::IntegerOverflow,
            DecodeError::ZeroIndex,
            DecodeError::UnknownIndex,
            DecodeError::Huffman(HuffmanError::Padding),
            DecodeError::LateSizeUpdate,
            DecodeError::SizeUpdateTooLarge,
            DecodeError::MissingSizeUpdate,
        ];
        for error in errors {
            assert!(error.is_fatal());
            assert!(!error.to_string().is_empty());
        }
        assert!(!DecodeError::ListTooLarge.to_string().is_empty());
    }

    #[test]
    fn random_input_never_panics_and_stays_within_the_limits() {
        let mut rng = Rng::new(0x6870_6163);
        let mut decoder = Decoder::new(256, 1024);
        for round in 0..20_000 {
            let mut block = vec![0u8; rng.below(48) as usize];
            rng.fill(&mut block);
            let mut fields = Vec::new();
            let result = decoder.decode(&block, &mut fields);
            assert!(decoder.table_size() <= decoder.max_table_size());
            assert!(decoder.max_table_size() <= 256);
            let listed: usize = fields.iter().map(|(n, v)| field_size(n, v)).sum();
            assert!(listed <= 1024);
            let counted: usize = decoder.table().map(|(n, v)| field_size(n, v)).sum();
            assert_eq!(counted, decoder.table_size());
            // Start afresh after an error that loses the peer's state.
            if result.is_err_and(|e| e.is_fatal()) || round % 64 == 0 {
                decoder = Decoder::new(256, 1024);
            }
        }
    }

    #[test]
    fn random_changes_to_valid_blocks_never_panic() {
        let mut rng = Rng::new(0x666c_6970);
        for series in &SERIES {
            for _ in 0..500 {
                let mut decoder = Decoder::new(series.max_table_size, 4096);
                for example in series.blocks {
                    let mut block = bytes_of(example);
                    for _ in 0..rng.range(1, 3) {
                        let at = rng.below(block.len() as u64) as usize;
                        block[at] ^= 1 << rng.below(8);
                    }
                    let mut fields = Vec::new();
                    if decoder
                        .decode(&block, &mut fields)
                        .is_err_and(|e| e.is_fatal())
                    {
                        break;
                    }
                    assert!(decoder.table_size() <= decoder.max_table_size());
                }
            }
        }
    }
}
