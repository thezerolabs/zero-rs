//! `fuzz_blob_message`: the peer blob-replication wire messages
//! ([`zr_cluster::BlobMessage`] and [`zr_cluster::BlobBody`], tags 64 to 72).
//!
//! Arbitrary bytes are decoded. Every message fills its buffer exactly and has
//! one canonical encoding, so what decodes must satisfy `BlobMessage::is_blob`,
//! be refused by log `Message::decode_at`, encode back to the exact same bytes,
//! and fail when shortened or extended by one byte. A `Chunk` payload must be
//! a zero-copy slice of the input `Bytes`, structural ordering and length
//! invariants must hold, and decoding must allocate at most a small constant
//! number of times (never ahead of bounds checks).

use bytes::Bytes;
use zr_cluster::{BlobBody, BlobMessage, BlobName, Message, Versions};
use zr_core::BlobRef;

use crate::work::{Linear, counted};

/// Constant allocation ceiling for one `BlobMessage::decode` call: at most the
/// single `Vec` of `List` pins or `Names` entries after bounds checks, plus
/// sharing the backing `Bytes` handle for a `Chunk` slice.
const DECODE_ALLOCATIONS: Linear = Linear {
    base: 4,
    per_unit: 0,
};

/// Byte length of an encoded `BlobRef` (`hash` + `len`).
const BLOB_REF_BYTES: usize = 32 + 8;

/// Runs one `fuzz_blob_message` input.
pub fn run(data: &[u8]) {
    let bytes = Bytes::copy_from_slice(data);
    let (decoded, allocations) = counted(|| BlobMessage::decode(&bytes));
    DECODE_ALLOCATIONS.check(
        "blob message decode allocations",
        allocations,
        data.len() as u64,
    );
    let Ok(message) = decoded else {
        return;
    };

    assert!(
        BlobMessage::is_blob(data),
        "decoded blob message must pass BlobMessage::is_blob"
    );
    for version in Versions::KNOWN.lowest()..=Versions::KNOWN.highest() {
        assert!(
            Message::decode_at(version, &bytes).is_err(),
            "blob tag {} decoded as a log message at version {version}",
            data[0]
        );
    }

    let mut again = Vec::with_capacity(data.len());
    message.encode(&mut again);
    assert_eq!(
        again, data,
        "{message:?} does not encode back to the bytes it was decoded from"
    );

    match &message.body {
        BlobBody::Want { blob, offset } => {
            assert!(*offset <= blob.len, "Want offset past blob length");
        }
        BlobBody::Chunk {
            blob,
            offset,
            chunk,
            ..
        } => {
            let within = bytes.as_ptr_range();
            assert!(
                chunk.is_empty()
                    || (within.contains(&chunk.as_ptr()) && chunk.as_ptr_range().end <= within.end),
                "{message:?} holds a copied chunk instead of a slice of the input"
            );
            assert!(
                offset
                    .checked_add(chunk.len() as u64)
                    .is_some_and(|end| end <= blob.len),
                "Chunk extends past blob length"
            );
            assert!(
                !chunk.is_empty() || *offset == blob.len,
                "empty Chunk before end of blob"
            );
            assert_eq!(data.len(), BlobMessage::CHUNK_OVERHEAD + chunk.len());
        }
        BlobBody::List { after, max, pins } => {
            assert!(*max > 0, "List max must be nonzero");
            assert!(pins.len() <= BlobMessage::MAX_PINS);
            assert!(
                pins.windows(2).all(|w| w[0].0 < w[1].0),
                "List pins are not strictly ascending by partition"
            );
            let want_len = if after.is_some() {
                BlobMessage::list_bytes(pins.len())
            } else {
                BlobMessage::list_bytes(pins.len()) - BLOB_REF_BYTES
            };
            assert_eq!(data.len(), want_len);
        }
        BlobBody::Names { entries, .. } => {
            assert!(entries.len() <= BlobMessage::MAX_NAMES);
            assert!(
                entries
                    .windows(2)
                    .all(|w| (&w[0].blob.hash, w[0].blob.len) < (&w[1].blob.hash, w[1].blob.len)),
                "Names entries are not strictly ascending"
            );
            assert_eq!(data.len(), BlobMessage::names_bytes(entries.len()));
        }
        BlobBody::WholeCheck { nonce, .. } | BlobBody::WholeStatement { nonce } => {
            assert!(*nonce != 0, "wholeness message nonce must be nonzero");
        }
        BlobBody::Have { .. } | BlobBody::Held { .. } | BlobBody::None { .. } => {}
    }

    let short = bytes.slice(..bytes.len() - 1);
    assert!(
        BlobMessage::decode(&short).is_err(),
        "{message:?} decoded one byte short"
    );
    let mut long = data.to_vec();
    long.push(0);
    assert!(
        BlobMessage::decode(&Bytes::from(long)).is_err(),
        "{message:?} decoded with a trailing byte"
    );
}

fn blob_ref(fill: u8, len: u64) -> BlobRef {
    BlobRef {
        hash: [fill; 32],
        len,
    }
}

fn encode_msg_with_meta(epoch: u32, stint: u64, view: u64, body: BlobBody) -> Vec<u8> {
    let msg = BlobMessage {
        cluster_id: 0x5eed_b10b,
        partition: 3,
        from: 1,
        epoch,
        stint,
        view,
        ask: 42,
        body,
    };
    let mut out = Vec::new();
    msg.encode(&mut out);
    out
}

fn encode_msg(body: BlobBody) -> Vec<u8> {
    encode_msg_with_meta(0, 0, 0, body)
}

/// The seeds: every valid `BlobBody` variant plus one damaged frame for each
/// decoder rejection rule.
pub fn seeds() -> Vec<Vec<u8>> {
    // 0..18: valid messages covering every variant and boundary shape.
    let valid = [
        BlobBody::Have {
            scope: 0,
            blob: blob_ref(1, 128),
            sha256: [0xa1; 32],
            expires: 0,
        },
        BlobBody::Have {
            scope: 0x1234_5678_9abc_def0,
            blob: blob_ref(2, 0),
            sha256: [0xb2; 32],
            expires: 1_700_000_000,
        },
        BlobBody::Held {
            blob: blob_ref(1, 128),
            expires: 0,
        },
        BlobBody::Held {
            blob: blob_ref(2, 64),
            expires: 999_999,
        },
        BlobBody::Want {
            blob: blob_ref(3, 1024),
            offset: 256,
        },
        BlobBody::Want {
            blob: blob_ref(3, 1024),
            offset: 1024,
        },
        BlobBody::Chunk {
            blob: blob_ref(4, 100),
            sha256: [0xc4; 32],
            expires: 0,
            offset: 64,
            crc: 0x1234_5678,
            chunk: Bytes::from_static(b"thirty-six bytes of a blob body....."),
        },
        BlobBody::Chunk {
            blob: blob_ref(4, 100),
            sha256: [0xc4; 32],
            expires: 500,
            offset: 100,
            crc: 0,
            chunk: Bytes::new(),
        },
        BlobBody::Chunk {
            blob: blob_ref(5, 0),
            sha256: [0xd5; 32],
            expires: 0,
            offset: 0,
            crc: 0,
            chunk: Bytes::new(),
        },
        BlobBody::None {
            blob: blob_ref(6, 44),
        },
        BlobBody::List {
            after: None,
            max: 16,
            pins: Vec::new(),
        },
        BlobBody::List {
            after: Some(blob_ref(7, 512)),
            max: 128,
            pins: vec![(0, 10), (2, 20), (9, 99)],
        },
        BlobBody::Names {
            covers: false,
            end: true,
            entries: Vec::new(),
        },
        BlobBody::Names {
            covers: true,
            end: false,
            entries: vec![
                BlobName {
                    blob: blob_ref(1, 10),
                    expires: 0,
                },
                BlobName {
                    blob: blob_ref(1, 20),
                    expires: 777,
                },
                BlobName {
                    blob: blob_ref(2, 5),
                    expires: 0,
                },
            ],
        },
        BlobBody::WholeCheck {
            nonce: 1,
            pin_lsn: 0,
        },
        BlobBody::WholeCheck {
            nonce: u64::MAX,
            pin_lsn: 12_345,
        },
        BlobBody::WholeStatement { nonce: 1 },
        BlobBody::WholeStatement { nonce: u64::MAX },
    ];
    let mut seeds: Vec<Vec<u8>> = valid.into_iter().map(encode_msg).collect();

    // 18: valid message with non-zero epoch, stint, and view header fields.
    seeds.push(encode_msg_with_meta(
        7,
        0x1234_5678_9abc_def0,
        9,
        BlobBody::None {
            blob: blob_ref(8, 64),
        },
    ));

    // 19: tag below FIRST_TAG (63).
    let mut low_tag = seeds[9].clone();
    low_tag[0] = BlobMessage::FIRST_TAG - 1;
    seeds.push(low_tag);

    // 20: tag above LAST_TAG (73).
    let mut high_tag = seeds[9].clone();
    high_tag[0] = BlobMessage::LAST_TAG + 1;
    seeds.push(high_tag);

    // 21: WholeCheck with zero nonce.
    seeds.push(encode_msg(BlobBody::WholeCheck {
        nonce: 0,
        pin_lsn: 5,
    }));

    // 22: WholeStatement with zero nonce.
    seeds.push(encode_msg(BlobBody::WholeStatement { nonce: 0 }));

    // 23: Want offset past body length.
    seeds.push(encode_msg(BlobBody::Want {
        blob: blob_ref(3, 10),
        offset: 11,
    }));

    // 24: Chunk extending past body length.
    seeds.push(encode_msg(BlobBody::Chunk {
        blob: blob_ref(4, 10),
        sha256: [0; 32],
        expires: 0,
        offset: 8,
        crc: 0,
        chunk: Bytes::from_static(b"abcd"),
    }));

    // 25: empty Chunk before end of body.
    seeds.push(encode_msg(BlobBody::Chunk {
        blob: blob_ref(4, 10),
        sha256: [0; 32],
        expires: 0,
        offset: 5,
        crc: 0,
        chunk: Bytes::new(),
    }));

    // 26: Chunk length field larger than remaining bytes (offset 135..139).
    let mut long_chunk = seeds[7].clone();
    long_chunk[135..139].copy_from_slice(&1u32.to_le_bytes());
    seeds.push(long_chunk);

    // 27: List with invalid `after` flag (2).
    let mut bad_list_flag = seeds[10].clone();
    bad_list_flag[43] = 2;
    seeds.push(bad_list_flag);

    // 28: List with max == 0.
    seeds.push(encode_msg(BlobBody::List {
        after: None,
        max: 0,
        pins: Vec::new(),
    }));

    // 29: List declaring more pins than MAX_PINS (offset 48..52 for after=None).
    let mut too_many_pins = seeds[10].clone();
    too_many_pins[48..52].copy_from_slice(&(BlobMessage::MAX_PINS as u32 + 1).to_le_bytes());
    seeds.push(too_many_pins);

    // 30: List declaring more pins than bytes remaining.
    let mut short_pins = seeds[10].clone();
    short_pins[48..52].copy_from_slice(&1u32.to_le_bytes());
    seeds.push(short_pins);

    // 31: List with out-of-order partition pins.
    seeds.push(encode_msg(BlobBody::List {
        after: None,
        max: 8,
        pins: vec![(3, 1), (3, 2)],
    }));

    // 32: Names with invalid `end` flag (2).
    let mut bad_names_flag = seeds[12].clone();
    bad_names_flag[44] = 2;
    seeds.push(bad_names_flag);

    // 33: Names declaring more entries than MAX_NAMES (offset 45..49).
    let mut too_many_names = seeds[12].clone();
    too_many_names[45..49].copy_from_slice(&(BlobMessage::MAX_NAMES as u32 + 1).to_le_bytes());
    seeds.push(too_many_names);

    // 34: Names declaring more entries than bytes remaining.
    let mut short_names = seeds[12].clone();
    short_names[45..49].copy_from_slice(&1u32.to_le_bytes());
    seeds.push(short_names);

    // 35: Names with out-of-order entries.
    seeds.push(encode_msg(BlobBody::Names {
        covers: true,
        end: true,
        entries: vec![
            BlobName {
                blob: blob_ref(2, 10),
                expires: 0,
            },
            BlobName {
                blob: blob_ref(1, 10),
                expires: 0,
            },
        ],
    }));

    // 36: trailing byte after valid message.
    let mut trailing = seeds[9].clone();
    trailing.push(0);
    seeds.push(trailing);

    // 37: truncated message.
    seeds.push(seeds[9][..seeds[9].len() - 1].to_vec());

    // 38: empty input.
    seeds.push(Vec::new());

    seeds
}

#[cfg(test)]
mod tests {
    use zr_cluster::DecodeError;

    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert_eq!(corpus.len(), 39);
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 65_536,
                "seed {i} is {} bytes, above target max_len 65536",
                seed.len()
            );
            if i < 19 {
                assert!(
                    BlobMessage::decode(&Bytes::from(seed.clone())).is_ok(),
                    "valid seed {i} failed decode"
                );
            }
            run(seed);
        }
    }

    #[test]
    fn the_damaged_seeds_are_refused_for_their_reasons() {
        let corpus = seeds();
        let refused = |at: usize| {
            BlobMessage::decode(&Bytes::from(corpus[at].clone())).expect_err("a damaged seed")
        };
        assert_eq!(refused(19), DecodeError::Malformed("not a blob message"));
        assert_eq!(refused(20), DecodeError::Malformed("not a blob message"));
        assert_eq!(
            refused(21),
            DecodeError::Malformed("a wholeness check with a zero nonce")
        );
        assert_eq!(
            refused(22),
            DecodeError::Malformed("a wholeness statement with a zero nonce")
        );
        assert_eq!(
            refused(23),
            DecodeError::Malformed("an offset past the end of its body")
        );
        assert_eq!(
            refused(24),
            DecodeError::Malformed("a chunk past the end of its body")
        );
        assert_eq!(
            refused(25),
            DecodeError::Malformed("an empty chunk before the end of its body")
        );
        assert_eq!(
            refused(26),
            DecodeError::Malformed("chunk longer than the message")
        );
        assert_eq!(
            refused(27),
            DecodeError::Malformed("a flag is neither 0 nor 1")
        );
        assert_eq!(
            refused(28),
            DecodeError::Malformed("a list that asks for no names")
        );
        assert_eq!(
            refused(29),
            DecodeError::Malformed("more positions than a list may carry")
        );
        assert_eq!(
            refused(30),
            DecodeError::Malformed("more positions than bytes")
        );
        assert_eq!(
            refused(31),
            DecodeError::Malformed("positions out of order")
        );
        assert_eq!(
            refused(32),
            DecodeError::Malformed("a flag is neither 0 nor 1")
        );
        assert_eq!(
            refused(33),
            DecodeError::Malformed("more names than a page may carry")
        );
        assert_eq!(refused(34), DecodeError::Malformed("more names than bytes"));
        assert_eq!(refused(35), DecodeError::Malformed("names out of order"));
        assert_eq!(
            refused(36),
            DecodeError::Malformed("bytes after the message")
        );
        assert_eq!(refused(37), DecodeError::Malformed("message cut short"));
        assert_eq!(refused(38), DecodeError::Malformed("message cut short"));
    }
}
