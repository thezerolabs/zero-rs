//! Integration tests for blob wire messages (35-byte group header) and
//! `BlobConfig::validate`.

#![forbid(unsafe_code)]

use bytes::Bytes;
use zero_rs_cluster::{
    BlobBody, BlobConfig, BlobMessage, BlobName, Body, DecodeError, Message, Versions,
};
use zr_core::{BlobRef, Nanos};

fn blob(seed: u8, len: u64) -> BlobRef {
    let mut hash = [0u8; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    BlobRef { hash, len }
}

fn sha(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_mul(3).wrapping_add(i as u8);
    }
    out
}

fn encode(m: &BlobMessage) -> Vec<u8> {
    let mut out = Vec::new();
    m.encode(&mut out);
    out
}

struct RawHeader {
    tag: u8,
    cluster_id: u64,
    partition: u32,
    from: u16,
    epoch: u32,
    stint: u64,
    view: u64,
    ask: u64,
}

fn raw_none_frame(h: RawHeader, b: BlobRef) -> Vec<u8> {
    let mut out = Vec::with_capacity(BlobMessage::HEADER_BYTES + 8 + 40);
    out.push(h.tag);
    out.extend_from_slice(&h.cluster_id.to_le_bytes());
    out.extend_from_slice(&h.partition.to_le_bytes());
    out.extend_from_slice(&h.from.to_le_bytes());
    out.extend_from_slice(&h.epoch.to_le_bytes());
    out.extend_from_slice(&h.stint.to_le_bytes());
    out.extend_from_slice(&h.view.to_le_bytes());
    out.extend_from_slice(&h.ask.to_le_bytes());
    out.extend_from_slice(&b.hash);
    out.extend_from_slice(&b.len.to_le_bytes());
    out
}

fn sample_bodies() -> Vec<(u8, BlobBody)> {
    vec![
        (
            64,
            BlobBody::Have {
                scope: 0,
                blob: blob(1, 0),
                sha256: sha(1),
                expires: 0,
            },
        ),
        (
            64,
            BlobBody::Have {
                scope: 0x0123_4567_89ab_cdef,
                blob: blob(2, 4096),
                sha256: sha(2),
                expires: u64::MAX,
            },
        ),
        (
            65,
            BlobBody::Held {
                blob: blob(3, 512),
                expires: 0,
            },
        ),
        (
            65,
            BlobBody::Held {
                blob: blob(4, 1_000_000),
                expires: 99_887_766,
            },
        ),
        (
            66,
            BlobBody::Want {
                blob: blob(5, 0),
                offset: 0,
            },
        ),
        (
            66,
            BlobBody::Want {
                blob: blob(6, 2048),
                offset: 1024,
            },
        ),
        (
            66,
            BlobBody::Want {
                blob: blob(6, 2048),
                offset: 2048,
            },
        ),
        (
            67,
            BlobBody::Chunk {
                blob: blob(7, 100),
                sha256: sha(7),
                expires: 55,
                offset: 90,
                crc: 0xdead_beef,
                chunk: Bytes::from_static(b"0123456789"),
            },
        ),
        (
            67,
            BlobBody::Chunk {
                blob: blob(8, 100),
                sha256: sha(8),
                expires: 0,
                offset: 100,
                crc: 0,
                chunk: Bytes::new(),
            },
        ),
        (
            67,
            BlobBody::Chunk {
                blob: blob(9, 0),
                sha256: sha(9),
                expires: 1,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
        ),
        (68, BlobBody::None { blob: blob(10, 77) }),
        (
            69,
            BlobBody::List {
                after: None,
                max: 1,
                pins: Vec::new(),
            },
        ),
        (
            69,
            BlobBody::List {
                after: Some(blob(11, 333)),
                max: u32::MAX,
                pins: vec![(0, 0), (5, 42), (u32::MAX, u64::MAX)],
            },
        ),
        (
            70,
            BlobBody::Names {
                covers: false,
                end: false,
                entries: Vec::new(),
            },
        ),
        (
            70,
            BlobBody::Names {
                covers: false,
                end: true,
                entries: vec![BlobName {
                    blob: blob(12, 1),
                    expires: 0,
                }],
            },
        ),
        (
            70,
            BlobBody::Names {
                covers: true,
                end: false,
                entries: vec![
                    BlobName {
                        blob: blob(12, 1),
                        expires: 10,
                    },
                    BlobName {
                        blob: blob(12, 2),
                        expires: 0,
                    },
                    BlobName {
                        blob: blob(13, 0),
                        expires: u64::MAX,
                    },
                ],
            },
        ),
        (
            70,
            BlobBody::Names {
                covers: true,
                end: true,
                entries: Vec::new(),
            },
        ),
        (
            71,
            BlobBody::WholeCheck {
                nonce: 1,
                pin_lsn: 0,
            },
        ),
        (
            71,
            BlobBody::WholeCheck {
                nonce: u64::MAX,
                pin_lsn: 0x0102_0304_0506_0708,
            },
        ),
        (72, BlobBody::WholeStatement { nonce: 1 }),
        (72, BlobBody::WholeStatement { nonce: u64::MAX }),
    ]
}

#[test]
fn encoded_blob_message_uses_the_35_byte_group_header() {
    assert_eq!(BlobMessage::HEADER_BYTES, 35);
    assert_eq!(BlobMessage::LAST_TAG, 72);
    let b = BlobRef {
        hash: [3; 32],
        len: 44,
    };
    let raw = raw_none_frame(
        RawHeader {
            tag: 68,
            cluster_id: 7,
            partition: 42,
            from: 0x0201,
            epoch: 9,
            stint: 0x1234_5678_9abc_def0,
            view: 77,
            ask: 0x1122_3344_5566_7788,
        },
        b,
    );
    assert_eq!(raw.len(), 83);
    let decoded = BlobMessage::decode(&Bytes::from(raw.clone())).expect("35-byte header decodes");
    assert_eq!(decoded.cluster_id, 7);
    assert_eq!(decoded.partition, 42);
    assert_eq!(decoded.from, 0x0201);
    assert_eq!(decoded.epoch, 9);
    assert_eq!(decoded.stint, 0x1234_5678_9abc_def0);
    assert_eq!(decoded.view, 77);
    assert_eq!(decoded.ask, 0x1122_3344_5566_7788);
    assert_eq!(decoded.body, BlobBody::None { blob: b });

    let mut reencoded = vec![0xaa, 0xbb];
    decoded.encode(&mut reencoded);
    assert_eq!(&reencoded[..2], &[0xaa, 0xbb]);
    assert_eq!(&reencoded[2..], &raw[..]);
}

#[test]
fn every_header_and_body_field_round_trips_for_every_partition() {
    let partitions = [0u32, 1, 3, 42, 0x1234_5678, u32::MAX - 1, u32::MAX];
    let headers = [
        (0u64, 0u16, 0u32, 0u64, 0u64, 0u64),
        (
            0x0102_0304_0506_0708,
            0x0a0b,
            7,
            0x9988_7766_5544_3322,
            15,
            0xfedc_ba98_7654_3210,
        ),
        (u64::MAX, u16::MAX, u32::MAX, u64::MAX, u64::MAX, u64::MAX),
    ];
    for (tag, body) in sample_bodies() {
        for &partition in &partitions {
            for &(cluster_id, from, epoch, stint, view, ask) in &headers {
                let msg = BlobMessage {
                    cluster_id,
                    partition,
                    from,
                    epoch,
                    stint,
                    view,
                    ask,
                    body: body.clone(),
                };
                let wire = encode(&msg);
                assert_eq!(wire[0], tag);
                assert_eq!(wire[1..9], cluster_id.to_le_bytes());
                assert_eq!(wire[9..13], partition.to_le_bytes());
                assert_eq!(wire[13..15], from.to_le_bytes());
                assert_eq!(wire[15..19], epoch.to_le_bytes());
                assert_eq!(wire[19..27], stint.to_le_bytes());
                assert_eq!(wire[27..35], view.to_le_bytes());
                assert_eq!(wire[35..43], ask.to_le_bytes());
                let back = BlobMessage::decode(&Bytes::from(wire)).expect("valid message decodes");
                assert_eq!(back, msg);
                assert_eq!(back.partition, partition);
            }
        }
    }
}

#[test]
fn decoded_chunk_slices_input_bytes_without_copying() {
    let payload = vec![0x5cu8; 512];
    let msg = BlobMessage {
        cluster_id: 11,
        partition: 7,
        from: 2,
        epoch: 3,
        stint: 44,
        view: 5,
        ask: 123,
        body: BlobBody::Chunk {
            blob: blob(4, 1024),
            sha256: sha(4),
            expires: 99,
            offset: 256,
            crc: 0x0102_0304,
            chunk: Bytes::from(payload.clone()),
        },
    };
    let wire = Bytes::from(encode(&msg));
    let wire_base = wire.as_ptr() as usize;
    let decoded = BlobMessage::decode(&wire).expect("chunk decodes");
    match decoded.body {
        BlobBody::Chunk { chunk, .. } => {
            assert_eq!(&chunk[..], &payload[..]);
            assert_eq!(
                chunk.as_ptr() as usize,
                wire_base + BlobMessage::CHUNK_OVERHEAD
            );
        }
        other => panic!("expected Chunk, got {other:?}"),
    }
}

#[test]
fn size_helpers_account_for_the_35_byte_header() {
    assert_eq!(BlobMessage::HEADER_BYTES, 35);
    assert_eq!(BlobMessage::CHUNK_OVERHEAD, 139);
    assert_eq!(BlobMessage::list_bytes(0), 92);
    assert_eq!(BlobMessage::list_bytes(3), 92 + 3 * 12);
    assert_eq!(BlobMessage::names_bytes(0), 49);
    assert_eq!(BlobMessage::names_bytes(5), 49 + 5 * 48);
    assert_eq!(BlobMessage::list_bytes(usize::MAX), usize::MAX);
    assert_eq!(BlobMessage::names_bytes(usize::MAX), usize::MAX);

    let wrap = |body| {
        encode(&BlobMessage {
            cluster_id: 1,
            partition: 2,
            from: 3,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 4,
            body,
        })
        .len()
    };
    assert_eq!(
        wrap(BlobBody::Have {
            scope: 0,
            blob: blob(1, 1),
            sha256: sha(1),
            expires: 0,
        }),
        131
    );
    assert_eq!(
        wrap(BlobBody::Held {
            blob: blob(1, 1),
            expires: 0,
        }),
        91
    );
    assert_eq!(
        wrap(BlobBody::Want {
            blob: blob(1, 1),
            offset: 0,
        }),
        91
    );
    assert_eq!(wrap(BlobBody::None { blob: blob(1, 1) }), 83);
    assert_eq!(
        wrap(BlobBody::Chunk {
            blob: blob(1, 64),
            sha256: sha(1),
            expires: 0,
            offset: 0,
            crc: 0,
            chunk: Bytes::from(vec![0u8; 64]),
        }),
        BlobMessage::CHUNK_OVERHEAD + 64
    );
    assert_eq!(
        wrap(BlobBody::List {
            after: Some(blob(1, 1)),
            max: 1,
            pins: vec![(0, 1), (1, 2), (2, 3)],
        }),
        BlobMessage::list_bytes(3)
    );
    assert_eq!(
        wrap(BlobBody::Names {
            covers: true,
            end: true,
            entries: (0..5)
                .map(|i| BlobName {
                    blob: blob(i, 1),
                    expires: 0,
                })
                .collect(),
        }),
        BlobMessage::names_bytes(5)
    );
    assert_eq!(
        wrap(BlobBody::WholeCheck {
            nonce: 1,
            pin_lsn: 9,
        }),
        59
    );
    assert_eq!(wrap(BlobBody::WholeStatement { nonce: 1 }), 51);
}

#[test]
fn decode_refuses_short_header_and_wrong_tag_and_accepts_membership_header_fields() {
    let b = BlobRef {
        hash: [5; 32],
        len: 12,
    };
    let good = raw_none_frame(
        RawHeader {
            tag: 68,
            cluster_id: 9,
            partition: 17,
            from: 4,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 88,
        },
        b,
    );

    for cut in 0..43 {
        assert_eq!(
            BlobMessage::decode(&Bytes::copy_from_slice(&good[..cut])),
            Err(DecodeError::Malformed("message cut short")),
            "cut at {cut}"
        );
    }

    for tag in (0..64).chain(73..=255) {
        let mut frame = good.clone();
        frame[0] = tag;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("not a blob message")),
            "tag {tag}"
        );
        assert_eq!(
            BlobMessage::decode(&Bytes::copy_from_slice(&[tag])),
            Err(DecodeError::Malformed("not a blob message")),
            "short wrong tag {tag}"
        );
    }

    // Membership epoch, stint, and view bytes in the 35-byte header decode faithfully.
    let with_meta = raw_none_frame(
        RawHeader {
            tag: 68,
            cluster_id: 9,
            partition: 17,
            from: 4,
            epoch: 0x0102_0304,
            stint: 0x1122_3344_5566_7788,
            view: 0x8877_6655_4433_2211,
            ask: 88,
        },
        b,
    );
    let decoded = BlobMessage::decode(&Bytes::from(with_meta)).expect("membership header decodes");
    assert_eq!(decoded.epoch, 0x0102_0304);
    assert_eq!(decoded.stint, 0x1122_3344_5566_7788);
    assert_eq!(decoded.view, 0x8877_6655_4433_2211);
}

#[test]
fn decode_refuses_every_malformed_body_field() {
    let make = |body| BlobMessage {
        cluster_id: 1,
        partition: 9,
        from: 2,
        epoch: 0,
        stint: 0,
        view: 0,
        ask: 3,
        body,
    };
    let head_len = BlobMessage::HEADER_BYTES + 8;

    // Every sample message truncated anywhere or followed by an extra byte.
    for (_, body) in sample_bodies() {
        let mut wire = encode(&make(body));
        for cut in 0..wire.len() {
            assert!(BlobMessage::decode(&Bytes::copy_from_slice(&wire[..cut])).is_err());
        }
        wire.push(0x42);
        assert_eq!(
            BlobMessage::decode(&Bytes::from(wire)),
            Err(DecodeError::Malformed("bytes after the message"))
        );
    }

    // Want offset past body length.
    let bad_want = encode(&make(BlobBody::Want {
        blob: blob(1, 10),
        offset: 11,
    }));
    assert_eq!(
        BlobMessage::decode(&Bytes::from(bad_want)),
        Err(DecodeError::Malformed("an offset past the end of its body"))
    );

    // Chunk past end, offset + len overflow, empty before end, length > frame.
    let chunk_past = encode(&make(BlobBody::Chunk {
        blob: blob(1, 10),
        sha256: sha(1),
        expires: 0,
        offset: 6,
        crc: 0,
        chunk: Bytes::from_static(b"12345"),
    }));
    assert_eq!(
        BlobMessage::decode(&Bytes::from(chunk_past)),
        Err(DecodeError::Malformed("a chunk past the end of its body"))
    );
    let chunk_overflow = encode(&make(BlobBody::Chunk {
        blob: blob(1, u64::MAX),
        sha256: sha(1),
        expires: 0,
        offset: u64::MAX - 2,
        crc: 0,
        chunk: Bytes::from_static(b"1234"),
    }));
    assert_eq!(
        BlobMessage::decode(&Bytes::from(chunk_overflow)),
        Err(DecodeError::Malformed("a chunk past the end of its body"))
    );
    let chunk_empty_early = encode(&make(BlobBody::Chunk {
        blob: blob(1, 10),
        sha256: sha(1),
        expires: 0,
        offset: 9,
        crc: 0,
        chunk: Bytes::new(),
    }));
    assert_eq!(
        BlobMessage::decode(&Bytes::from(chunk_empty_early)),
        Err(DecodeError::Malformed(
            "an empty chunk before the end of its body"
        ))
    );
    let mut chunk_short = encode(&make(BlobBody::Chunk {
        blob: blob(1, 100),
        sha256: sha(1),
        expires: 0,
        offset: 0,
        crc: 0,
        chunk: Bytes::from_static(b"abcd"),
    }));
    let n = chunk_short.len();
    chunk_short[n - 8..n - 4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(
        BlobMessage::decode(&Bytes::from(chunk_short.clone())),
        Err(DecodeError::Malformed("chunk longer than the message"))
    );
    chunk_short[n - 8..n - 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        BlobMessage::decode(&Bytes::from(chunk_short)),
        Err(DecodeError::Malformed("chunk longer than the message"))
    );

    // List: invalid after flag, max == 0, oversized count, count > bytes, unsorted/duplicate pins.
    let list_wire = encode(&make(BlobBody::List {
        after: None,
        max: 1,
        pins: Vec::new(),
    }));
    for bad_flag in 2u8..=255 {
        let mut frame = list_wire.clone();
        frame[head_len] = bad_flag;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
        );
    }
    assert_eq!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::List {
            after: None,
            max: 0,
            pins: Vec::new(),
        })))),
        Err(DecodeError::Malformed("a list that asks for no names"))
    );
    for bad_count in [1u32, 100, BlobMessage::MAX_PINS as u32] {
        let mut frame = list_wire.clone();
        let len = frame.len();
        frame[len - 4..].copy_from_slice(&bad_count.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("more positions than bytes"))
        );
    }
    let over_pins: Vec<(u32, u64)> = (0..=BlobMessage::MAX_PINS as u32).map(|p| (p, 1)).collect();
    assert!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::List {
            after: None,
            max: 1,
            pins: over_pins[..BlobMessage::MAX_PINS].to_vec(),
        }))))
        .is_ok()
    );
    assert_eq!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::List {
            after: None,
            max: 1,
            pins: over_pins,
        })))),
        Err(DecodeError::Malformed(
            "more positions than a list may carry"
        ))
    );
    for bad_pins in [vec![(4, 1), (3, 2)], vec![(4, 1), (4, 2)]] {
        assert_eq!(
            BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::List {
                after: None,
                max: 1,
                pins: bad_pins,
            })))),
            Err(DecodeError::Malformed("positions out of order"))
        );
    }

    // Names: invalid covers/end flags, oversized count, count > bytes, unsorted/duplicate entries.
    let names_wire = encode(&make(BlobBody::Names {
        covers: false,
        end: false,
        entries: Vec::new(),
    }));
    for offset in [head_len, head_len + 1] {
        for bad_flag in 2u8..=255 {
            let mut frame = names_wire.clone();
            frame[offset] = bad_flag;
            assert_eq!(
                BlobMessage::decode(&Bytes::from(frame)),
                Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
            );
        }
    }
    for bad_count in [1u32, 100, BlobMessage::MAX_NAMES as u32] {
        let mut frame = names_wire.clone();
        let len = frame.len();
        frame[len - 4..].copy_from_slice(&bad_count.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("more names than bytes"))
        );
    }
    let over_names: Vec<BlobName> = (0..=BlobMessage::MAX_NAMES as u64)
        .map(|len| BlobName {
            blob: blob(1, len),
            expires: 0,
        })
        .collect();
    assert!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::Names {
            covers: true,
            end: true,
            entries: over_names[..BlobMessage::MAX_NAMES].to_vec(),
        }))))
        .is_ok()
    );
    assert_eq!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::Names {
            covers: true,
            end: true,
            entries: over_names,
        })))),
        Err(DecodeError::Malformed("more names than a page may carry"))
    );
    for bad_entries in [
        vec![blob(2, 1), blob(1, 9)],
        vec![blob(2, 5), blob(2, 4)],
        vec![blob(2, 5), blob(2, 5)],
    ] {
        assert_eq!(
            BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::Names {
                covers: true,
                end: false,
                entries: bad_entries
                    .into_iter()
                    .map(|b| BlobName {
                        blob: b,
                        expires: 0,
                    })
                    .collect(),
            })))),
            Err(DecodeError::Malformed("names out of order"))
        );
    }

    // WholeCheck and WholeStatement reject nonce == 0.
    assert_eq!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::WholeCheck {
            nonce: 0,
            pin_lsn: 5,
        })))),
        Err(DecodeError::Malformed(
            "a wholeness check with a zero nonce"
        ))
    );
    assert_eq!(
        BlobMessage::decode(&Bytes::from(encode(&make(BlobBody::WholeStatement {
            nonce: 0,
        })))),
        Err(DecodeError::Malformed(
            "a wholeness statement with a zero nonce"
        ))
    );
}

#[test]
fn is_blob_and_log_message_decoder_partition_the_tag_space() {
    assert!(!BlobMessage::is_blob(&[]));
    for tag in 0u8..=255 {
        assert_eq!(BlobMessage::is_blob(&[tag]), tag >= BlobMessage::FIRST_TAG);
    }
    for version in Versions::KNOWN.lowest()..=Versions::KNOWN.highest() {
        for (tag, body) in sample_bodies() {
            let wire = Bytes::from(encode(&BlobMessage {
                cluster_id: 1,
                partition: 4,
                from: 0,
                epoch: 2,
                stint: 11,
                view: 3,
                ask: 9,
                body,
            }));
            assert_eq!(
                Message::decode_at(version, &wire),
                Err(DecodeError::UnknownTag(tag))
            );
        }
        let log_msg = Message::new(
            1,
            4,
            0,
            2,
            Body::Commit {
                commit: 10,
                commit_mem: 10,
                head: 12,
                round: 1,
            },
        );
        let mut wire = Vec::new();
        log_msg.encode_at(version, &mut wire).unwrap();
        assert!(!BlobMessage::is_blob(&wire));
        assert_eq!(
            BlobMessage::decode(&Bytes::from(wire)),
            Err(DecodeError::Malformed("not a blob message"))
        );
    }
}

#[test]
fn config_validate_enforces_link_frame_limit_and_every_bound() {
    let good = BlobConfig::new(1, 0, 0);
    assert_eq!(good.validate(), Ok(()));

    // cluster_id bounds: 0 refused, 1 and u64::MAX accepted.
    let mut c = good.clone();
    c.cluster_id = 0;
    assert_eq!(c.validate(), Err("the cluster id is 0"));
    c.cluster_id = 1;
    assert_eq!(c.validate(), Ok(()));
    c.cluster_id = u64::MAX;
    assert_eq!(c.validate(), Ok(()));

    // Every table/size bound: 0 refused, 1 accepted.
    let bounds: [fn(&mut BlobConfig) -> &mut usize; 10] = [
        |c| &mut c.chunk,
        |c| &mut c.window,
        |c| &mut c.incoming,
        |c| &mut c.offers,
        |c| &mut c.wanted,
        |c| &mut c.loads,
        |c| &mut c.taking,
        |c| &mut c.serving,
        |c| &mut c.names_page,
        |c| &mut c.partitions,
    ];
    for field in bounds {
        let mut c = good.clone();
        *field(&mut c) = 0;
        assert_eq!(c.validate(), Err("a bound is zero"));
        *field(&mut c) = 1;
        assert_eq!(c.validate(), Ok(()));
    }

    // Every timeout bound: 0 refused.
    let timeouts: [fn(&mut BlobConfig) -> &mut Nanos; 4] = [
        |c| &mut c.retry,
        |c| &mut c.pause,
        |c| &mut c.offer_timeout,
        |c| &mut c.load_timeout,
    ];
    for field in timeouts {
        let mut c = good.clone();
        *field(&mut c) = 0;
        assert_eq!(c.validate(), Err("a timeout is zero"));
    }

    // Timeout ordering boundaries.
    let mut c = good.clone();
    c.pause = c.retry;
    assert_eq!(c.validate(), Ok(()));
    c.pause = c.retry - 1;
    assert_eq!(
        c.validate(),
        Err("the pause is shorter than the wait for an answer")
    );

    let mut c = good.clone();
    c.offer_timeout = c.retry + 1;
    assert_eq!(c.validate(), Ok(()));
    c.offer_timeout = c.retry;
    assert_eq!(c.validate(), Err("a timeout leaves no time to ask twice"));

    let mut c = good.clone();
    c.load_timeout = c.retry + 1;
    assert_eq!(c.validate(), Ok(()));
    c.load_timeout = c.retry;
    assert_eq!(c.validate(), Err("a timeout leaves no time to ask twice"));

    // Link max_frame limit (bit 31 reserved for node frames).
    let mut c = good.clone();
    c.max_frame = 0;
    assert_eq!(
        c.validate(),
        Err("a chunk does not fit the largest message")
    );
    c.max_frame = (1usize << 31) - 1;
    assert_eq!(c.validate(), Ok(()));
    c.max_frame = 1usize << 31;
    assert_eq!(
        c.validate(),
        Err("the largest message is longer than a link can say")
    );
    c.max_frame = u32::MAX as usize + 1;
    assert_eq!(
        c.validate(),
        Err("the largest message is longer than a link can say")
    );
    c.max_frame = usize::MAX;
    assert_eq!(
        c.validate(),
        Err("the largest message is longer than a link can say")
    );

    // Exact minimum valid configuration: chunk=1, names_page=1, partitions=1 => max_frame=140.
    let mut min_valid = BlobConfig {
        cluster_id: 1,
        replica: 0,
        scope: 0,
        seed: 0,
        chunk: 1,
        window: 1,
        incoming: 1,
        max_frame: 140,
        offers: 1,
        wanted: 1,
        loads: 1,
        taking: 1,
        serving: 1,
        names_page: 1,
        partitions: 1,
        retry: 1,
        pause: 1,
        offer_timeout: 2,
        load_timeout: 2,
    };
    assert_eq!(min_valid.validate(), Ok(()));
    min_valid.max_frame = 139;
    assert_eq!(
        min_valid.validate(),
        Err("a chunk does not fit the largest message")
    );

    // Exact upper boundaries for chunk, names_page, and partitions against max_frame and wire caps.
    let mut c = good.clone();
    c.chunk = c.max_frame - BlobMessage::CHUNK_OVERHEAD;
    assert_eq!(c.validate(), Ok(()));
    c.chunk += 1;
    assert_eq!(
        c.validate(),
        Err("a chunk does not fit the largest message")
    );
    c.chunk = usize::MAX;
    assert_eq!(
        c.validate(),
        Err("a chunk does not fit the largest message")
    );

    let mut c = good.clone();
    c.names_page = BlobMessage::MAX_NAMES;
    assert_eq!(c.validate(), Ok(()));
    c.names_page += 1;
    assert_eq!(
        c.validate(),
        Err("a page holds more names than a message may carry")
    );
    c.names_page = 64;
    c.chunk = 1;
    c.partitions = 1;
    c.max_frame = BlobMessage::names_bytes(64);
    assert_eq!(c.validate(), Ok(()));
    c.max_frame -= 1;
    assert_eq!(
        c.validate(),
        Err("a page of names does not fit the largest message")
    );

    let mut c = good.clone();
    c.partitions = BlobMessage::MAX_PINS;
    assert_eq!(c.validate(), Ok(()));
    c.partitions += 1;
    assert_eq!(
        c.validate(),
        Err("more partitions than a list may carry positions for")
    );
    c.partitions = 64;
    c.chunk = 1;
    c.names_page = 1;
    c.max_frame = BlobMessage::list_bytes(64);
    assert_eq!(c.validate(), Ok(()));
    c.max_frame -= 1;
    assert_eq!(
        c.validate(),
        Err("a list's positions do not fit the largest message")
    );

    // Saturating size helpers never overflow.
    let mut big = good;
    big.chunk = usize::MAX;
    assert_eq!(big.chunk_frame(), usize::MAX);
    big.incoming = usize::MAX;
    big.window = usize::MAX;
    assert_eq!(big.asked_at_once(), usize::MAX);
}
