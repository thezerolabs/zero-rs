//! Tests for blob wire messages (35-byte group header) and `BlobConfig::validate`.

use bytes::Bytes;
use zero_rs_cluster::{BlobBody, BlobConfig, BlobMessage, DecodeError};
use zr_core::BlobRef;

fn raw_none_frame(
    tag: u8,
    cluster_id: u64,
    partition: u32,
    from: u16,
    epoch: u32,
    stint: u64,
    view: u64,
    ask: u64,
    blob: BlobRef,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(35 + 8 + 40);
    out.push(tag);
    out.extend_from_slice(&cluster_id.to_le_bytes());
    out.extend_from_slice(&partition.to_le_bytes());
    out.extend_from_slice(&from.to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&stint.to_le_bytes());
    out.extend_from_slice(&view.to_le_bytes());
    out.extend_from_slice(&ask.to_le_bytes());
    out.extend_from_slice(&blob.hash);
    out.extend_from_slice(&blob.len.to_le_bytes());
    out
}

#[test]
fn encoded_blob_message_uses_the_35_byte_group_header() {
    let blob = BlobRef {
        hash: [3; 32],
        len: 44,
    };
    let raw = raw_none_frame(68, 7, 42, 0x0201, 0, 0, 0, 0x1122_3344_5566_7788, blob);
    assert_eq!(raw.len(), 83);
    let decoded = BlobMessage::decode(&Bytes::from(raw.clone())).expect("35-byte header decodes");
    assert_eq!(decoded.cluster_id, 7);
    assert_eq!(decoded.from, 0x0201);
    assert_eq!(decoded.ask, 0x1122_3344_5566_7788);
    assert_eq!(decoded.body, BlobBody::None { blob });

    let mut reencoded = Vec::new();
    decoded.encode(&mut reencoded);
    assert_eq!(reencoded, raw);
}

#[test]
fn size_helpers_account_for_the_35_byte_header() {
    assert_eq!(BlobMessage::CHUNK_OVERHEAD, 139);
    assert_eq!(BlobMessage::list_bytes(0), 92);
    assert_eq!(BlobMessage::list_bytes(3), 92 + 3 * 12);
    assert_eq!(BlobMessage::names_bytes(0), 49);
    assert_eq!(BlobMessage::names_bytes(5), 49 + 5 * 48);
    assert_eq!(BlobMessage::list_bytes(usize::MAX), usize::MAX);
    assert_eq!(BlobMessage::names_bytes(usize::MAX), usize::MAX);
}

#[test]
fn decode_refuses_short_header_wrong_tag_and_nonzero_reserved_fields() {
    let blob = BlobRef {
        hash: [5; 32],
        len: 12,
    };
    let good = raw_none_frame(68, 9, 17, 4, 0, 0, 0, 88, blob);

    for cut in 0..43 {
        assert_eq!(
            BlobMessage::decode(&Bytes::copy_from_slice(&good[..cut])),
            Err(DecodeError::Malformed("message cut short")),
            "cut at {cut}"
        );
    }

    for tag in (0..64).chain(71..=255) {
        let mut frame = good.clone();
        frame[0] = tag;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("not a blob message")),
            "tag {tag}"
        );
    }

    for at in 15..19 {
        let mut frame = good.clone();
        frame[at] = 1;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("a blob message that names an epoch")),
            "epoch byte {at}"
        );
    }
    for at in 19..27 {
        let mut frame = good.clone();
        frame[at] = 1;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("a blob message that names a stint")),
            "stint byte {at}"
        );
    }
    for at in 27..35 {
        let mut frame = good.clone();
        frame[at] = 1;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(frame)),
            Err(DecodeError::Malformed("a blob message that names a view")),
            "view byte {at}"
        );
    }
}

#[test]
fn config_validate_enforces_link_frame_limit_and_every_bound() {
    let good = BlobConfig::new(1, 0, 0);
    assert_eq!(good.validate(), Ok(()));

    let mut c = good.clone();
    c.max_frame = (1usize << 31) - 1;
    assert_eq!(c.validate(), Ok(()));
    c.max_frame = 1usize << 31;
    assert_eq!(
        c.validate(),
        Err("the largest message is longer than a link can say")
    );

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
}
