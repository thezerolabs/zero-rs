//! `fuzz_cluster_message`: the messages replicas send each other
//! ([`zr_cluster::Message`]).
//!
//! Arbitrary bytes are decoded. A message has one encoding and fills its
//! bytes exactly, so what decodes must encode back to the same bytes, and
//! the same bytes one short or with one more must not decode. The batches
//! and the snapshot chunk a message carries must be slices of the bytes it
//! was decoded from, not copies, and decoding must allocate no more than a
//! few times whatever the input holds: nothing is allocated before the
//! lengths it depends on are checked against the bytes there.

use bytes::Bytes;
use zr_cluster::{Body, GroupRecord, MarkedHeader, Members, Message, StorePosition, Versions};
use zr_core::{Lsn, Records};
use zr_wal::batch::{check_batch, encode_batch};

use crate::input::Script;
use crate::work::{Linear, counted};

/// What one decode may allocate: the headers of a Headers message, and the
/// buffer the batches are slices of, once it is shared.
const DECODE_ALLOCATIONS: Linear = Linear {
    base: 4,
    per_unit: 0,
};

/// Runs one input at every known peer protocol version.
pub fn run(data: &[u8]) {
    let bytes = Bytes::copy_from_slice(data);
    for version in Versions::KNOWN.lowest()..=Versions::KNOWN.highest() {
        let (decoded, allocations) = counted(|| Message::decode_at(version, &bytes));
        DECODE_ALLOCATIONS.check(
            "cluster message decode allocations",
            allocations,
            data.len() as u64,
        );
        let Ok(message) = decoded else {
            continue;
        };
        let mut again = Vec::with_capacity(data.len());
        message
            .encode_at(version, &mut again)
            .expect("a decoded message encodes at the same version");
        assert_eq!(
            again, data,
            "{message:?} at version {version} does not encode back to the bytes it was decoded from"
        );
        for slice in carried(&message) {
            let within = bytes.as_ptr_range();
            assert!(
                slice.is_empty()
                    || (within.contains(&slice.as_ptr()) && slice.as_ptr_range().end <= within.end),
                "{message:?} holds a copy of its bytes, not a slice of them"
            );
        }
        let short = bytes.slice(..bytes.len() - 1);
        assert!(
            Message::decode_at(version, &short).is_err(),
            "{message:?} decodes one byte short at version {version}"
        );
        let mut long = data.to_vec();
        long.push(0);
        assert!(
            Message::decode_at(version, &Bytes::from(long)).is_err(),
            "{message:?} decodes with a byte after it at version {version}"
        );
    }
}

/// The bytes a message carries as they came.
fn carried(message: &Message) -> Vec<&Bytes> {
    match &message.body {
        Body::Prepare { frame, .. }
        | Body::Repair {
            frame: Some(frame), ..
        } => vec![frame],
        Body::InstallSnap { chunk, .. } | Body::ArchiveSegReply { chunk, .. } => vec![chunk],
        Body::Epoch { record } => vec![record],
        Body::GossipPush { payload } | Body::GossipDiff { payload } => vec![payload],
        Body::GossipDigest { digest, .. } => vec![digest],
        _ => Vec::new(),
    }
}

/// A batch of two records, as the log stores it.
fn frame() -> Bytes {
    let mut records = Records::new();
    records.push(b"one");
    records.push(b"two");
    let mut out = Vec::new();
    encode_batch(&mut out, Lsn(5), 2, 77, &records);
    Bytes::from(out)
}

/// The seeds: a message of each kind, as the crate's own tests write them,
/// and messages one detail away from sound.
pub fn seeds() -> Vec<Vec<u8>> {
    let header = check_batch(&frame()).expect("a batch encoded here is sound");
    let bodies = [
        Body::Prepare {
            commit: 3,
            commit_mem: 3,
            want: 0,
            frame: frame(),
        },
        Body::PrepareOk {
            head: 6,
            hash: 99,
            round: 4,
            lease: 100_000_000,
            memory: 6,
            memory_hash: 99,
            low_water: 0,
            store: StorePosition::NONE,
        },
        Body::Commit {
            commit: 4,
            commit_mem: 4,
            head: 6,
            round: 2,
        },
        Body::StartViewChange,
        Body::DoViewChange {
            log_view: 1,
            commit: 2,
            head: 6,
            head_hash: 5,
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::StartView {
            commit: 2,
            head: 6,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::HeadersRequest { after: 4 },
        Body::Headers {
            normal: true,
            log_view: 2,
            head: 6,
            head_hash: 8,
            after: 4,
            after_hash: 77,
            base: 3,
            base_hash: 41,
            headers: vec![MarkedHeader::plain(header), MarkedHeader::plain(header)],
        },
        Body::RepairRequest { first: 5, hash: 9 },
        Body::Repair {
            first: 5,
            hash: 9,
            base: 0,
            frame: Some(frame()),
        },
        Body::Repair {
            first: 5,
            hash: 9,
            base: 11,
            frame: None,
        },
        Body::Recovery { nonce: 12 },
        Body::RecoveryResponse {
            nonce: 12,
            commit: 3,
            head: 6,
            incarnation: 0,
            incarnation_at: 0,
            normal: true,
            log_view: 0,
            head_hash: 0,
        },
        Body::InstallSnap {
            snap_lsn: 40,
            total_len: 100,
            base: 38,
            base_hash: 0xabc,
            offset: 64,
            crc: 0x1234_5678,
            chunk: Bytes::from_static(b"thirty-six bytes of a snapshot file"),
        },
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 4096,
        },
        Body::PreVote { nonce: 7 },
        Body::PreVoteAnswer {
            nonce: 7,
            yes: true,
        },
    ];
    let version = Versions::RELEASED.highest();
    let lowest = Versions::KNOWN.lowest();
    let mut seeds = Vec::new();
    for body in &bodies {
        let message = Message::new(0x5eed, 3, 1, 2, body.clone());
        let mut bytes = Vec::new();
        message
            .encode_at(version, &mut bytes)
            .expect("seed encodes at the released version");
        seeds.push(bytes);
    }
    // A Headers message with a header that names no positions, an unknown
    // kind, a flag of 2, and a chunk past the end of its snapshot.
    let mut zero_count = seeds[7].clone();
    let first_header = zero_count.len() - 2 * 37;
    zero_count[first_header + 8..first_header + 12].fill(0);
    seeds.push(zero_count);
    let mut unknown = seeds[3].clone();
    unknown[0] = 24;
    seeds.push(unknown);
    let mut flag = seeds[16].clone();
    *flag
        .last_mut()
        .expect("a pre-vote answer ends with its flag") = 2;
    seeds.push(flag);
    let mut past = seeds[13].clone();
    past[35 + 8..35 + 16].copy_from_slice(&90u64.to_le_bytes());
    seeds.push(past);
    seeds.push(Script::new().byte(8).raw(&[0; 22]).byte(1).build());
    // Version 1 encodings of each revised message, with absent defaults.
    for idx in [0, 1, 2, 4, 5, 12] {
        let message = Message::new(0x5eed, 3, 1, 2, bodies[idx].clone());
        let mut bytes = Vec::new();
        message
            .encode_at(lowest, &mut bytes)
            .expect("revised default seed encodes at version 1");
        seeds.push(bytes);
    }
    // Populated version 2 encodings of each revised message.
    let v2_populated = [
        Body::Prepare {
            commit: 3,
            commit_mem: 9,
            want: 3,
            frame: frame(),
        },
        Body::PrepareOk {
            head: 6,
            hash: 99,
            round: 4,
            lease: 100_000_000,
            memory: 12,
            memory_hash: 0xfeed_face_cafe_beef,
            low_water: 5,
            store: StorePosition {
                applied: 10,
                runs_owed: 2,
                sealed_boundary: 7,
                sealed_position: 11,
                seal_hash: [0x5a; 16],
                flags: StorePosition::FLAG_RECEIVING | StorePosition::FLAG_HAS_TABLES,
            },
        },
        Body::Commit {
            commit: 4,
            commit_mem: 8,
            head: 6,
            round: 2,
        },
        Body::DoViewChange {
            log_view: 1,
            commit: 2,
            head: 4,
            head_hash: 0,
            whole: false,
            flags: Body::DVC_FLAGS_MASK,
            q_rec: 3,
            incarnation: 42,
            incarnation_at: 1_700_000_000_123,
        },
        Body::StartView {
            commit: 2,
            head: 6,
            incarnation: 42,
            incarnation_at: 1_700_000_000_123,
        },
        Body::RecoveryResponse {
            nonce: 12,
            commit: 3,
            head: 6,
            incarnation: 42,
            incarnation_at: 1_700_000_000_123,
            normal: false,
            log_view: 7,
            head_hash: 0x0102_0304_0506_0708,
        },
        Body::Epoch {
            record: GroupRecord {
                epoch: 2,
                q: 15,
                hash: 0xfeed_face,
                first_view: 4,
                members: Members::formation(3).expect("formation of 3 is valid"),
            }
            .to_bytes(),
        },
        Body::ArchiveSegRequest {
            first_lsn: 1,
            incarnation: 7,
            offset: 64,
            max_bytes: 65_536,
            digest: [0x22; 32],
        },
        Body::ArchiveSegReply {
            first_lsn: 1,
            incarnation: 7,
            total_len: 128,
            offset: 64,
            digest: [0x22; 32],
            found: true,
            chunk: Bytes::from_static(b"archive-segment-chunk"),
        },
        Body::ArchiveSegReply {
            first_lsn: 1,
            incarnation: 7,
            total_len: 0,
            offset: 0,
            digest: [0u8; 32],
            found: false,
            chunk: Bytes::new(),
        },
        Body::GossipPush {
            payload: Bytes::from_static(b"gossip-push-seed"),
        },
        Body::GossipDigest {
            partitions: 16,
            digest: Bytes::from(vec![0u8; zr_core::placement::digest_len(16)]),
        },
        Body::GossipDiff {
            payload: Bytes::from_static(b"gossip-diff-seed"),
        },
        Body::LowWater { low_water: 42 },
    ];
    for body in v2_populated {
        let message = Message::new(0x5eed, 3, 1, 2, body);
        let mut bytes = Vec::new();
        message
            .encode_at(version, &mut bytes)
            .expect("populated seed encodes at version 2");
        seeds.push(bytes);
    }
    // Damaged version 2 messages with reserved flag bits set, archive reply
    // chunk extending past total_len, or malformed gossip frames.
    let mut bad_store_flags = seeds[1].clone();
    *bad_store_flags
        .last_mut()
        .expect("a version 2 PrepareOk ends with store flags") = 1 << 2;
    seeds.push(bad_store_flags);
    let mut bad_dvc_flags = seeds[4].clone();
    bad_dvc_flags[68] = 1 << 3;
    seeds.push(bad_dvc_flags);
    let mut bad_archive_reply = seeds[36].clone();
    bad_archive_reply[51..59].copy_from_slice(&70u64.to_le_bytes());
    seeds.push(bad_archive_reply);
    let mut bad_gossip_push = seeds[38].clone();
    bad_gossip_push.truncate(39);
    bad_gossip_push[35..39].fill(0);
    seeds.push(bad_gossip_push);
    let mut bad_gossip_digest = seeds[39].clone();
    bad_gossip_digest[35..39].fill(0);
    seeds.push(bad_gossip_digest);
    let mut bad_gossip_diff = seeds[40].clone();
    bad_gossip_diff.truncate(39);
    bad_gossip_diff[35..39].fill(0);
    seeds.push(bad_gossip_diff);
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The damaged seeds are what they say: each is refused for its own
    /// reason.
    #[test]
    fn the_damaged_seeds_are_refused_for_their_reasons() {
        let version = Versions::RELEASED.highest();
        let seeds = seeds();
        let refused = |at: usize| {
            Message::decode_at(version, &Bytes::from(seeds[at].clone()))
                .expect_err("a damaged seed")
        };
        assert_eq!(
            refused(17),
            zr_cluster::DecodeError::Malformed("a header names no positions")
        );
        assert_eq!(refused(18), zr_cluster::DecodeError::UnknownTag(24));
        assert_eq!(
            refused(19),
            zr_cluster::DecodeError::Malformed("a flag is neither 0 nor 1")
        );
        assert_eq!(
            refused(20),
            zr_cluster::DecodeError::Malformed("a chunk past the end of its snapshot")
        );
        assert_eq!(
            refused(21),
            zr_cluster::DecodeError::Malformed("message cut short")
        );
        assert_eq!(
            refused(42),
            zr_cluster::DecodeError::Malformed("reserved flag bits are set")
        );
        assert_eq!(
            refused(43),
            zr_cluster::DecodeError::Malformed("reserved flag bits are set")
        );
        assert_eq!(
            refused(44),
            zr_cluster::DecodeError::Malformed(
                "an ArchiveSegReply chunk past the end of its segment"
            )
        );
        assert_eq!(
            refused(45),
            zr_cluster::DecodeError::Malformed("a GossipPush with empty payload")
        );
        assert_eq!(
            refused(46),
            zr_cluster::DecodeError::Malformed("a GossipDigest with invalid partition count")
        );
        assert_eq!(
            refused(47),
            zr_cluster::DecodeError::Malformed("a GossipDiff with empty payload")
        );
    }
}
