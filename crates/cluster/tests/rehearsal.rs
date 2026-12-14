//! The version of the peer protocol made up for the tests of a group whose
//! nodes speak different versions. A process knows it only once a test has
//! asked for it, as this one does, in a process of its own: a test of what
//! a build knows unasked runs in another.

use bytes::Bytes;
use zero_rs_cluster::{Body, DecodeError, GroupRecord, Members, Message, StorePosition, Versions};

/// One message of each tag.
fn every_tag() -> Vec<Body> {
    let frame = Bytes::from_static(b"frame");
    vec![
        Body::Prepare {
            commit: 3,
            commit_mem: 3,
            want: 0,
            frame: frame.clone(),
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
        Body::DoViewChange {
            log_view: 1,
            commit: 2,
            head: 4,
            head_hash: 0,
            whole: false,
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
            headers: Vec::new(),
        },
        Body::RepairRequest { first: 5, hash: 9 },
        Body::Repair {
            first: 5,
            hash: 9,
            base: 11,
            frame: Some(frame),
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
            chunk: Bytes::from_static(b"chunk"),
        },
        Body::SnapRequest {
            snap_lsn: 40,
            offset: 64,
        },
        Body::PreVote { nonce: 13 },
        Body::PreVoteAnswer {
            nonce: 13,
            yes: true,
        },
        Body::Epoch {
            record: GroupRecord {
                epoch: 2,
                q: 10,
                hash: 0x1234,
                first_view: 3,
                members: Members::formation(3).unwrap(),
            }
            .to_bytes(),
        },
        Body::ArchiveSegRequest {
            first_lsn: 1,
            incarnation: 7,
            offset: 0,
            max_bytes: 65_536,
            digest: [0x11; 32],
        },
        Body::ArchiveSegReply {
            first_lsn: 1,
            incarnation: 7,
            total_len: 128,
            offset: 0,
            digest: [0x11; 32],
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
            payload: Bytes::from_static(b"gossip-push"),
        },
        Body::GossipDigest {
            partitions: 16,
            digest: Bytes::from(vec![0u8; zr_core::placement::digest_len(16)]),
        },
        Body::GossipDiff {
            payload: Bytes::from_static(b"gossip-diff"),
        },
        Body::LowWater { low_water: 42 },
    ]
}

#[test]
fn at_the_rehearsed_version_an_acknowledgement_is_longer_and_neither_version_reads_the_other() {
    let newest_known = Versions::KNOWN.highest();
    let rehearsed_version = Versions::rehearse();
    assert_eq!(rehearsed_version, newest_known + 1);
    assert_eq!(Versions::known().highest(), rehearsed_version);
    assert!(!Versions::RELEASED.contains(rehearsed_version));
    let newest_version = Versions::RELEASED.highest();
    for body in every_tag() {
        let m = Message::new(7, 3, 2, 9, body);
        let (mut newest, mut rehearsed) = (Vec::new(), Vec::new());
        m.encode_at(newest_version, &mut newest).unwrap();
        m.encode_at(rehearsed_version, &mut rehearsed).unwrap();
        let (newest, rehearsed) = (Bytes::from(newest), Bytes::from(rehearsed));
        assert_eq!(
            Message::decode_at(rehearsed_version, &rehearsed).as_ref(),
            Ok(&m)
        );
        if !matches!(m.body, Body::PrepareOk { .. }) {
            // Every other message is the same at both versions.
            assert_eq!(newest, rehearsed, "{m:?}");
            continue;
        }
        assert_eq!(rehearsed.len(), newest.len() + 8);
        assert_eq!(
            Message::decode_at(newest_version, &rehearsed),
            Err(DecodeError::Malformed("bytes after the message"))
        );
        assert_eq!(
            Message::decode_at(rehearsed_version, &newest),
            Err(DecodeError::Malformed("message cut short"))
        );
        let mut wrong = rehearsed.to_vec();
        let n = wrong.len();
        wrong[n - 1] ^= 1;
        assert!(Message::decode_at(rehearsed_version, &Bytes::from(wrong)).is_err());
    }
}
