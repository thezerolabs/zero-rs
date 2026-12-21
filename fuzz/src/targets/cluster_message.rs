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
use zr_cluster::{
    AddressUse, Body, Boot, ChangeKind, Config, DiskDone, EntryBody, Found, GroupRecord,
    MarkedHeader, Member, MemberAddress, Members, Message, Output, Replica, Role, StorePosition,
    Versions, encode_group_entry_batch, encode_incarnation_entry_batch,
    parse_incarnation_batch_body, parse_marked_batch_body,
};
use zr_core::placement::{
    Address, Digest, Entries, Entry, Member as PlacementMember, Table, USE_CLIENT, USE_PEER,
};
use zr_core::record::IncarnationBody;
use zr_core::{Lsn, Records, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::{BatchHeader, check_batch, encode_batch};

use crate::input::Script;
use crate::work::{Linear, counted};

/// What one decode may allocate: the headers of a Headers message, and the
/// buffer the batches are slices of, once it is shared.
const DECODE_ALLOCATIONS: Linear = Linear {
    base: 4,
    per_unit: 0,
};

/// Checks carried payload decoders outside envelope allocation counting so
/// `DECODE_ALLOCATIONS` stays strictly scoped to `Message::decode_at`.
fn check_carried_payloads(message: &Message) {
    match &message.body {
        Body::GossipPush { payload } | Body::GossipDiff { payload } => {
            if let Ok(entries) = Entries::decode(payload) {
                let again = entries.encode();
                assert_eq!(
                    Entries::decode(&again).expect("re-encoded gossip entries decode"),
                    entries
                );
            }
        }
        Body::GossipDigest {
            digest, partitions, ..
        } => {
            // `Message::decode_at` already validated `check_gossip_digest_wire`
            // (partitions in 1..=MAX_PARTITIONS and `digest.len() == digest_len(partitions)`
            // <= GOSSIP_MAX_PAYLOAD_BYTES).
            let decoded = Digest::decode(digest, *partitions)
                .expect("check_gossip_digest_wire accepted digest");
            let again = decoded.encode();
            assert_eq!(
                Digest::decode(&again, *partitions).expect("re-encoded gossip digest decodes"),
                decoded
            );
        }
        Body::Prepare { frame, .. }
        | Body::Repair {
            frame: Some(frame), ..
        } => {
            let _ = parse_marked_batch_body(frame);
            let _ = parse_incarnation_batch_body(frame);
        }
        Body::Epoch { record } => {
            let rec = GroupRecord::decode(record).expect("check_wire accepted record");
            let mut again = Vec::with_capacity(record.len());
            rec.encode(&mut again);
            assert_eq!(
                again,
                record.as_ref(),
                "GroupRecord does not re-encode identically"
            );
        }
        _ => {}
    }
}

/// Dispatches raw bytes directly to each carried payload decoder so the fuzzer
/// can mutate payload bytes without outer envelope framing friction.
fn fuzz_raw_payload(data: &[u8]) {
    let Some((&tag, rest)) = data.split_first() else {
        return;
    };
    match tag % 5 {
        0 => {
            if let Ok(entries) = Entries::decode(rest) {
                let again = entries.encode();
                assert_eq!(
                    Entries::decode(&again).expect("re-encoded raw entries decode"),
                    entries
                );
            }
        }
        1 => {
            if rest.len() >= 4 {
                let raw_partitions = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let partitions = raw_partitions.min(4096);
                let digest_bytes = &rest[4..];
                if let Ok(decoded) = Digest::decode(digest_bytes, partitions) {
                    let again = decoded.encode();
                    assert_eq!(
                        Digest::decode(&again, partitions).expect("re-encoded raw digest decodes"),
                        decoded
                    );
                }
            }
        }
        2 => {
            let _ = parse_marked_batch_body(rest);
        }
        3 => {
            let _ = parse_incarnation_batch_body(rest);
        }
        _ => {
            if GroupRecord::check_wire(rest).is_ok() {
                let rec = GroupRecord::decode(rest).expect("check_wire accepted raw record");
                let mut again = Vec::with_capacity(rest.len());
                rec.encode(&mut again);
                assert_eq!(
                    again, rest,
                    "raw GroupRecord does not re-encode identically"
                );
            }
        }
    }
}

const FUZZ_CLUSTER: u64 = 0x5eed;

fn drain_disk_done(replica: &mut Replica, out: &mut Vec<Output>) {
    loop {
        let count = out.iter().filter(|o| matches!(o, Output::Disk(_))).count();
        out.clear();
        if count == 0 {
            break;
        }
        for _ in 0..count {
            replica.disk_done(10, DiskDone::Done, out);
        }
    }
}

fn make_fuzz_boot(superblock: Option<SuperblockState>) -> Boot {
    let h1 = BatchHeader {
        first: Lsn(1),
        count: 1,
        view: 0,
        parent: 0,
        body_len: 0,
        body_crc: 0,
    };
    let sb = superblock.map(|mut s| {
        s.cluster_id = FUZZ_CLUSTER;
        s.commit_lsn = Lsn(1);
        s.commit_chain_hash = h1.hash();
        s
    });
    Boot {
        superblock: sb,
        area: None,
        batches: vec![Found {
            first: 1,
            header: Some(h1),
            intact: true,
            marked: false,
        }],
        repairs: true,
    }
}

fn make_fuzz_replica_in_status(kind: u8) -> Replica {
    let mut cfg = Config::new(FUZZ_CLUSTER, 0, 0, 3, 5);
    cfg.snapshot_window = 4;
    cfg.snapshot_chunk = 64;
    let mut out = Vec::new();
    match kind {
        0 => {
            // Normal primary (node 0 starts at view 2 and wins view 3 after the
            // startup promise window expires).
            let sb = SuperblockState {
                view: 2,
                voted_view: 2,
                ..SuperblockState::default()
            };
            let mut r = Replica::new(cfg.clone(), make_fuzz_boot(Some(sb)), 0, &mut out)
                .expect("primary replica starts");
            drain_disk_done(&mut r, &mut out);
            let after_promise = cfg.election_timeout.saturating_mul(10);
            let h1_hash = BatchHeader {
                first: Lsn(1),
                count: 1,
                view: 0,
                parent: 0,
                body_len: 0,
                body_crc: 0,
            }
            .hash();
            for from in [1u16, 2u16] {
                r.receive(
                    after_promise,
                    Message::new(
                        FUZZ_CLUSTER,
                        0,
                        from,
                        3,
                        Body::DoViewChange {
                            log_view: 2,
                            commit: 1,
                            head: 1,
                            head_hash: h1_hash,
                            whole: true,
                            flags: 0,
                            q_rec: 0,
                            incarnation: 0,
                            incarnation_at: 0,
                        },
                    ),
                    &mut out,
                );
                drain_disk_done(&mut r, &mut out);
            }
            assert_eq!(r.role(), Role::Primary);
            r.snapshot_saved(Lsn(1));
            r
        }
        1 => {
            // Normal backup (node 1 leads view 1).
            let mut r = Replica::new(
                cfg,
                make_fuzz_boot(Some(SuperblockState::default())),
                0,
                &mut out,
            )
            .expect("backup replica starts");
            drain_disk_done(&mut r, &mut out);
            r.receive(
                1,
                Message::new(
                    FUZZ_CLUSTER,
                    0,
                    1,
                    1,
                    Body::Commit {
                        commit: 1,
                        commit_mem: 1,
                        head: 1,
                        round: 1,
                    },
                ),
                &mut out,
            );
            drain_disk_done(&mut r, &mut out);
            assert_eq!(r.role(), Role::Backup);
            r.snapshot_saved(Lsn(1));
            r
        }
        2 => {
            // ViewChange.
            let mut r = Replica::new(
                cfg,
                make_fuzz_boot(Some(SuperblockState::default())),
                0,
                &mut out,
            )
            .expect("view-change replica starts");
            drain_disk_done(&mut r, &mut out);
            assert_eq!(r.role(), Role::ViewChange);
            r.snapshot_saved(Lsn(1));
            r
        }
        3 => {
            // Recovering.
            let mut r = Replica::new(cfg, make_fuzz_boot(None), 0, &mut out)
                .expect("recovering replica starts");
            assert_eq!(r.role(), Role::Recovering);
            r.snapshot_saved(Lsn(1));
            r
        }
        4 => {
            // Crossing (enter epoch 1 via a valid higher-epoch notice).
            let mut r = Replica::new(
                cfg,
                make_fuzz_boot(Some(SuperblockState::default())),
                0,
                &mut out,
            )
            .expect("crossing replica starts");
            drain_disk_done(&mut r, &mut out);
            let rec = GroupRecord {
                epoch: 1,
                q: 2,
                hash: 0x1234_5678,
                first_view: 3,
                members: Members::formation(3).expect("formation of 3"),
            };
            r.receive(
                1,
                Message::in_epoch(
                    FUZZ_CLUSTER,
                    0,
                    1,
                    1,
                    0,
                    0,
                    Body::Epoch {
                        record: rec.to_bytes(),
                    },
                ),
                &mut out,
            );
            r.snapshot_saved(Lsn(1));
            r
        }
        _ => {
            // Stopped (fail the initial superblock disk op).
            let mut r = Replica::new(
                cfg,
                make_fuzz_boot(Some(SuperblockState::default())),
                0,
                &mut out,
            )
            .expect("stopped replica starts");
            r.receive(
                1,
                Message::new(
                    FUZZ_CLUSTER,
                    0,
                    1,
                    1,
                    Body::Commit {
                        commit: 1,
                        commit_mem: 1,
                        head: 1,
                        round: 1,
                    },
                ),
                &mut out,
            );
            if out.iter().any(|o| matches!(o, Output::Disk(_))) {
                out.clear();
                r.disk_done(2, DiskDone::Failed, &mut out);
            }
            assert_eq!(r.role(), Role::Stopped);
            r.snapshot_saved(Lsn(1));
            r
        }
    }
}

/// Feeds both the original decoded message and a re-addressed copy matching
/// each replica's cluster/partition/member/epoch/view into `Replica::receive`.
fn feed_replica_statuses(message: &Message) {
    let mut out = Vec::new();
    for kind in 0..6u8 {
        let mut replica = make_fuzz_replica_in_status(kind);
        out.clear();
        replica.receive(100, message.clone(), &mut out);

        let readdressed = Message::in_epoch(
            FUZZ_CLUSTER,
            0,
            1,
            0,
            0,
            replica.view(),
            message.body.clone(),
        );
        out.clear();
        replica.receive(101, readdressed, &mut out);
    }
}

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
        check_carried_payloads(&message);
        feed_replica_statuses(&message);
    }
    fuzz_raw_payload(data);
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

    // Valid payload seeds appended after index 47 so existing index assertions
    // remain stable.
    let valid_members = {
        let make = |node: u16, stint: u64, peer: &str, client: &str| {
            Member::new(
                node,
                stint,
                vec![
                    MemberAddress::new(AddressUse::Peer, peer).expect("valid peer address"),
                    MemberAddress::new(AddressUse::Client, client).expect("valid client address"),
                ],
            )
            .expect("valid member")
        };
        Members::from_vec(vec![
            make(0, 1, "node0:7100", "node0:8100"),
            make(1, 2, "node1:7101", "node1:8101"),
            make(2, 3, "node2:7102", "node2:8102"),
        ])
        .expect("valid 3-member group")
    };
    let valid_entries_bytes = {
        let mut table = Table::new(16).expect("valid table");
        let entry = Entry::new(
            3,
            2,
            1,
            Some(5),
            Some(0),
            vec![
                PlacementMember::new(
                    0,
                    1,
                    vec![
                        Address::new(USE_PEER, "node0:7100").expect("peer addr"),
                        Address::new(USE_CLIENT, "node0:8100").expect("client addr"),
                    ],
                )
                .expect("placement member"),
            ],
        )
        .expect("valid placement entry");
        let _ = table.merge(entry, zr_core::placement::Source::Own);
        let empty = Table::new(16).expect("valid empty table").digest(0);
        table.answer(&empty).encode()
    };
    let valid_digest_bytes = {
        let mut table = Table::new(16).expect("valid table");
        let entry = Entry::new(
            1,
            1,
            0,
            Some(1),
            Some(0),
            vec![
                PlacementMember::new(
                    0,
                    0,
                    vec![Address::new(USE_PEER, "node0:7100").expect("peer addr")],
                )
                .expect("placement member"),
            ],
        )
        .expect("valid entry");
        let _ = table.merge(entry, zr_core::placement::Source::Own);
        table.digest(1).encode()
    };
    let valid_epoch_bytes = GroupRecord {
        epoch: 1,
        q: 10,
        hash: 0x0102_0304_0506_0708,
        first_view: 3,
        members: valid_members.clone(),
    }
    .to_bytes();
    let marked_frame = {
        let mut out = Vec::new();
        let body = EntryBody {
            kind: ChangeKind::Add,
            epoch: 1,
            first_view: 5,
            members: valid_members,
        };
        encode_group_entry_batch(&mut out, 10, 4, 0xaaaa, Timestamp(1_700_000_000), &body)
            .expect("marked batch encodes");
        out
    };
    let incarnation_frame = {
        let mut out = Vec::new();
        let body = IncarnationBody {
            incarnation: 1,
            boundary: Lsn(9),
            hash: 0xbbbb,
            decided_at: 1_700_000_000_123,
        };
        encode_incarnation_entry_batch(&mut out, 10, 4, 0xbbbb, Timestamp(1_700_000_000), body)
            .expect("incarnation batch encodes");
        out
    };
    for body in [
        Body::GossipPush {
            payload: Bytes::from(valid_entries_bytes.clone()),
        },
        Body::GossipDigest {
            partitions: 16,
            digest: Bytes::from(valid_digest_bytes.clone()),
        },
        Body::Epoch {
            record: valid_epoch_bytes.clone(),
        },
        Body::Prepare {
            commit: 9,
            commit_mem: 9,
            want: 0,
            frame: Bytes::from(marked_frame.clone()),
        },
        Body::Prepare {
            commit: 9,
            commit_mem: 9,
            want: 0,
            frame: Bytes::from(incarnation_frame.clone()),
        },
    ] {
        let message = Message::new(0x5eed, 3, 1, 2, body);
        let mut bytes = Vec::new();
        message
            .encode_at(version, &mut bytes)
            .expect("valid payload seed encodes");
        seeds.push(bytes);
    }
    // Direct raw-payload seeds using tags 250..=254 (mod 5 == 0..=4) so all
    // five raw decoder branches are covered immediately.
    let mut raw_entries = vec![250u8];
    raw_entries.extend_from_slice(&valid_entries_bytes);
    seeds.push(raw_entries);
    let mut raw_digest = vec![251u8];
    raw_digest.extend_from_slice(&16u32.to_le_bytes());
    raw_digest.extend_from_slice(&valid_digest_bytes);
    seeds.push(raw_digest);
    let mut raw_marked = vec![252u8];
    raw_marked.extend_from_slice(&marked_frame);
    seeds.push(raw_marked);
    let mut raw_inc = vec![253u8];
    raw_inc.extend_from_slice(&incarnation_frame);
    seeds.push(raw_inc);
    let mut raw_epoch = vec![254u8];
    raw_epoch.extend_from_slice(&valid_epoch_bytes);
    seeds.push(raw_epoch);
    // Offset overflow seed for SnapRequest.
    let overflow_snap_req = Message::new(
        0x5eed,
        3,
        1,
        2,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: u64::MAX,
        },
    );
    let mut overflow_bytes = Vec::new();
    overflow_snap_req
        .encode_at(version, &mut overflow_bytes)
        .expect("overflow SnapRequest seed encodes");
    seeds.push(overflow_bytes);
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

    #[test]
    fn valid_payload_seeds_decode_through_inner_decoders() {
        let version = Versions::RELEASED.highest();
        let corpus = seeds();
        assert_eq!(corpus.len(), 59);

        let decode_ok = |idx: usize| {
            Message::decode_at(version, &Bytes::from(corpus[idx].clone())).expect("valid seed")
        };
        match decode_ok(48).body {
            Body::GossipPush { payload } => {
                let entries = Entries::decode(&payload).expect("valid Entries");
                assert_eq!(entries.entries().len(), 1);
            }
            other => panic!("expected GossipPush, got {other:?}"),
        }
        match decode_ok(49).body {
            Body::GossipDigest {
                partitions, digest, ..
            } => {
                let d = Digest::decode(&digest, partitions).expect("valid Digest");
                assert_eq!(d.partitions(), 16);
                assert_eq!(d.resume(), 1);
            }
            other => panic!("expected GossipDigest, got {other:?}"),
        }
        match decode_ok(50).body {
            Body::Epoch { record } => {
                let rec = GroupRecord::decode(&record).expect("valid GroupRecord");
                assert_eq!(rec.epoch, 1);
                assert_eq!(rec.members.len(), 3);
            }
            other => panic!("expected Epoch, got {other:?}"),
        }
        match decode_ok(51).body {
            Body::Prepare { frame, .. } => {
                let (_, _, entry) = parse_marked_batch_body(&frame).expect("valid marked Prepare");
                assert_eq!(entry.epoch, 1);
            }
            other => panic!("expected marked Prepare, got {other:?}"),
        }
        match decode_ok(52).body {
            Body::Prepare { frame, .. } => {
                let (_, _, inc) =
                    parse_incarnation_batch_body(&frame).expect("valid incarnation Prepare");
                assert_eq!(inc.incarnation, 1);
            }
            other => panic!("expected incarnation Prepare, got {other:?}"),
        }
        for seed in &corpus {
            run(seed);
        }
    }
}
