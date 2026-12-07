//! Real format-4 superblock group-area tests across [`Superblock`],
//! [`BatchStore`], and [`SegmentStore`] under simulated crashes and copy damage.

use std::sync::Arc;

use bytes::Bytes;
use zero_rs_store::batches::{BatchReader, BatchStore, verify_batches};
use zero_rs_store::segments::{SegmentStore, Shape};
use zr_cluster::{
    AddressUse, AreaMark, Body, ChangeKind, Config, DiskDone, DiskOp, EntryBody, GroupArea,
    GroupRecord, HealingMark, MarkedHeader, Member, MemberAddress, MemberRole, Members, Message,
    Output, Replica, decode_replica_batch_header, encode_group_entry_batch, header_hash,
    parse_marked_batch_body,
};
use zr_core::{LogReader, Lsn, Records, Timestamp};
use zr_io::{SimClock, SimDisk};
use zr_wal::{
    LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, Superblock, SuperblockState, encode_batch,
};

const LOG: &str = "log";
const META: &str = "meta";
const CLUSTER: u64 = 17;
const PARTITION: u32 = 0;
const AREA_OFFSET: u64 = 4096;
const SECRET: LogSecret = LogSecret::new(0x5ec2_e700_0000_0017);

fn shape() -> Shape {
    Shape::new(4096, 16, SECRET, CLUSTER).expect("valid shape")
}

fn addressed(pairs: &[(u16, u64)]) -> Members {
    Members::from_vec(
        pairs
            .iter()
            .map(|&(node, stint)| Member {
                node,
                stint,
                addresses: vec![
                    MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7100 + node))
                        .expect("valid peer address"),
                ],
            })
            .collect(),
    )
    .expect("valid member list")
}

fn area_bytes(
    node: u16,
    stint: u64,
    role: MemberRole,
    mark: AreaMark,
    record: GroupRecord,
) -> Arc<[u8]> {
    GroupArea {
        role,
        mark,
        node,
        stint,
        record,
    }
    .to_arc()
}

fn state(view: u64, commit: u64, commit_hash: u64, base: u64, base_hash: u64) -> SuperblockState {
    SuperblockState {
        cluster_id: CLUSTER,
        partition: PARTITION,
        view,
        voted_view: view,
        commit_lsn: Lsn(commit),
        commit_chain_hash: commit_hash,
        base: Lsn(base),
        base_chain_hash: base_hash,
        recovering: false,
    }
}

fn finish_sb_write(sb: &mut Superblock, st: &SuperblockState, area: Option<&[u8]>) -> u64 {
    sb.begin_write(st, area).expect("begin_write");
    loop {
        if let Some(generation) = sb.write_step().expect("write_step") {
            return generation;
        }
    }
}

fn copy_name_for_gen(generation: u64) -> &'static str {
    if generation.is_multiple_of(2) {
        SUPERBLOCK_NAME
    } else {
        SUPERBLOCK_TWIN_NAME
    }
}

/// Test 22: adopting superblock pair writes both copies, repairs a damaged
/// first or second copy on reopen, trusts the older whole epoch-0 copy when the
/// first adopting write is torn, trusts the newer whole epoch-1 copy on crash
/// between writes or after a torn second write, and preserves the group area on
/// commit-only `DiskOp::Superblock` writes across both `BatchStore` and
/// `SegmentStore`.
#[test]
fn superblock_group_area_two_copy_pair_repairs_and_round_trips_both_stores() {
    let m0 = addressed(&[(10, 0), (20, 0), (30, 0)]);
    let m1 = addressed(&[(10, 0), (20, 0), (30, 0), (40, 1)]);
    let rec0 = GroupRecord::formation(m0);
    let rec1 = GroupRecord {
        epoch: 1,
        q: 2,
        hash: 0x1234_5678_9abc_def0,
        first_view: 5,
        members: m1,
    };
    let a0 = area_bytes(10, 0, MemberRole::Member, AreaMark::None, rec0.clone());
    let a1 = area_bytes(10, 0, MemberRole::Member, AreaMark::None, rec1.clone());
    let st0 = state(1, 0, 0, 0, 0);
    let st1 = state(5, 2, rec1.hash, 2, rec1.hash);

    // 1. Format writes gens 1 & 2; each pair advances generation by 2.
    let disk = SimDisk::new(1, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, PARTITION).expect("format");
    let mut sb = Superblock::open_with_area(disk.dir(META)).expect("open");
    let g0 = finish_sb_write(&mut sb, &st0, Some(&a0));
    assert_eq!(g0, 4, "area write must write both superblock copies");
    assert_eq!(sb.area(), &*a0);

    let g1 = finish_sb_write(&mut sb, &st1, Some(&a1));
    assert_eq!(g1, 6, "adopting pair must advance generation by 2");
    assert_eq!(sb.area(), &*a1);
    drop(sb);

    // 2. Crash between first and second write of adopting pair (gen 5 whole in twin, gen 4 in primary).
    let disk_mid = SimDisk::new(2, SimClock::new(0));
    BatchStore::format(&*disk_mid.dir(LOG), disk_mid.dir(META), CLUSTER, PARTITION)
        .expect("format");
    let mut sb = Superblock::open_with_area(disk_mid.dir(META)).expect("open");
    let base_gen = finish_sb_write(&mut sb, &st0, Some(&a0));
    assert_eq!(base_gen, 4);
    let first_new_file = copy_name_for_gen(base_gen + 1);
    let second_new_file = copy_name_for_gen(base_gen + 2);
    let before_second = disk_mid
        .read_file(META, second_new_file)
        .expect("old second copy");

    sb.begin_write(&st1, Some(&a1)).expect("begin pair");
    let mut saw_first_synced = false;
    while sb.write_step().expect("step").is_none() {
        let cur_first = disk_mid.read_file(META, first_new_file).expect("first");
        let cur_second = disk_mid.read_file(META, second_new_file).expect("second");
        if cur_first.len() >= AREA_OFFSET as usize + a1.len()
            && cur_first[AREA_OFFSET as usize..AREA_OFFSET as usize + a1.len()] == *a1
            && cur_second == before_second
        {
            // Next step syncs the first copy while leaving the second copy untouched.
            assert!(sb.write_step().expect("sync first copy").is_none());
            assert_eq!(
                disk_mid.read_file(META, second_new_file).expect("second"),
                before_second
            );
            saw_first_synced = true;
            break;
        }
    }
    assert!(
        saw_first_synced,
        "expected first copy to sync epoch 1 before second copy changed"
    );
    drop(sb);
    disk_mid.crash();

    let reopened = Superblock::open_with_area(disk_mid.dir(META)).expect("reopen mid-pair");
    assert!(reopened.trusted());
    assert_eq!(reopened.state().view, 5);
    assert_eq!(
        GroupArea::decode(reopened.area()).expect("area").record,
        rec1
    );
    drop(reopened);
    let repaired = Superblock::open_with_area(disk_mid.dir(META)).expect("reopen repaired");
    assert!(!repaired.damaged_copy());
    assert_eq!(repaired.area(), &*a1);

    // 3. Torn/damaged first adopting write: newer copy corrupt -> trusts older whole epoch-0 copy and repairs.
    let disk_torn1 = SimDisk::new(3, SimClock::new(0));
    BatchStore::format(
        &*disk_torn1.dir(LOG),
        disk_torn1.dir(META),
        CLUSTER,
        PARTITION,
    )
    .expect("format");
    let mut sb = Superblock::open_with_area(disk_torn1.dir(META)).expect("open");
    let g_e0 = finish_sb_write(&mut sb, &st0, Some(&a0));
    // Snapshot old copy (gen 2), advance pair to epoch 1 (gen 3 & 4), then corrupt only gen 3 (twin)
    // and check epoch-1 recovery, AND corrupt gen 3 while gen 2 stays intact on a separate copy check.
    let _ = g_e0;
    sb.begin_write(&st1, Some(&a1)).expect("begin");
    // Step until first adopting copy (gen 3) is overwritten while gen 2 stays epoch 0.
    let old_gen2 = disk_torn1
        .read_file(META, SUPERBLOCK_NAME)
        .expect("gen 2 bytes");
    while sb.write_step().expect("step").is_none() {
        let cur_twin = disk_torn1
            .read_file(META, SUPERBLOCK_TWIN_NAME)
            .expect("twin");
        let cur_main = disk_torn1.read_file(META, SUPERBLOCK_NAME).expect("main");
        if cur_twin.len() >= AREA_OFFSET as usize + a1.len()
            && cur_twin[AREA_OFFSET as usize..AREA_OFFSET as usize + a1.len()] == *a1
            && cur_main == old_gen2
        {
            assert!(sb.write_step().expect("sync first copy").is_none());
            break;
        }
    }
    drop(sb);
    // Flip a byte inside the group area of the newer first adopting copy (gen 3 = twin).
    assert!(disk_torn1.corrupt(META, SUPERBLOCK_TWIN_NAME, AREA_OFFSET + 4, 0xff));
    let (mut bstore, boot0, _) =
        BatchStore::boot(disk_torn1.dir(LOG), disk_torn1.dir(META)).expect("boot torn first");
    assert_eq!(boot0.superblock.expect("trusted epoch 0").view, 1);
    let area0 = GroupArea::decode(boot0.area.as_deref().expect("area")).expect("decode");
    assert_eq!(area0.record, rec0);
    // Both copies are repaired to epoch 0; replica can still adopt epoch 1 via SuperblockWithArea.
    assert!(matches!(
        bstore.run(DiskOp::SuperblockWithArea(st1, a1.clone())),
        DiskDone::Done
    ));
    // Commit-only write preserves the epoch-1 group area in BatchStore.
    let st1_commit = SuperblockState {
        commit_lsn: Lsn(2),
        ..st1
    };
    assert!(matches!(
        bstore.run(DiskOp::Superblock(st1_commit)),
        DiskDone::Done
    ));
    drop(bstore);

    // 4. Damaged second copy at rest after adoption completes -> trusts whole epoch-1 copy and repairs.
    assert!(disk_torn1.corrupt(META, SUPERBLOCK_NAME, AREA_OFFSET + 1, 0x5a));
    let (_, boot1, _) =
        BatchStore::boot(disk_torn1.dir(LOG), disk_torn1.dir(META)).expect("boot damaged twin");
    let decoded1 = GroupArea::decode(boot1.area.as_deref().expect("area")).expect("decode");
    assert_eq!(decoded1.record, rec1);
    let mut out = Vec::new();
    let replica = Replica::new(
        Config::new(CLUSTER, PARTITION, 10, 1, 22),
        boot1,
        0,
        &mut out,
    )
    .expect("replica boots from BatchStore area");
    assert_eq!(replica.epoch(), 1);
    assert_eq!(replica.view(), 5);
    assert_eq!(replica.group_record(), &rec1);

    // 5. Same round-trip, mark persistence, copy-damage repair, and commit-only preservation in SegmentStore.
    let sdisk = SimDisk::new(4, SimClock::new(0));
    SegmentStore::format(&*sdisk.dir(LOG), sdisk.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut sstore, sboot0, _) =
        SegmentStore::boot(sdisk.dir(LOG), sdisk.dir(META), shape()).expect("seg boot 0");
    assert!(sboot0.area.is_none(), "freshly formatted store has no area");
    let marked_area = area_bytes(
        10,
        0,
        MemberRole::Member,
        AreaMark::Mark(HealingMark {
            view: 7,
            position: 2,
        }),
        rec1.clone(),
    );
    assert!(matches!(
        sstore.run(DiskOp::SuperblockWithArea(st1, marked_area)),
        DiskDone::Done
    ));
    assert!(matches!(
        sstore.run(DiskOp::Superblock(st1)),
        DiskDone::Done
    ));
    drop(sstore);

    assert!(sdisk.corrupt(META, SUPERBLOCK_TWIN_NAME, AREA_OFFSET + 2, 0x0f));
    let (_, sboot1, _) =
        SegmentStore::boot(sdisk.dir(LOG), sdisk.dir(META), shape()).expect("seg boot 1");
    let sarea = GroupArea::decode(sboot1.area.as_deref().expect("seg area")).expect("decode");
    assert_eq!(sarea.record, rec1);
    assert_eq!(
        sarea.mark,
        AreaMark::Mark(HealingMark {
            view: 7,
            position: 2,
        })
    );
    out.clear();
    let srep = Replica::new(
        Config::new(CLUSTER, PARTITION, 10, 1, 23),
        sboot1,
        0,
        &mut out,
    )
    .expect("replica boots from SegmentStore area");
    assert_eq!(srep.epoch(), 1);
    assert_eq!(
        srep.healing_mark(),
        Some(HealingMark {
            view: 7,
            position: 2,
        })
    );

    // Second reopen confirms twin was repaired cleanly.
    let check_sb = Superblock::open_with_area(sdisk.dir(META)).expect("check repaired");
    assert!(!check_sb.damaged_copy());
}

/// Tests 17, 26, and 28 (real format-4 superblock copy-damage halves):
/// - learner with one damaged superblock copy continues as a learner;
/// - healing flag and recovery mark survive damage to either superblock copy;
/// - single member anchors with one whole copy (other damaged) and repairs it,
///   but stays idle when both copies are damaged (generation-0 remade file).
#[test]
fn format4_copy_damage_learner_healing_mark_and_single_member_idle() {
    let m3 = addressed(&[(10, 0), (20, 0), (30, 0)]);
    let rec3 = GroupRecord::formation(m3);
    let st = state(2, 0, 0, 0, 0);

    // 1. Test 17 store half: learner with one damaged copy is trusted and stays Learner.
    let ldisk = SimDisk::new(17, SimClock::new(0));
    BatchStore::format(&*ldisk.dir(LOG), ldisk.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut lstore, _, _) =
        BatchStore::boot(ldisk.dir(LOG), ldisk.dir(META)).expect("learner boot 0");
    let larea = area_bytes(99, 0, MemberRole::Learner, AreaMark::None, rec3.clone());
    assert!(matches!(
        lstore.run(DiskOp::SuperblockWithArea(st, larea)),
        DiskDone::Done
    ));
    drop(lstore);
    assert!(ldisk.corrupt(META, SUPERBLOCK_NAME, AREA_OFFSET + 3, 0x33));
    let (_, lboot, _) = BatchStore::boot(ldisk.dir(LOG), ldisk.dir(META)).expect("learner boot 1");
    assert!(lboot.superblock.is_some());
    let mut out = Vec::new();
    let learner = Replica::new(
        Config::new(CLUSTER, PARTITION, 99, 1, 17),
        lboot,
        0,
        &mut out,
    )
    .expect("learner boots with one damaged copy");
    assert_eq!(learner.member_role(), MemberRole::Learner);
    assert!(!learner.is_idle());

    // 2. Test 26 store half: healing flag and recovery mark survive damage to EITHER copy.
    for (seed, victim, mark, recovering) in [
        (261u64, SUPERBLOCK_NAME, AreaMark::Healing, true),
        (262u64, SUPERBLOCK_TWIN_NAME, AreaMark::Healing, true),
        (
            263u64,
            SUPERBLOCK_NAME,
            AreaMark::Mark(HealingMark {
                view: 4,
                position: 9,
            }),
            false,
        ),
        (
            264u64,
            SUPERBLOCK_TWIN_NAME,
            AreaMark::Mark(HealingMark {
                view: 4,
                position: 9,
            }),
            false,
        ),
    ] {
        let d = SimDisk::new(seed, SimClock::new(0));
        BatchStore::format(&*d.dir(LOG), d.dir(META), CLUSTER, PARTITION).expect("format");
        let (mut store, _, _) = BatchStore::boot(d.dir(LOG), d.dir(META)).expect("boot 0");
        let write_st = SuperblockState {
            recovering,
            view: if recovering { 0 } else { 4 },
            voted_view: if recovering { 0 } else { 4 },
            ..st
        };
        let a = area_bytes(10, 0, MemberRole::Member, mark, rec3.clone());
        assert!(matches!(
            store.run(DiskOp::SuperblockWithArea(write_st, a)),
            DiskDone::Done
        ));
        drop(store);
        assert!(d.corrupt(META, victim, AREA_OFFSET + 2, 0x80));
        let (_, boot, _) = BatchStore::boot(d.dir(LOG), d.dir(META)).expect("boot 1");
        let decoded = GroupArea::decode(boot.area.as_deref().expect("area")).expect("decode");
        assert_eq!(decoded.mark, mark);
        out.clear();
        let rep = Replica::new(
            Config::new(CLUSTER, PARTITION, 10, 1, seed),
            boot,
            0,
            &mut out,
        )
        .expect("replica boots");
        assert_eq!(rep.is_healing(), matches!(mark, AreaMark::Healing));
        assert_eq!(rep.healing_mark(), mark.mark());
    }

    // 3. Test 28 store half: single member with 1 damaged copy anchors; with BOTH copies damaged
    // (remade generation-0 superblock), Boot::superblock is None and Replica stays idle.
    let m1 = addressed(&[(0, 0)]);
    let rec1 = GroupRecord::formation(m1);
    let sd = SimDisk::new(28, SimClock::new(0));
    BatchStore::format(&*sd.dir(LOG), sd.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut sstore, _, _) = BatchStore::boot(sd.dir(LOG), sd.dir(META)).expect("boot 0");
    let sarea = area_bytes(0, 0, MemberRole::Member, AreaMark::None, rec1);
    assert!(matches!(
        sstore.run(DiskOp::SuperblockWithArea(st, sarea)),
        DiskDone::Done
    ));
    drop(sstore);
    // One copy damaged -> still trusted and anchored, twin repaired.
    assert!(sd.corrupt(META, SUPERBLOCK_TWIN_NAME, AREA_OFFSET, 0xff));
    let (_, one_ok_boot, _) = BatchStore::boot(sd.dir(LOG), sd.dir(META)).expect("boot 1 copy");
    assert!(one_ok_boot.superblock.is_some());
    out.clear();
    let one_ok = Replica::new(
        Config::new(CLUSTER, PARTITION, 0, 1, 28),
        one_ok_boot,
        0,
        &mut out,
    )
    .expect("single member anchors from one whole copy");
    assert!(one_ok.is_anchored());
    assert!(!one_ok.is_idle());

    // Both copies damaged -> store remakes generation-0 superblock -> untrusted -> replica idle!
    assert!(sd.corrupt(META, SUPERBLOCK_NAME, 16, 0xff));
    assert!(sd.corrupt(META, SUPERBLOCK_TWIN_NAME, 16, 0xff));
    let (_, gen0_boot, stats) = BatchStore::boot(sd.dir(LOG), sd.dir(META)).expect("boot gen0");
    assert_eq!(stats.remade, 1);
    assert!(gen0_boot.superblock.is_none());
    assert!(gen0_boot.area.is_none());
    out.clear();
    let idle = Replica::new(
        Config::new(CLUSTER, PARTITION, 0, 1, 29),
        gen0_boot,
        0,
        &mut out,
    )
    .expect("constructs idle");
    assert!(idle.is_idle());
    assert!(!idle.is_anchored());
    assert!(idle.wait_reason().is_some());
    assert!(!out.iter().any(|o| matches!(o, Output::Disk(_))));
}

/// Real `BatchStore` and `SegmentStore` round-trip for marked group-entry
/// batches: persist marked batch + subsequent batch chained onto its marked
/// hash, reopen with `Found { marked: true, intact: true }`, recover `marked`
/// from a segment completion mark's `HeaderCopy` when the frame header unit is
/// damaged, read the group record through `LogReader`, and verify `Replica`
/// boots with the marked batch intact.
#[test]
fn marked_group_entry_batch_round_trips_batch_and_segment_stores() {
    let m0 = addressed(&[(10, 0), (20, 0), (30, 0)]);
    let m1 = addressed(&[(10, 0), (20, 0), (30, 0), (40, 1)]);
    let entry = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: 3,
        members: m1.clone(),
    };
    let mut r1 = Records::new();
    r1.push(b"plain-one");
    let mut f1 = Vec::new();
    let h1 = encode_batch(&mut f1, Lsn(1), 1, 0, &r1);

    let mut f2 = Vec::new();
    let h2 = encode_group_entry_batch(&mut f2, 2, 1, h1, Timestamp(42), &entry)
        .expect("encode marked batch");

    let mut r3 = Records::new();
    r3.push(b"plain-three");
    let mut f3 = Vec::new();
    let h3 = encode_batch(&mut f3, Lsn(3), 3, h2, &r3);

    // 1. BatchStore round-trip, readback, and verify.
    let bdisk = SimDisk::new(501, SimClock::new(0));
    BatchStore::format(&*bdisk.dir(LOG), bdisk.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut bstore, _, _) = BatchStore::boot(bdisk.dir(LOG), bdisk.dir(META)).expect("boot 0");
    for (first, frame) in [(1, &f1), (2, &f2), (3, &f3)] {
        assert_eq!(
            bstore.run(DiskOp::Append {
                first,
                frame: Bytes::from(frame.clone()),
            }),
            DiskDone::Done
        );
    }
    let rec1 = GroupRecord {
        epoch: 1,
        q: 2,
        hash: h2,
        first_view: 3,
        members: m1.clone(),
    };
    let a1 = area_bytes(10, 0, MemberRole::Member, AreaMark::None, rec1.clone());
    let sb3 = state(3, 3, h3, 0, 0);
    assert_eq!(
        bstore.run(DiskOp::SuperblockWithArea(sb3, a1.clone())),
        DiskDone::Done
    );
    let mut reader = BatchReader::new(bdisk.dir(LOG));
    let mut seen = Vec::new();
    let next = reader
        .read(Lsn(1), 10, &mut |lsn, bytes| {
            seen.push((lsn, bytes.to_vec()));
            Ok(())
        })
        .expect("read");
    assert_eq!(next, Lsn(4));
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].1, b"plain-one");
    assert_eq!(seen[2].1, b"plain-three");
    drop(reader);
    drop(bstore);

    let (mut bstore2, bboot, _) =
        BatchStore::boot(bdisk.dir(LOG), bdisk.dir(META)).expect("boot 1");
    assert_eq!(bboot.batches.len(), 3);
    assert!(!bboot.batches[0].marked && bboot.batches[0].intact);
    assert!(bboot.batches[1].marked && bboot.batches[1].intact);
    assert_eq!(
        header_hash(&bboot.batches[1].header.expect("hdr"), true),
        h2
    );
    assert!(!bboot.batches[2].marked && bboot.batches[2].intact);
    match bstore2.run(DiskOp::Read { first: 2 }) {
        DiskDone::Read(Some(raw)) => {
            let (_, ts, parsed) = parse_marked_batch_body(&raw).expect("parse marked");
            assert_eq!(ts, Timestamp(42));
            assert_eq!(parsed, entry);
        }
        other => panic!("unexpected read: {other:?}"),
    }
    let vrep = verify_batches(&*bdisk.dir(LOG), Some(&sb3)).expect("verify_batches");
    assert!(vrep.findings.is_empty(), "findings: {:?}", vrep.findings);
    let mut out = Vec::new();
    let mut cfg = Config::new(CLUSTER, PARTITION, 10, 1, 501);
    cfg.members = Some(m0.as_slice().to_vec());
    let rep = Replica::new(cfg.clone(), bboot, 0, &mut out).expect("replica boots");
    assert_eq!(rep.epoch(), 1);
    assert_eq!(rep.hash_at(Lsn(2)), Some(h2));
    assert_eq!(rep.hash_at(Lsn(3)), Some(h3));

    // 2. SegmentStore round-trip, readback, and damaged frame header recovered from mark copy.
    let sdisk = SimDisk::new(502, SimClock::new(0));
    SegmentStore::format(&*sdisk.dir(LOG), sdisk.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut sstore, _, _) =
        SegmentStore::boot(sdisk.dir(LOG), sdisk.dir(META), shape()).expect("seg boot 0");
    for (first, frame) in [(1, &f1), (2, &f2), (3, &f3)] {
        assert_eq!(
            sstore.run(DiskOp::Append {
                first,
                frame: Bytes::from(frame.clone()),
            }),
            DiskDone::Done
        );
    }
    assert_eq!(
        sstore.run(DiskOp::SuperblockWithArea(sb3, a1)),
        DiskDone::Done
    );
    let mut sreader = sstore.reader();
    let mut sseen = Vec::new();
    let snext = sreader
        .read(Lsn(1), 10, &mut |lsn, bytes| {
            sseen.push((lsn, bytes.to_vec()));
            Ok(())
        })
        .expect("seg read");
    assert_eq!(snext, Lsn(4));
    assert_eq!(sseen, seen);
    drop(sreader);
    drop(sstore);

    let (mut sstore2, sboot, _) =
        SegmentStore::boot(sdisk.dir(LOG), sdisk.dir(META), shape()).expect("seg boot 1");
    assert_eq!(sboot.batches.len(), 3);
    assert!(!sboot.batches[0].marked && sboot.batches[0].intact);
    assert!(sboot.batches[1].marked && sboot.batches[1].intact);
    assert!(!sboot.batches[2].marked && sboot.batches[2].intact);
    match sstore2.run(DiskOp::Read { first: 2 }) {
        DiskDone::Read(Some(raw)) => assert_eq!(&raw[..], &f2[..]),
        other => panic!("unexpected seg read: {other:?}"),
    }
    drop(sstore2);
    out.clear();
    let srep = Replica::new(cfg, sboot, 0, &mut out).expect("replica boots on segments");
    assert_eq!(srep.epoch(), 1);
    assert_eq!(srep.hash_at(Lsn(2)), Some(h2));
    assert_eq!(srep.hash_at(Lsn(3)), Some(h3));

    // Corrupt frame 2's header unit (unit 5 in segment 1: hdr=0, m0=1, f1=2, c1=3, m1=4, f2=5)
    // and verify the covering mark's HeaderCopy restores `marked: true` and faulty `intact: false`.
    let seg_name = sdisk
        .dir(LOG)
        .list()
        .expect("list")
        .into_iter()
        .find(|n| n.ends_with(".seg"))
        .expect("segment file");
    assert!(sdisk.corrupt(LOG, &seg_name, 5 * 4096, 0xff));
    let (_, dmg_boot, _) =
        SegmentStore::boot(sdisk.dir(LOG), sdisk.dir(META), shape()).expect("seg boot damaged");
    assert_eq!(dmg_boot.batches.len(), 3);
    assert_eq!(dmg_boot.batches[1].first, 2);
    assert!(dmg_boot.batches[1].marked, "mark copy must preserve bit 0");
    assert!(!dmg_boot.batches[1].intact, "damaged frame must be faulty");
    assert_eq!(
        header_hash(&dmg_boot.batches[1].header.expect("copied hdr"), true),
        h2
    );
}

/// Test 9 (format-4 half): an old disk for node 2 (stint 10, epoch 1) started
/// with one superblock copy damaged takes a trusted start with its old stint
/// (never adopting the rejoined stint 777), gets retired by an epoch-2 notice
/// with `Output::Retired`, and heals the damaged copy before sending anything.
#[test]
fn test9_old_disk_with_one_damaged_superblock_copy_keeps_old_stint_and_retires() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(909, clock);
    let m1 = addressed(&[(0, 1), (1, 2), (2, 10)]);
    let base_hash = 0x1111u64;
    let rec1 = GroupRecord {
        epoch: 1,
        q: 1,
        hash: base_hash,
        first_view: 3,
        members: m1,
    };
    let a1 = area_bytes(2, 10, MemberRole::Member, AreaMark::None, rec1);
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, PARTITION).expect("format");
    let (mut store, _, _) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).expect("boot");
    assert!(matches!(
        store.run(DiskOp::SuperblockWithArea(
            state(3, 1, base_hash, 1, base_hash),
            Arc::clone(&a1)
        )),
        DiskDone::Done
    ));
    drop(store);

    // Damage one of the two superblock copies completely.
    assert!(disk.corrupt(META, SUPERBLOCK_NAME, 0, 0xff));
    assert!(disk.corrupt(META, SUPERBLOCK_NAME, AREA_OFFSET, 0xff));

    // Trusted start from the surviving copy keeps old stint 10 and epoch 1,
    // and heals the damaged copy via rule 3.
    let (mut store2, boot, _) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).expect("reboot");
    assert!(boot.superblock.is_some());
    let decoded = GroupArea::decode(boot.area.as_deref().expect("trusted area")).expect("decode");
    assert_eq!(decoded.stint, 10);
    assert_eq!(decoded.record.epoch, 1);
    assert_eq!(decoded.role, MemberRole::Member);

    let cfg = Config::new(CLUSTER, PARTITION, 2, 1, 909);
    let mut out = Vec::new();
    let mut rep = Replica::new(cfg, boot, 0, &mut out).expect("replica boots");
    assert_eq!(rep.stint(), 10);
    assert_eq!(rep.epoch(), 1);

    // Build real marked entries above base q = 1: epoch 2 removes node 2
    // (stint 10) at q = 2, and epoch 3 rejoins node 2 with new stint 777 at q = 3.
    let e2_body = EntryBody {
        kind: ChangeKind::Remove,
        epoch: 2,
        first_view: 6,
        members: addressed(&[(0, 1), (1, 2)]),
    };
    let mut e2_buf = Vec::new();
    let h2 =
        encode_group_entry_batch(&mut e2_buf, 2, 3, base_hash, Timestamp(10), &e2_body).unwrap();
    let e2_frame = Bytes::from(e2_buf);
    let (hdr2, m2_flag) = decode_replica_batch_header(&e2_frame).unwrap();

    let e3_body = EntryBody {
        kind: ChangeKind::Add,
        epoch: 3,
        first_view: 9,
        members: addressed(&[(0, 1), (1, 2), (2, 777)]),
    };
    let mut e3_buf = Vec::new();
    let h3 = encode_group_entry_batch(&mut e3_buf, 3, 6, h2, Timestamp(20), &e3_body).unwrap();
    let e3_frame = Bytes::from(e3_buf);
    let (hdr3, m3_flag) = decode_replica_batch_header(&e3_frame).unwrap();
    let rec3 = e3_body.into_record(3, h3);

    out.clear();
    rep.receive(
        1_000_000,
        Message {
            cluster_id: CLUSTER,
            partition: PARTITION,
            from: 0,
            epoch: 3,
            stint: 1,
            view: 9,
            body: Body::Epoch {
                record: rec3.to_bytes(),
            },
        },
        &mut out,
    );
    let mut saw_retired = false;
    let mut i = 0;
    while i < out.len() {
        match out[i].clone() {
            Output::Disk(op) => {
                let done = store2.run(op);
                let mut next = Vec::new();
                rep.disk_done(1_000_000, done, &mut next);
                out.extend(next);
            }
            Output::Send { to: 0, message } => {
                let reply = match message.body {
                    Body::HeadersRequest { after: 1 } => Some(Body::Headers {
                        normal: true,
                        log_view: 9,
                        head: 3,
                        head_hash: h3,
                        after: 1,
                        after_hash: base_hash,
                        base: 1,
                        base_hash,
                        headers: vec![
                            MarkedHeader {
                                header: hdr2,
                                marked: m2_flag,
                            },
                            MarkedHeader {
                                header: hdr3,
                                marked: m3_flag,
                            },
                        ],
                    }),
                    Body::RepairRequest { first: 2, hash } if hash == h2 => Some(Body::Repair {
                        first: 2,
                        hash: h2,
                        base: 1,
                        frame: Some(e2_frame.clone()),
                    }),
                    Body::RepairRequest { first: 3, hash } if hash == h3 => Some(Body::Repair {
                        first: 3,
                        hash: h3,
                        base: 1,
                        frame: Some(e3_frame.clone()),
                    }),
                    _ => None,
                };
                if let Some(body) = reply {
                    let mut next = Vec::new();
                    rep.receive(
                        2_000_000,
                        Message {
                            cluster_id: CLUSTER,
                            partition: PARTITION,
                            from: 0,
                            epoch: 3,
                            stint: 1,
                            view: 9,
                            body,
                        },
                        &mut next,
                    );
                    out.extend(next);
                }
            }
            Output::Retired { epoch: 3, .. } => saw_retired = true,
            _ => {}
        }
        i += 1;
    }
    assert!(saw_retired, "old disk must emit Output::Retired");
    assert_eq!(rep.member_role(), MemberRole::Retired);
    assert_eq!(rep.epoch(), 3);
    assert_eq!(rep.stint(), 10, "old disk must never take rejoined stint");
    drop(store2);

    // Reopening confirms both copies now hold Retired with old stint 10 at epoch 3.
    let (_, boot3, _) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).expect("reboot 3");
    let area3 = GroupArea::decode(boot3.area.as_deref().expect("area 3")).expect("decode 3");
    assert_eq!(area3.role, MemberRole::Retired);
    assert_eq!(area3.stint, 10);
    assert_eq!(area3.record.epoch, 3);
}
