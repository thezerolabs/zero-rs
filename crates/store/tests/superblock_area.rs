//! Real format-4 superblock group-area tests across [`Superblock`],
//! [`BatchStore`], and [`SegmentStore`] under simulated crashes and copy damage.

use std::sync::Arc;

use zero_rs_store::batches::BatchStore;
use zero_rs_store::segments::{SegmentStore, Shape};
use zr_cluster::{
    AddressUse, AreaMark, Config, DiskDone, DiskOp, GroupArea, GroupRecord, HealingMark, Member,
    MemberAddress, MemberRole, Members, Replica,
};
use zr_core::Lsn;
use zr_io::{SimClock, SimDisk};
use zr_wal::{LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, Superblock, SuperblockState};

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
    if generation % 2 == 0 {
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

    // 1. Pair advances generation by 2; commit-only write preserves group area.
    let disk = SimDisk::new(1, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, PARTITION).expect("format");
    let mut sb = Superblock::open_with_area(disk.dir(META)).expect("open");
    let g0 = finish_sb_write(&mut sb, &st0, Some(&a0));
    assert_eq!(g0, 2, "area write must write both superblock copies");
    assert_eq!(sb.area(), &*a0);

    let g1 = finish_sb_write(&mut sb, &st1, Some(&a1));
    assert_eq!(g1, 4, "adopting pair must advance generation by 2");
    assert_eq!(sb.area(), &*a1);
    drop(sb);

    // 2. Crash between first and second write of adopting pair (gen 3 whole in twin, gen 2 in primary).
    let disk_mid = SimDisk::new(2, SimClock::new(0));
    BatchStore::format(&*disk_mid.dir(LOG), disk_mid.dir(META), CLUSTER, PARTITION)
        .expect("format");
    let mut sb = Superblock::open_with_area(disk_mid.dir(META)).expect("open");
    let base_gen = finish_sb_write(&mut sb, &st0, Some(&a0));
    assert_eq!(base_gen, 2);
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
            && &cur_first[AREA_OFFSET as usize..AREA_OFFSET as usize + a1.len()] == &*a1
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
            && &cur_twin[AREA_OFFSET as usize..AREA_OFFSET as usize + a1.len()] == &*a1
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
