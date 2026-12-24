//! Directed tests for unanchored start, formation hints, recovery in epoch
//! (R10), cross-epoch snapshot install, recovery healing marks, single-member
//! trust rules, choice-(a) premises, and the N1 and N2 safety edge cases.

mod support;

use std::collections::VecDeque;

use bytes::Bytes;
use support::{CLUSTER, MS, Store, VERSION};
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeKind, Config, DiskDone, DiskOp, EntryBody, Found,
    GroupArea, GroupRecord, HealingMark, LAST_VIEW, MarkedHeader, Member, MemberAddress,
    MemberRole, Members, Message, Output, Replica, Role, StorePosition, check_replica_batch,
    compute_first_view, encode_group_entry_batch, encode_marked_batch, header_hash, quorum,
    recovery_quorum,
};
use zr_base::crc32c;
use zr_core::{Lsn, Records, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

fn quick(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn addressed_member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![
            MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7200 + node))
                .expect("valid peer address"),
        ],
    }
}

fn addressed_members(pairs: &[(u16, u64)]) -> Members {
    Members::from_vec(
        pairs
            .iter()
            .map(|&(node, stint)| addressed_member(node, stint))
            .collect(),
    )
    .expect("valid member list")
}

fn ord_batch(first: u64, view: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
    let mut records = Records::new();
    records.push(payload);
    let mut buf = Vec::new();
    let hash = encode_batch(&mut buf, Lsn(first), view, parent, &records);
    (Bytes::from(buf), hash)
}

fn make_add_entry(
    m0: &Members,
    added: (u16, u64),
    writer: u16,
    first: u64,
    view: u64,
    parent: u64,
    epoch: u32,
) -> (EntryBody, GroupRecord, Bytes, u64) {
    let mut list = m0.as_slice().to_vec();
    list.push(addressed_member(added.0, added.1));
    let m1 = Members::from_vec(list).expect("valid next list");
    let fv = compute_first_view(m0, &m1, writer, view).expect("valid first view");
    let body = EntryBody {
        kind: ChangeKind::Add,
        epoch,
        first_view: fv,
        members: m1,
    };
    let mut buf = Vec::new();
    let hash = encode_group_entry_batch(&mut buf, first, view, parent, Timestamp(200), &body)
        .expect("encode marked batch");
    let rec = body.clone().into_record(first, hash);
    (body, rec, Bytes::from(buf), hash)
}

fn make_remove_entry(
    m0: &Members,
    drop_node: u16,
    writer: u16,
    first: u64,
    view: u64,
    parent: u64,
    epoch: u32,
) -> (EntryBody, GroupRecord, Bytes, u64) {
    let list: Vec<Member> = m0.iter().filter(|m| m.node != drop_node).cloned().collect();
    let m1 = Members::from_vec(list).expect("valid next list");
    let fv = compute_first_view(m0, &m1, writer, view).expect("valid first view");
    let body = EntryBody {
        kind: ChangeKind::Remove,
        epoch,
        first_view: fv,
        members: m1,
    };
    let mut buf = Vec::new();
    let hash = encode_group_entry_batch(&mut buf, first, view, parent, Timestamp(201), &body)
        .expect("encode remove marked batch");
    let rec = body.clone().into_record(first, hash);
    (body, rec, Bytes::from(buf), hash)
}

fn apply_op(store: &mut Store, op: DiskOp) -> DiskDone {
    match op {
        DiskOp::Append { first, frame }
        | DiskOp::Replace { first, frame }
        | DiskOp::Overwrite { first, frame } => {
            store.batches.insert(first, frame);
            DiskDone::Done
        }
        DiskOp::Truncate { after } => {
            store.batches.split_off(&(after + 1));
            DiskDone::Done
        }
        DiskOp::Remove { first, last } => {
            store.batches.retain(|at, _| !(first..=last).contains(at));
            DiskDone::Done
        }
        DiskOp::Read { first } => DiskDone::Read(store.batches.get(&first).cloned()),
        DiskOp::Superblock(state) => {
            store.superblock = Some(state);
            DiskDone::Done
        }
        DiskOp::SuperblockWithArea(state, area) => {
            store.superblock = Some(state);
            store.area = Some(area);
            DiskDone::Done
        }
        DiskOp::Release { upto } => {
            store.batches = store.batches.split_off(&(upto + 1));
            DiskDone::Done
        }
        DiskOp::SnapRead { .. } => DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        },
        DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Done,
    }
}

fn drain_disk(r: &mut Replica, store: &mut Store, now: u64, out: &mut Vec<Output>) -> Vec<Output> {
    let mut observed = Vec::new();
    let mut queue = VecDeque::new();
    for o in out.drain(..) {
        if let Output::Disk(op) = &o {
            queue.push_back(op.clone());
        }
        observed.push(o);
    }
    while let Some(op) = queue.pop_front() {
        let done = apply_op(store, op);
        r.disk_done(now, done, out);
        for o in out.drain(..) {
            if let Output::Disk(next) = &o {
                queue.push_back(next.clone());
            }
            observed.push(o);
        }
    }
    observed
}

fn sent(out: &[Output]) -> Vec<(u16, &Message)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send { to, message } => Some((*to, message)),
            _ => None,
        })
        .collect()
}

fn recovery_nonce(out: &[Output]) -> Option<u64> {
    sent(out).into_iter().find_map(|(_, m)| match m.body {
        Body::Recovery { nonce } => Some(nonce),
        _ => None,
    })
}

fn make_marked_header(frame: &[u8]) -> MarkedHeader {
    let (header, marked) = check_replica_batch(frame).expect("valid frame");
    MarkedHeader::from_group_flag(header, marked)
}

fn area_for(
    node: u16,
    stint: u64,
    role: MemberRole,
    mark: AreaMark,
    record: &GroupRecord,
) -> std::sync::Arc<[u8]> {
    GroupArea {
        role,
        mark,
        node,
        stint,
        record: record.clone(),
    }
    .to_arc()
}

/// Complete a full recovery round and `declare` anchor on `r` in epoch 0,
/// returning all emitted outputs (including the anchoring `SuperblockWithArea`).
#[allow(clippy::too_many_arguments)]
fn complete_round_and_anchor(
    r: &mut Replica,
    store: &mut Store,
    start_out: &[Output],
    primary: u16,
    other_answerers: &[u16],
    view: u64,
    commit: u64,
    frames: &[(u64, Bytes, u64)],
    now: u64,
) -> Vec<Output> {
    let nonce = recovery_nonce(start_out).expect("recovery frame sent");
    let head = frames.last().map_or(0, |f| f.0);
    let head_hash = frames.last().map_or(0, |f| f.2);
    let mut out = Vec::new();
    let mut all = Vec::new();
    for &peer in std::iter::once(&primary).chain(other_answerers.iter()) {
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                r.epoch(),
                0,
                view,
                Body::RecoveryResponse {
                    nonce,
                    commit,
                    head,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: view,
                    head_hash,
                },
            ),
            &mut out,
        );
    }
    all.extend(drain_disk(r, store, now, &mut out));
    let headers: Vec<MarkedHeader> = frames
        .iter()
        .map(|(_, f, _)| make_marked_header(f))
        .collect();
    r.receive(
        now + MS,
        Message::in_epoch(
            CLUSTER,
            0,
            primary,
            r.epoch(),
            0,
            view,
            Body::Headers {
                normal: true,
                log_view: view,
                head,
                head_hash,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers,
            },
        ),
        &mut out,
    );
    all.extend(drain_disk(r, store, now + MS, &mut out));
    for &(first, ref frame, hash) in frames {
        r.receive(
            now + 2 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                primary,
                r.epoch(),
                0,
                view,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame.clone()),
                },
            ),
            &mut out,
        );
        all.extend(drain_disk(r, store, now + 2 * MS, &mut out));
    }
    all
}

/// Test 14: cross-epoch snapshot install covers both branches:
/// (a) B1 schedule (`q(1) < s < q(2)`): enters epoch 2 via R10 with
/// `recovering = true`, refuses old-epoch voting/reads even if the link is cut;
/// (b) R4 branch (`q(K) <= s`): strictly truncates suffix above `s` before
/// writing the adopting superblock pair, surviving crashes between them.
#[test]
fn test14_cross_epoch_snapshot_b1_schedule_and_r4_branch() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"b1");
    let (_, rec1, _, h2) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    let (_, h3) = ord_batch(3, rec1.first_view, h2, b"b3");
    let (_, h4) = ord_batch(4, rec1.first_view, h3, b"b4");
    let (_, rec2, _, _h5) = make_add_entry(&rec1.members, (50, 2), 20, 5, rec1.first_view, h4, 2);

    // Branch B1: replica 10 is in epoch 0, receives notice for epoch 2 (q(2) = 5),
    // installs snapshot at s = 3 (strictly between q(1) = 2 and q(2) = 5).
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    store.batches.insert(1, b1.clone());
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 140);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("starts");
    out.clear();

    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2.first_view,
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());
    out.clear();
    // Peer 20 answers Headers with base = 3 (> after = 1), requesting snapshot.
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2.first_view,
            Body::Headers {
                normal: true,
                log_view: rec2.first_view,
                head: 5,
                head_hash: rec2.hash,
                after: 1,
                after_hash: h1,
                base: 3,
                base_hash: h3,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    assert!(sent(&out).iter().any(|&(to, m)| {
        to == 20 && m.epoch == 0 && matches!(m.body, Body::SnapRequest { .. })
    }));
    let snap = Bytes::from_static(b"snapshot-at-3");
    out.clear();
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2.first_view,
            Body::InstallSnap {
                snap_lsn: 3,
                total_len: snap.len() as u64,
                base: 3,
                base_hash: h3,
                offset: 0,
                crc: crc32c(&snap),
                chunk: snap.clone(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r, &mut store, 4 * MS, &mut out);
    assert_eq!(r.epoch(), 2);
    assert_eq!(r.role(), Role::Recovering);
    assert!(
        !r.is_anchored(),
        "q(2) > s must enter epoch 2 via R10, unanchored"
    );
    assert!(r.healing_mark().is_none(), "trusted start sets no mark");
    assert!(store.superblock.expect("sb").recovering);
    assert_eq!(store.superblock.expect("sb").base, Lsn(3));
    assert!(
        obs.iter()
            .any(|o| matches!(o, Output::Installed { lsn } if *lsn == Lsn(3)))
    );
    assert!(
        sent(&obs)
            .iter()
            .any(|(_, m)| { m.epoch == 2 && matches!(m.body, Body::Recovery { .. }) })
    );

    // Link cut: epoch-0 voting/prepare/read are all refused; restarts in epoch 2 recovering.
    r.note_time(Lsn(3), Timestamp(300), &[]);
    out.clear();
    r.receive(
        5 * MS,
        Message::in_epoch(CLUSTER, 0, 30, 0, 0, 9, Body::StartViewChange),
        &mut out,
    );
    assert_eq!(r.epoch(), 2);
    assert!(r.read(5 * MS, 1, &mut out).is_err());
    let mut reboot_out = Vec::new();
    let reboot = Replica::new(cfg.clone(), store.boot(), 6 * MS, &mut reboot_out).expect("reboot");
    assert_eq!(reboot.epoch(), 2);
    assert!(!reboot.is_anchored());
    assert_eq!(reboot.role(), Role::Recovering);

    // Branch R4 (q(1) = 2 <= s = 4) with uncommitted suffix at LSN 5: strict cut-then-pair order.
    let (b2_old, h2_old) = ord_batch(2, 1, h1, b"u2");
    let (b3_old, h3_old) = ord_batch(3, 1, h2_old, b"u3");
    let (b4_old, h4_old) = ord_batch(4, 1, h3_old, b"u4");
    let (b5_old, _) = ord_batch(5, 1, h4_old, b"u5");
    let mut r4_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    r4_store.batches.insert(1, b1);
    r4_store.batches.insert(2, b2_old);
    r4_store.batches.insert(3, b3_old);
    r4_store.batches.insert(4, b4_old);
    r4_store.batches.insert(5, b5_old);

    out.clear();
    let mut r4 = Replica::new(cfg.clone(), r4_store.boot(), 0, &mut out).expect("starts");
    out.clear();
    r4.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    out.clear();
    r4.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 4,
                head_hash: h4,
                after: 1,
                after_hash: h1,
                base: 4,
                base_hash: h4,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    let snap4 = Bytes::from_static(b"snapshot-at-4");
    out.clear();
    r4.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::InstallSnap {
                snap_lsn: 4,
                total_len: snap4.len() as u64,
                base: 4,
                base_hash: h4,
                offset: 0,
                crc: crc32c(&snap4),
                chunk: snap4,
            },
        ),
        &mut out,
    );
    // Complete SnapWrite, then SnapInstall via VecDeque so no follow-up DiskOp is dropped.
    let mut snap_ops: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    let mut saw_truncate = false;
    while let Some(op) = snap_ops.pop_front() {
        if matches!(op, DiskOp::Truncate { after: 4 }) {
            saw_truncate = true;
            assert!(
                !snap_ops
                    .iter()
                    .any(|pending| matches!(pending, DiskOp::SuperblockWithArea(..))),
                "must cut suffix above snapshot base before issuing adopting superblock pair"
            );
            break;
        }
        assert!(
            !matches!(op, DiskOp::SuperblockWithArea(..)),
            "must not write SuperblockWithArea before Truncate"
        );
        let done = apply_op(&mut r4_store, op);
        r4.disk_done(4 * MS, done, &mut out);
        for o in out.drain(..) {
            if let Output::Disk(next) = o {
                snap_ops.push_back(next);
            }
        }
    }
    assert!(saw_truncate, "expected Truncate {{ after: 4 }} first");
    // Crash before Truncate -> still epoch 0 with batch 5.
    let pre_cut = Replica::new(cfg.clone(), r4_store.boot(), 5 * MS, &mut Vec::new()).expect("ok");
    assert_eq!(pre_cut.epoch(), 0);
    assert_eq!(pre_cut.head(), Lsn(5));

    // Complete Truncate -> now SuperblockWithArea is emitted.
    out.clear();
    let td = apply_op(&mut r4_store, DiskOp::Truncate { after: 4 });
    r4.disk_done(6 * MS, td, &mut out);
    let sb_op = out
        .drain(..)
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::SuperblockWithArea(..)) => Some(op),
            _ => None,
        })
        .expect("adopting SuperblockWithArea");
    // Crash after Truncate, before SuperblockWithArea -> still epoch 0 truncated at 4.
    let post_cut = Replica::new(cfg, r4_store.boot(), 6 * MS, &mut Vec::new()).expect("ok");
    assert_eq!(post_cut.epoch(), 0);
    assert_eq!(post_cut.head(), Lsn(4));

    let sbd = apply_op(&mut r4_store, sb_op);
    r4.disk_done(7 * MS, sbd, &mut out);
    assert_eq!(r4.epoch(), 1);
    assert_eq!(r4.view(), rec1.first_view);
    assert_eq!(r4.commit(), Lsn(4));
    assert!(r4.is_anchored());
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Installed { lsn } if *lsn == Lsn(4)))
    );
    let mut notified: Vec<u16> = sent(&out)
        .into_iter()
        .filter(|(_, m)| m.epoch == 1 && matches!(m.body, Body::Epoch { .. }))
        .map(|(to, _)| to)
        .collect();
    notified.sort_unstable();
    assert_eq!(notified, vec![20, 30, 40]);
}

/// Test 17: a formation hint beside no whole copy carries stint 0 and NEVER
/// adopts a stint from a notice; it enters R10 when listed with stint 0, and
/// stays idle writing and sending nothing when absent or listed with another stint.
#[test]
fn test17_formation_hint_recovers_with_stint_zero_and_idles_on_wrong_stint_or_absence() {
    let empty_boot = || Boot {
        superblock: None,
        area: None,
        batches: Vec::new(),
        repairs: true,
    };
    let mut cfg = Config::new(CLUSTER, 0, 1, 3, 170);
    quick(&mut cfg);

    // Case 1: notice lists (1, 0) -> enters epoch 1 via R10 keeping healing flag, then anchors with mark.
    let m1_ok = addressed_members(&[(0, 0), (1, 0), (2, 0), (3, 1)]);
    let rec1_ok = GroupRecord {
        epoch: 1,
        q: 2,
        hash: 0xabcd,
        first_view: 4,
        members: m1_ok,
    };
    let mut store = Store::default();
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), empty_boot(), 0, &mut out).expect("starts");
    assert!(r.is_healing());
    assert!(!r.is_anchored());
    assert!(!r.is_idle());
    assert_eq!(r.stint(), 0);
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Disk(op) if op.superblock_state().is_some())),
        "empty lost-disk start writes no superblock before notice or anchor"
    );
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Epoch {
                record: rec1_ok.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r, &mut store, 2 * MS, &mut out);
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.stint(), 0);
    assert!(r.is_healing());
    assert!(!r.is_idle());
    let persisted = GroupArea::decode(store.area.as_deref().expect("area")).expect("decode");
    assert_eq!(persisted.mark, AreaMark::Healing);
    assert_eq!(persisted.record, rec1_ok);
    assert!(store.superblock.expect("sb").recovering);
    assert!(
        sent(&obs)
            .iter()
            .any(|(_, m)| { m.epoch == 1 && matches!(m.body, Body::Recovery { .. }) })
    );

    // Case 2: notice lists node 1 with WRONG stint 7 -> stays idle, ZERO writes, ZERO sends.
    let rec_wrong_stint = GroupRecord {
        epoch: 1,
        q: 2,
        hash: 0xabce,
        first_view: 4,
        members: addressed_members(&[(0, 0), (1, 7), (2, 0)]),
    };
    out.clear();
    let mut r_wrong = Replica::new(cfg.clone(), empty_boot(), 0, &mut out).expect("starts");
    out.clear();
    r_wrong.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Epoch {
                record: rec_wrong_stint.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r_wrong.is_idle());
    assert!(r_wrong.wait_reason().is_some());
    assert_eq!(
        r_wrong.stint(),
        0,
        "stint must never be taken from a notice"
    );
    assert_eq!(r_wrong.epoch(), 0);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Disk(_))),
        "rejected hint must write no superblock"
    );
    assert!(sent(&out).is_empty(), "rejected hint must send nothing");
    // Further ticks and frames remain completely silent.
    out.clear();
    for step in 2..=20u64 {
        r_wrong.tick(step * cfg.election_timeout, &mut out);
    }
    assert!(out.is_empty());

    // Case 3: notice omits node 1 completely -> stays idle, ZERO writes, ZERO sends.
    let rec_absent = GroupRecord {
        epoch: 1,
        q: 2,
        hash: 0xabcf,
        first_view: 4,
        members: addressed_members(&[(0, 0), (2, 0)]),
    };
    out.clear();
    let mut r_absent = Replica::new(cfg, empty_boot(), 0, &mut out).expect("starts");
    out.clear();
    r_absent.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Epoch {
                record: rec_absent.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r_absent.is_idle());
    assert!(r_absent.wait_reason().is_some());
    assert!(!out.iter().any(|o| matches!(o, Output::Disk(_))));
    assert!(sent(&out).is_empty());
}

/// Unregistered learner advances `commit()` as it pulls batches without ever
/// voting, pre-voting, or sending `PrepareOk`, and takes a newer epoch notice
/// at once while keeping `MemberRole::Learner`.
#[test]
fn unregistered_learner_advances_commit_as_it_pulls_and_takes_newer_epoch_at_once() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 1, 0, b"one");
    let (b2, h2) = ord_batch(2, 1, h1, b"two");
    let (_, rec1, e3, h3) = make_add_entry(&m0, (40, 1), 20, 3, 1, h2, 1);
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            ..SuperblockState::default()
        }),
        area: Some(area_for(99, 0, MemberRole::Learner, AreaMark::None, &rec0)),
        ..Store::default()
    };
    let mut cfg = Config::new(CLUSTER, 0, 99, 1, 171);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut learner = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("starts");
    assert_eq!(learner.member_role(), MemberRole::Learner);
    let mut all_sent_kinds = Vec::new();

    // Let patience expire so learner polls the group via Recovery (unregistered).
    let mut now = 0;
    let mut nonce = None;
    for _ in 0..30 {
        now += cfg.heartbeat;
        out.clear();
        learner.tick(now, &mut out);
        for (_, m) in sent(&out) {
            all_sent_kinds.push(m.body.clone());
            if let Body::Recovery { nonce: n } = m.body {
                nonce = Some(n);
            }
        }
        if nonce.is_some() {
            break;
        }
    }
    let n1 = nonce.expect("learner asks members");
    // Answer in view 1 (primary 20) with commit = 2, head = 2.
    out.clear();
    for peer in [20u16, 10] {
        learner.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                0,
                0,
                1,
                Body::RecoveryResponse {
                    nonce: n1,
                    commit: 2,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 1,
                    head_hash: h2,
                },
            ),
            &mut out,
        );
    }
    let obs = drain_disk(&mut learner, &mut store, now, &mut out);
    all_sent_kinds.extend(sent(&obs).into_iter().map(|(_, m)| m.body.clone()));

    learner.receive(
        now + MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            1,
            Body::Headers {
                normal: true,
                log_view: 1,
                head: 2,
                head_hash: h2,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&b1), make_marked_header(&b2)],
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut learner, &mut store, now + MS, &mut out);
    all_sent_kinds.extend(sent(&obs).into_iter().map(|(_, m)| m.body.clone()));

    for (first, frame, hash) in [(1, b1, h1), (2, b2, h2)] {
        learner.receive(
            now + 2 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                20,
                0,
                0,
                1,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame),
                },
            ),
            &mut out,
        );
        let obs = drain_disk(&mut learner, &mut store, now + 2 * MS, &mut out);
        all_sent_kinds.extend(sent(&obs).into_iter().map(|(_, m)| m.body.clone()));
    }
    assert_eq!(
        learner.commit(),
        Lsn(2),
        "unregistered learner must advance commit as it pulls"
    );

    // Epoch-1 notice (still not listing node 99): takes newer record at once, stays Learner.
    learner.receive(
        now + 3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut learner, &mut store, now + 3 * MS, &mut out);
    all_sent_kinds.extend(sent(&obs).into_iter().map(|(_, m)| m.body.clone()));
    assert_eq!(learner.epoch(), 1);
    assert_eq!(learner.member_role(), MemberRole::Learner);
    assert!(!e3.is_empty() && h3 != 0);

    assert!(
        !all_sent_kinds.iter().any(|b| matches!(
            b,
            Body::PreVote { .. }
                | Body::PreVoteAnswer { .. }
                | Body::StartViewChange
                | Body::DoViewChange { .. }
        )),
        "learner must never send voting or pre-vote frames"
    );
    assert!(
        all_sent_kinds
            .iter()
            .all(|b| !matches!(b, Body::PrepareOk { lease, .. } if *lease != 0)),
        "learner PrepareOk must never carry a non-zero read lease"
    );
}

/// Test 24: B2 schedules prevent a replica from ever entering the same epoch
/// twice via R4 (`OneEntry`).
#[test]
fn test24_b2_schedules_prevent_double_entry_into_an_epoch() {
    let m0 = addressed_members(&[(0, 0), (1, 0), (2, 0)]);
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    // Entry E at q = 2, view 1, writer = 0 -> first_view = 4 (4 % 4 == 0 -> node 0 is first primary!).
    let (_, rec1, e_frame, hq) = make_add_entry(&m0, (3, 1), 0, 2, 1, h1, 1);
    assert_eq!(rec1.members.primary_of(rec1.first_view), 0);

    // Schedule 1: node 0 loses its disk after adopting in its first life, heals
    // from view W0 = 2 (primary node 2) with head h = 2 -> persisted mark (2, 2).
    let mut cfg = Config::new(CLUSTER, 0, 0, 3, 240);
    quick(&mut cfg);
    let mut store = Store::default();
    let mut start_out = Vec::new();
    let mut r = Replica::new(
        cfg.clone(),
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut start_out,
    )
    .expect("starts");
    // Recovery round in view W0 = 2 (2 % 3 == 2 -> primary is node 2) with commit = 1, head = 2.
    let (b2_for_sync, h2_sync) = ord_batch(2, 1, h1, b"sync");
    let _ = complete_round_and_anchor(
        &mut r,
        &mut store,
        &start_out,
        2,
        &[1],
        2,
        1,
        &[(1, b1.clone(), h1), (2, b2_for_sync, h2_sync)],
        MS,
    );
    assert!(r.is_anchored());
    assert_eq!(r.commit(), Lsn(1));
    assert_eq!(
        r.healing_mark(),
        Some(HealingMark {
            view: 2,
            position: 2
        })
    );

    // Now node 0 receives epoch-1 notice for E (batch_view = 1 < 2, q = 2 <= 2).
    // Crossing checks E's header view starting at sync_floor = (1, h1); E fails the mark,
    // so node 0 enters epoch 1 via R10 (NOT R4) and NEVER becomes primary of first_view by R4!
    let mut out = Vec::new();
    r.receive(
        10 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());
    out.clear();
    r.receive(
        11 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 2,
                head_hash: hq,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&e_frame)],
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r, &mut store, 12 * MS, &mut out);
    assert_eq!(r.epoch(), 1);
    assert_eq!(
        r.role(),
        Role::Recovering,
        "must enter epoch 1 via R10, never lead first_view"
    );
    assert!(!r.is_anchored());
    assert!(r.wait_reason().is_some());
    assert!(store.superblock.expect("sb").recovering);
    assert!(!obs.iter().any(|o| matches!(
        o,
        Output::Role {
            epoch: 1,
            role: Role::Primary,
            ..
        }
    )));

    // Schedule 2: once an adopting pair completes, restart begins directly in epoch 1 (no re-entry).
    let mut s2 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: rec1.first_view,
            voted_view: rec1.first_view,
            commit_lsn: Lsn(2),
            commit_chain_hash: hq,
            ..SuperblockState::default()
        }),
        area: Some(area_for(0, 0, MemberRole::Member, AreaMark::None, &rec1)),
        ..Store::default()
    };
    s2.batches.insert(1, b1);
    s2.batches.insert(2, e_frame);
    let mut r2_out = Vec::new();
    let r2 = Replica::new(cfg, s2.boot(), 20 * MS, &mut r2_out).expect("restarts in epoch 1");
    assert_eq!(r2.epoch(), 1);
    assert_eq!(
        r2.view(),
        rec1.first_view + 1,
        "primary of first_view hands view on"
    );
}

/// Test 25: two healed members adopt an entry above `h` by R4 and clear their
/// marks (with bit-for-life contrast), and both L-1 and L-2 safety2 schedules
/// make progress under `batch_view >= W` (with strict `batch_view > W` contrast).
#[test]
fn test25_healed_members_adopt_past_h_and_safety2_l1_l2_with_contrasts() {
    let m0 = addressed_members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 1, 0, b"one");
    let (b2, h2) = ord_batch(2, 1, h1, b"two");
    let (_, rec1_past, e3, h3) = make_add_entry(&m0, (3, 1), 2, 3, 2, h2, 1);

    // Part A: A (0) and B (1) both carry marks with h = 1 and h = 2; entry at q = 3 > 2
    // passes by position for both -> both adopt by R4 and clear their marks.
    for (node, mark) in [
        (
            0u16,
            HealingMark {
                view: 4,
                position: 1,
            },
        ),
        (
            1u16,
            HealingMark {
                view: 5,
                position: 2,
            },
        ),
    ] {
        assert!(mark.passes(2, 3), "q = 3 > h must pass by position");
        let mut st = Store {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 2,
                voted_view: 2,
                commit_lsn: Lsn(2),
                commit_chain_hash: h2,
                ..SuperblockState::default()
            }),
            area: Some(area_for(
                node,
                0,
                MemberRole::Member,
                AreaMark::Mark(mark),
                &rec0,
            )),
            ..Store::default()
        };
        st.batches.insert(1, b1.clone());
        st.batches.insert(2, b2.clone());
        st.batches.insert(3, e3.clone());
        let mut cfg = Config::new(CLUSTER, 0, node, 1, 250 + u64::from(node));
        quick(&mut cfg);
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, st.boot(), 0, &mut out).expect("starts");
        assert_eq!(r.healing_mark(), Some(mark));
        out.clear();
        r.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                2,
                1,
                0,
                rec1_past.first_view,
                Body::Epoch {
                    record: rec1_past.to_bytes(),
                },
            ),
            &mut out,
        );
        let _ = drain_disk(&mut r, &mut st, 2 * MS, &mut out);
        assert_eq!(r.epoch(), 1);
        assert!(r.is_anchored(), "must adopt by R4, not block in R10");
        assert_eq!(r.healing_mark(), None, "R4 adoption must clear the mark");
        assert_eq!(r.commit(), Lsn(3));
        assert_eq!(
            GroupArea::decode(st.area.as_deref().expect("area"))
                .expect("decode")
                .mark,
            AreaMark::None
        );
    }
    // Contrast: under a bit-for-life rule, both 0 and 1 would wait in R10 needing
    // recovery_quorum(4) = 2 answers while only 1 peer (node 2) is adopted (1 < 2: deadlock).
    assert_eq!(recovery_quorum(4), 2);
    assert!(1 < recovery_quorum(4));
    assert_ne!(h3, 0);

    // Part B (L-1 & L-2): [0, 1, 2], primary 0 of view V = 3 writes E at q = 2 in view 3.
    let (_, rec1_l, e_l, h_el) = make_add_entry(&m0, (3, 1), 0, 2, 3, h1, 1);
    let mark_b = HealingMark::from_round(3, 2, true);
    assert_eq!(
        mark_b,
        HealingMark {
            view: 3,
            position: 2
        }
    );
    // Strict `batch_view > W0` contrast: `3 > 3` is false (would stop in L-1 and L-2!).
    assert!(!(3u64 > mark_b.view));
    // Choice (a) `batch_view >= W0`: `3 >= 3` is true!
    assert!(mark_b.passes(3, 2));

    // L-1: B (node 1) healed from normal primary A (node 0) of V = 3 with E open at q = 2;
    // C (node 2) goes down after A adopts. B adopts by R4 and clears mark!
    let mut b_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            1,
            0,
            MemberRole::Member,
            AreaMark::Mark(mark_b),
            &rec0,
        )),
        ..Store::default()
    };
    b_store.batches.insert(1, b1.clone());
    b_store.batches.insert(2, e_l.clone());
    let mut b_cfg = Config::new(CLUSTER, 0, 1, 1, 255);
    quick(&mut b_cfg);
    let mut out = Vec::new();
    let mut rb = Replica::new(b_cfg, b_store.boot(), 0, &mut out).expect("B starts");
    out.clear();
    rb.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            rec1_l.first_view,
            Body::Epoch {
                record: rec1_l.to_bytes(),
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rb, &mut b_store, 2 * MS, &mut out);
    assert_eq!(rb.epoch(), 1);
    assert!(rb.is_anchored(), "L-1: B must adopt by R4 when C is down");
    assert_eq!(rb.healing_mark(), None);
    assert_eq!(rb.commit(), Lsn(2));

    // L-2: C (node 2) also lost its disk before adopting; with A and B both in epoch 1
    // (2 == recovery_quorum(4)), C finishes R10 from A + B!
    let mut c_cfg = Config::new(CLUSTER, 0, 2, 3, 256);
    quick(&mut c_cfg);
    let mut c_store = Store::default();
    let mut c_out = Vec::new();
    let mut rc = Replica::new(
        c_cfg,
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut c_out,
    )
    .expect("C starts healing");
    c_out.clear();
    rc.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            rec1_l.first_view,
            Body::Epoch {
                record: rec1_l.to_bytes(),
            },
        ),
        &mut c_out,
    );
    let obs = drain_disk(&mut rc, &mut c_store, 2 * MS, &mut c_out);
    assert_eq!(rc.epoch(), 1);
    let c_nonce = recovery_nonce(&obs).expect("C sends epoch-1 Recovery");
    // A (primary of first_view) and B answer C in epoch 1 (2 == recovery_quorum(4)).
    let fv = rec1_l.first_view;
    let p_fv = rec1_l.members.primary_of(fv);
    assert_eq!(p_fv, 0);
    for peer in [0u16, 1] {
        rc.receive(
            3 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                1,
                0,
                fv,
                Body::RecoveryResponse {
                    nonce: c_nonce,
                    commit: 2,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: fv,
                    head_hash: h_el,
                },
            ),
            &mut c_out,
        );
    }
    assert_eq!(rc.role(), Role::Backup, "L-2: C finishes R10 using A and B");
    assert_eq!(rc.view(), fv);
}

/// Test 26: branch 1 `(W0, h)` and branch 2 `(W0 + 1, h)` boundary edges,
/// self-written entry always passes, inherited `W0 - 1` limit case waits in R10
/// with explicit reason and resumes when peer returns, multi-epoch jump forces
/// R10, and crash persistence points preserve `Healing` / `Mark` until cleared.
#[test]
fn test26_mark_boundary_edges_limit_case_and_persistence_points() {
    // Branch 1: from_normal_primary = true -> (W0, h).
    let b1_mark = HealingMark::from_round(5, 10, true);
    assert_eq!(
        b1_mark,
        HealingMark {
            view: 5,
            position: 10
        }
    );
    assert!(b1_mark.passes(5, 10), "W0 at h passes in branch 1");
    assert!(!b1_mark.passes(4, 10), "W0 - 1 at h fails in branch 1");
    assert!(
        b1_mark.passes(0, 11),
        "any view at h + 1 passes in branch 1"
    );

    // Branch 2: from_normal_primary = false -> (W0 + 1, h).
    let b2_mark = HealingMark::from_round(5, 10, false);
    assert_eq!(
        b2_mark,
        HealingMark {
            view: 6,
            position: 10
        }
    );
    assert!(!b2_mark.passes(5, 10), "W0 at h fails in branch 2");
    assert!(b2_mark.passes(6, 10), "W0 + 1 at h passes in branch 2");
    assert!(
        b2_mark.passes(0, 11),
        "any view at h + 1 passes in branch 2"
    );
    // Entry written by the marked replica itself as primary (view >= W0 + 1) always passes.
    assert!(b1_mark.passes(6, 1));
    assert!(b2_mark.passes(6, 1));

    // Limit case: inherited entry of view W0 - 1 (view 2) at q = 2 with mark (3, 2)
    // held locally -> enters R10 and reports wait_reason + healing_mark, sends no vote/ack.
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (batch1, h1) = ord_batch(1, 1, 0, b"one");
    let (_, rec1, e_low, h_low) = make_add_entry(&m0, (40, 1), 20, 2, 2, h1, 1);
    let mark = HealingMark {
        view: 3,
        position: 2,
    };
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            10,
            0,
            MemberRole::Member,
            AreaMark::Mark(mark),
            &rec0,
        )),
        ..Store::default()
    };
    store.batches.insert(1, batch1.clone());
    store.batches.insert(2, e_low.clone());
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 260);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("starts");
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r, &mut store, 2 * MS, &mut out);
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.role(), Role::Recovering);
    assert!(!r.is_anchored());
    assert!(r.wait_reason().is_some(), "must state why it waits in R10");
    assert_eq!(r.healing_mark(), Some(mark), "mark preserved during R10");
    assert!(!sent(&obs).iter().any(|(_, m)| matches!(
        m.body,
        Body::PrepareOk { .. }
            | Body::StartViewChange
            | Body::DoViewChange { .. }
            | Body::PreVoteAnswer { .. }
    )));
    // Only 1 peer (20) answers -> stays waiting (1 < recovery_quorum(4) = 2).
    let nonce = recovery_nonce(&obs).expect("Recovery sent");
    let fv = rec1.first_view;
    out.clear();
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fv,
            Body::RecoveryResponse {
                nonce,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: fv,
                head_hash: h_low,
            },
        ),
        &mut out,
    );
    assert_eq!(
        r.role(),
        Role::Recovering,
        "must wait while second peer is lost"
    );
    // Second peer (30) returns -> exits Recovering and progresses!
    r.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            1,
            0,
            fv,
            Body::RecoveryResponse {
                nonce,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: fv,
                head_hash: h_low,
            },
        ),
        &mut out,
    );
    assert_eq!(r.role(), Role::Backup);
    assert_eq!(r.view(), fv);

    // Multi-epoch jump while carrying a mark (epoch 0 -> epoch 2 even with q > h) forces R10.
    let (_, rec2, _, _) = make_add_entry(&rec1.members, (50, 2), 20, 9, fv, h_low, 2);
    let mut j_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            10,
            0,
            MemberRole::Member,
            AreaMark::Mark(mark),
            &rec0,
        )),
        ..Store::default()
    };
    j_store.batches.insert(1, batch1.clone());
    out.clear();
    let mut rj = Replica::new(cfg.clone(), j_store.boot(), 0, &mut out).expect("starts");
    out.clear();
    rj.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2.first_view,
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rj, &mut j_store, 2 * MS, &mut out);
    assert_eq!(rj.epoch(), 2);
    assert_eq!(
        rj.role(),
        Role::Recovering,
        "multi-epoch jump with mark must use R10"
    );
    assert!(j_store.superblock.expect("sb").recovering);

    // Branch 2 mark (W0 + 1, h) edge via check_view_only crossing: W0 at h -> R10 without mutating log.
    let (stale2, h_stale2) = ord_batch(2, 1, h1, b"keep-until-checked");
    let (_, rec1_w0, e_w0, h_w0) = make_add_entry(&m0, (40, 1), 20, 2, 5, h1, 1);
    let mut b2_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 6,
            voted_view: 6,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            10,
            0,
            MemberRole::Member,
            AreaMark::Mark(HealingMark::from_round(5, 2, false)),
            &rec0,
        )),
        ..Store::default()
    };
    b2_store.batches.insert(1, batch1);
    b2_store.batches.insert(2, stale2);
    out.clear();
    let mut rb2 = Replica::new(cfg, b2_store.boot(), 0, &mut out).expect("starts");
    out.clear();
    rb2.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1_w0.first_view,
            Body::Epoch {
                record: rec1_w0.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(rb2.is_crossing());
    out.clear();
    rb2.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1_w0.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1_w0.first_view,
                head: 2,
                head_hash: h_w0,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&e_w0)],
            },
        ),
        &mut out,
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
        "failed check_view_only mark check must enter R10 without truncating log first"
    );
    assert_eq!(rb2.epoch(), 1);
    assert_eq!(rb2.role(), Role::Recovering);
    assert_eq!(rb2.hash_at(Lsn(2)), Some(h_stale2));
}

/// Regression test for marked backup ack capping on an inherited Replace entry:
/// when a backup carries `HealingMark(5, 2)` that fails `passes(4, 2)` for an
/// inherited `Replace { old: (1, 0), new: (4, 1) }` at `q = 2` (`batch_view = 4`),
/// it caps `PrepareOk.head` at `q - 1 = 1` so the primary waits until learner
/// `(4, 1)` durably holds `q = 2`. Both the primary and the promoted learner then
/// enter epoch 1 anchored via R4, giving the marked backup two anchored peers to
/// complete its R10 recovery round.
#[test]
fn test26b_marked_backup_caps_ack_below_inherited_replace_until_learner_catches_up() {
    let m0 = addressed_members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let m1 = Members::from_vec(vec![
        addressed_member(0, 0),
        addressed_member(4, 1),
        addressed_member(2, 0),
    ])
    .expect("valid replaced member list");
    let (b1, h1) = ord_batch(1, 4, 0, b"one");
    let fv = compute_first_view(&m0, &m1, 1, 4).expect("valid first view");
    let entry = EntryBody {
        kind: ChangeKind::Replace,
        epoch: 1,
        first_view: fv,
        members: m1,
    };
    let mut e_buf = Vec::new();
    let h_e2 = encode_group_entry_batch(&mut e_buf, 2, 4, h1, Timestamp(202), &entry)
        .expect("encode replace batch");
    let e2 = Bytes::from(e_buf);
    let rec1 = entry.into_record(2, h_e2);

    let mark = HealingMark::from_round(5, 2, true);
    assert!(!mark.passes(4, 2));

    let mut s0 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 5,
            voted_view: 5,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            0,
            0,
            MemberRole::Member,
            AreaMark::Mark(mark),
            &rec0,
        )),
        ..Store::default()
    };
    s0.batches.insert(1, b1.clone());
    s0.batches.insert(2, e2.clone());

    let mut s1 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 4,
            voted_view: 4,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(1, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    s1.batches.insert(1, b1.clone());
    s1.batches.insert(2, e2.clone());

    let mut s2 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 4,
            voted_view: 4,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(2, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    s2.batches.insert(1, b1.clone());
    s2.batches.insert(2, e2.clone());

    let mut s4 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 4,
            voted_view: 4,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(4, 1, MemberRole::Learner, AreaMark::None, &rec0)),
        ..Store::default()
    };
    s4.batches.insert(1, b1.clone());

    let make_cfg = |node, stint, seed| {
        let mut cfg = Config::new(CLUSTER, 0, node, stint, seed);
        quick(&mut cfg);
        cfg
    };
    let mut out0 = Vec::new();
    let mut out1 = Vec::new();
    let mut out2 = Vec::new();
    let mut out4 = Vec::new();
    let mut r0 = Replica::new(make_cfg(0, 0, 261), s0.boot(), 0, &mut out0).expect("r0");
    let mut r1 = Replica::new(make_cfg(1, 0, 262), s1.boot(), 0, &mut out1).expect("r1");
    let mut r2 = Replica::new(make_cfg(2, 0, 263), s2.boot(), 0, &mut out2).expect("r2");
    let mut r4 = Replica::new(make_cfg(4, 1, 264), s4.boot(), 0, &mut out4).expect("r4");
    let _ = drain_disk(&mut r0, &mut s0, 0, &mut out0);
    let _ = drain_disk(&mut r1, &mut s1, 0, &mut out1);
    let _ = drain_disk(&mut r2, &mut s2, 0, &mut out2);
    let _ = drain_disk(&mut r4, &mut s4, 0, &mut out4);

    // Move node 2 (primary of view 5) into view 5 with inherited open entry at q = 2.
    let mut wire: VecDeque<(u16, Message)> = VecDeque::new();
    let enqueue = |wire: &mut VecDeque<(u16, Message)>, obs: Vec<Output>| {
        for o in obs {
            if let Output::Send { to, message } = o {
                wire.push_back((to, message));
            }
        }
    };
    let mut dvc_out = Vec::new();
    for (from, r, s) in [(1u16, &mut r2, &mut s2), (2u16, &mut r1, &mut s1)] {
        r.receive(
            MS,
            Message::in_epoch(CLUSTER, 0, from, 0, 0, 5, Body::StartViewChange),
            &mut dvc_out,
        );
        let obs = drain_disk(r, s, MS, &mut dvc_out);
        enqueue(&mut wire, obs);
    }
    let mut now = 2 * MS;
    let mut saw_capped_ack = false;
    let step_node = |now: u64,
                     id: u16,
                     msg: Message,
                     r: &mut Replica,
                     s: &mut Store,
                     out: &mut Vec<Output>,
                     saw_capped_ack: &mut bool| {
        r.receive(now, msg, out);
        let obs = drain_disk(r, s, now, out);
        for o in &obs {
            if id == 0
                && let Output::Send {
                    to: 2,
                    message:
                        Message {
                            body: Body::PrepareOk { head, .. },
                            ..
                        },
                } = o
            {
                assert_eq!(
                    *head, 1,
                    "marked backup must cap PrepareOk.head below inherited q=2"
                );
                *saw_capped_ack = true;
            }
        }
        obs
    };
    // Deliver view-5 messages while holding back all frames to learner 4.
    let mut held_for_4: Vec<Message> = Vec::new();
    while let Some((to, msg)) = wire.pop_front() {
        now += 100;
        let obs = match to {
            0 => step_node(
                now,
                0,
                msg,
                &mut r0,
                &mut s0,
                &mut out0,
                &mut saw_capped_ack,
            ),
            1 => step_node(
                now,
                1,
                msg,
                &mut r1,
                &mut s1,
                &mut out1,
                &mut saw_capped_ack,
            ),
            2 => step_node(
                now,
                2,
                msg,
                &mut r2,
                &mut s2,
                &mut out2,
                &mut saw_capped_ack,
            ),
            4 => {
                held_for_4.push(msg);
                continue;
            }
            _ => continue,
        };
        enqueue(&mut wire, obs);
    }
    assert!(
        saw_capped_ack,
        "expected marked backup 0 to send capped PrepareOk"
    );
    assert_eq!(r2.role(), Role::Primary);
    assert_eq!(r2.view(), 5);
    assert_eq!(
        r2.epoch(),
        0,
        "primary must not commit inherited Replace before learner holds q=2"
    );
    assert_eq!(r0.role(), Role::Backup);
    assert_eq!(r0.view(), 5);

    // Release learner 4's queued frames; once it holds q = 2, both node 2 and
    // node 4 adopt epoch 1 anchored via R4, and node 0 completes R10 from them.
    for msg in held_for_4 {
        now += 100;
        let obs = step_node(
            now,
            4,
            msg,
            &mut r4,
            &mut s4,
            &mut out4,
            &mut saw_capped_ack,
        );
        enqueue(&mut wire, obs);
    }
    while let Some((to, msg)) = wire.pop_front() {
        now += 100;
        let obs = match to {
            0 => step_node(
                now,
                0,
                msg,
                &mut r0,
                &mut s0,
                &mut out0,
                &mut saw_capped_ack,
            ),
            1 => step_node(
                now,
                1,
                msg,
                &mut r1,
                &mut s1,
                &mut out1,
                &mut saw_capped_ack,
            ),
            2 => step_node(
                now,
                2,
                msg,
                &mut r2,
                &mut s2,
                &mut out2,
                &mut saw_capped_ack,
            ),
            4 => step_node(
                now,
                4,
                msg,
                &mut r4,
                &mut s4,
                &mut out4,
                &mut saw_capped_ack,
            ),
            _ => continue,
        };
        enqueue(&mut wire, obs);
    }
    for _ in 0..40 {
        if r0.is_anchored() && r0.role() != Role::Recovering {
            break;
        }
        now += 10 * MS;
        for (r, s, out) in [
            (&mut r0, &mut s0, &mut out0),
            (&mut r2, &mut s2, &mut out2),
            (&mut r4, &mut s4, &mut out4),
        ] {
            r.tick(now, out);
            let obs = drain_disk(r, s, now, out);
            enqueue(&mut wire, obs);
        }
        while let Some((to, msg)) = wire.pop_front() {
            now += 100;
            let obs = match to {
                0 => step_node(
                    now,
                    0,
                    msg,
                    &mut r0,
                    &mut s0,
                    &mut out0,
                    &mut saw_capped_ack,
                ),
                1 => step_node(
                    now,
                    1,
                    msg,
                    &mut r1,
                    &mut s1,
                    &mut out1,
                    &mut saw_capped_ack,
                ),
                2 => step_node(
                    now,
                    2,
                    msg,
                    &mut r2,
                    &mut s2,
                    &mut out2,
                    &mut saw_capped_ack,
                ),
                4 => step_node(
                    now,
                    4,
                    msg,
                    &mut r4,
                    &mut s4,
                    &mut out4,
                    &mut saw_capped_ack,
                ),
                _ => continue,
            };
            enqueue(&mut wire, obs);
        }
    }
    assert_eq!(r2.epoch(), 1);
    assert!(
        r2.is_anchored(),
        "node 2 must adopt epoch 1 anchored via R4"
    );
    assert_eq!(r4.epoch(), 1);
    assert!(r4.is_anchored(), "learner 4 must promote anchored via R4");
    assert_eq!(r1.epoch(), 1);
    assert_eq!(r1.member_role(), MemberRole::Retired);
    assert_eq!(r0.epoch(), 1);
    assert!(
        r0.is_anchored(),
        "node 0 must complete R10 recovery from anchored peers 2 and 4"
    );
    assert!(r0.view() >= rec1.first_view);
    assert_ne!(r0.role(), Role::Recovering);
}

/// Binding safety3 N1: the recovery mark persisted at anchoring is ALWAYS the
/// recovery round's `(W, h)`, even if the replica follows a later view after
/// its round and is anchored there by `declare` without a new recovery round.
#[test]
fn n1_mark_keeps_recovery_rounds_view_and_head_when_anchored_in_a_later_view() {
    let mut cfg = Config::new(CLUSTER, 0, 1, 3, 901);
    quick(&mut cfg);
    let mut store = Store::default();
    let mut start_out = Vec::new();
    let mut r = Replica::new(
        cfg.clone(),
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut start_out,
    )
    .expect("starts healing");
    assert!(r.is_healing());
    assert!(!r.is_anchored());
    let nonce = recovery_nonce(&start_out).expect("Recovery sent");

    let (b1, h1) = ord_batch(1, 1, 0, b"b1");
    let (b2, h2) = ord_batch(2, 3, h1, b"b2");
    let (b3, h3) = ord_batch(3, 5, h2, b"b3");
    let (b4, h4) = ord_batch(4, 5, h3, b"b4");

    // Step 1: Complete the recovery round in W0 = 3 (3 % 3 == 0 -> primary 0) with head h0 = 2.
    let mut out = Vec::new();
    for peer in [0u16, 2] {
        r.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                0,
                0,
                3,
                Body::RecoveryResponse {
                    nonce,
                    commit: 2,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 3,
                    head_hash: h2,
                },
            ),
            &mut out,
        );
    }
    let _ = drain_disk(&mut r, &mut store, MS, &mut out);
    assert_eq!(r.role(), Role::Backup);
    assert_eq!(r.view(), 3);
    assert!(!r.is_anchored(), "not anchored yet before declare");
    assert!(r.is_healing());

    // Step 2: Before headers arrive in view 3, primary 2 of LATER view W1 = 5 (5 % 3 == 2)
    // sends Commit with head h1 = 4 -> `follow` moves replica 1 to view 5 with NO new round!
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            2,
            0,
            0,
            5,
            Body::Commit {
                commit: 4,
                commit_mem: 4,
                head: 4,
                round: 1,
            },
        ),
        &mut out,
    );
    let mid_obs = drain_disk(&mut r, &mut store, 2 * MS, &mut out);
    assert_eq!(r.view(), 5);
    assert!(!r.is_anchored());
    assert!(r.is_healing(), "intermediate write must stay healing");
    let mid_sb = mid_obs
        .iter()
        .find_map(|o| match o {
            Output::Disk(DiskOp::SuperblockWithArea(st, area)) => Some((*st, area.clone())),
            _ => None,
        })
        .expect("intermediate recovering SuperblockWithArea");
    assert!(mid_sb.0.recovering);
    assert_eq!(
        GroupArea::decode(&mid_sb.1).expect("decode").mark,
        AreaMark::Healing
    );
    // Persistence point check: crashing right after intermediate recovering write reloads Healing.
    let mut crash_out = Vec::new();
    let after_crash = Replica::new(cfg.clone(), store.boot(), 2 * MS, &mut crash_out).expect("ok");
    assert!(after_crash.is_healing());
    assert!(!after_crash.is_anchored());

    // Step 3: Sync headers and batches 1..=4 in view 5 so `declare` anchors replica 1 in view 5.
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            2,
            0,
            0,
            5,
            Body::Headers {
                normal: true,
                log_view: 5,
                head: 4,
                head_hash: h4,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    make_marked_header(&b1),
                    make_marked_header(&b2),
                    make_marked_header(&b3),
                    make_marked_header(&b4),
                ],
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut r, &mut store, 3 * MS, &mut out);
    let mut anchor_obs = Vec::new();
    for (first, frame, hash) in [(1, b1, h1), (2, b2, h2), (3, b3, h3), (4, b4, h4)] {
        r.receive(
            4 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                2,
                0,
                0,
                5,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame),
                },
            ),
            &mut out,
        );
        anchor_obs.extend(drain_disk(&mut r, &mut store, 4 * MS, &mut out));
    }
    assert!(r.is_anchored());
    assert_eq!(r.view(), 5);
    assert_eq!(r.commit(), Lsn(4));
    let expected = HealingMark {
        view: 3,
        position: 2,
    };
    assert_eq!(
        r.healing_mark(),
        Some(expected),
        "N1: mark must be the recovery round's (W0=3, h0=2), NOT the anchoring view's (5, 4)"
    );
    let (anchor_state, anchor_area) = anchor_obs
        .iter()
        .rev()
        .find_map(|o| match o {
            Output::Disk(DiskOp::SuperblockWithArea(st, area)) if !st.recovering => {
                Some((*st, area.clone()))
            }
            _ => None,
        })
        .expect("anchoring SuperblockWithArea");
    assert_eq!(anchor_state.view, 5);
    assert_eq!(anchor_state.voted_view, 5);
    assert_eq!(
        GroupArea::decode(&anchor_area).expect("decode").mark,
        AreaMark::Mark(expected)
    );
    // Crash right after anchoring write reloads mark (3, 2).
    let reboot = Replica::new(cfg, store.boot(), 5 * MS, &mut Vec::new()).expect("reboot");
    assert!(reboot.is_anchored());
    assert_eq!(reboot.healing_mark(), Some(expected));
}

/// Binding safety3 N2: five-member schedule (`[A=0, B=1, C=2, D=3, X=4]`):
/// A (primary of V=5) counts E at q=2 and adopts with X; A dies and X loses its
/// disk; B (primary of W0=6) with head < q answers X as a backup of V=5; B, C,
/// and D form W0=6 under B; C and D answer X in W0=6. Even with 3 answers
/// (`recovery_quorum(5) == 3`), B's kept answer has view 5 != 6, so X MUST wait.
#[test]
fn n2_five_member_recovery_waits_when_top_view_primary_answered_in_lower_view() {
    assert_eq!(quorum(5), 3);
    assert_eq!(recovery_quorum(5), 3);
    const VIEW_V: u64 = 5; // primary 5 % 5 == 0 (A)
    const VIEW_W0: u64 = 6; // primary 6 % 5 == 1 (B)
    const NODE_B: u16 = 1;
    const NODE_C: u16 = 2;
    const NODE_D: u16 = 3;
    const NODE_X: u16 = 4;

    let (b1, h1) = ord_batch(1, VIEW_V, 0, b"below-q");
    let m0 = addressed_members(&[(0, 0), (1, 0), (2, 0), (3, 0), (4, 0)]);
    let (_, _rec1, _e_at_q, h_q) = make_add_entry(&m0, (5, 1), 0, 2, VIEW_V, h1, 1);

    // X loses its disk after adopting with A; A dies; X boots unanchored.
    let mut cfg = Config::new(CLUSTER, 0, NODE_X, 5, 902);
    quick(&mut cfg);
    let mut store = Store::default();
    let mut start_out = Vec::new();
    let mut rx = Replica::new(
        cfg,
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut start_out,
    )
    .expect("X starts healing");
    assert_eq!(rx.role(), Role::Recovering);
    let nonce = recovery_nonce(&start_out).expect("X sends Recovery");

    // B (head = 1 < q = 2) answers X as a backup of view V = 5.
    let mut out = Vec::new();
    rx.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            NODE_B,
            0,
            0,
            VIEW_V,
            Body::RecoveryResponse {
                nonce,
                commit: 1,
                head: 1,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: VIEW_V,
                head_hash: h1,
            },
        ),
        &mut out,
    );
    assert_eq!(rx.role(), Role::Recovering);

    // B, C, D form W0 = 6 under B; C and D answer X in W0 = 6.
    for peer in [NODE_C, NODE_D] {
        rx.receive(
            2 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                0,
                0,
                VIEW_W0,
                Body::RecoveryResponse {
                    nonce,
                    commit: 1,
                    head: 1,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: VIEW_W0,
                    head_hash: h1,
                },
            ),
            &mut out,
        );
    }
    // 3 == recovery_quorum(5) answers are present (B@5, C@6, D@6), top = 6,
    // primary_of(6) = B, but B's answer was in view 5 != 6 -> MUST WAIT!
    assert_eq!(
        rx.role(),
        Role::Recovering,
        "N2: round must wait when top view's primary only answered in a lower view"
    );
    assert!(!rx.is_anchored());
    assert!(rx.healing_mark().is_none());
    assert!(
        !out.iter().any(|o| matches!(o, Output::Disk(_))),
        "waiting round must write no superblock"
    );
    assert!(
        !sent(&out)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::HeadersRequest { .. })),
        "waiting round must not start syncing against stale lower-view head"
    );

    // Non-normal answer from B in W0 = 6 must also keep the round waiting.
    rx.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            NODE_B,
            0,
            0,
            VIEW_W0,
            Body::RecoveryResponse {
                nonce,
                commit: 1,
                head: 1,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: VIEW_V,
                head_hash: h1,
            },
        ),
        &mut out,
    );
    assert_eq!(rx.role(), Role::Recovering);

    // Delayed lower-view answer from C (view 5) must NOT overwrite C's view-6 answer.
    rx.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            NODE_C,
            0,
            0,
            VIEW_V,
            Body::RecoveryResponse {
                nonce,
                commit: 1,
                head: 1,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: VIEW_V,
                head_hash: h1,
            },
        ),
        &mut out,
    );
    assert_eq!(rx.role(), Role::Recovering);

    // Once B itself answers in W0 = 6 as normal primary (head = 2), the round ends.
    let (b2_w0, h2_w0) = ord_batch(2, VIEW_W0, h1, b"in-w0");
    assert_ne!(h_q, 0);
    rx.receive(
        5 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            NODE_B,
            0,
            0,
            VIEW_W0,
            Body::RecoveryResponse {
                nonce,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: VIEW_W0,
                head_hash: h2_w0,
            },
        ),
        &mut out,
    );
    assert_eq!(rx.role(), Role::Backup);
    assert_eq!(rx.view(), VIEW_W0);
    let _ = drain_disk(&mut rx, &mut store, 5 * MS, &mut out);
    rx.receive(
        6 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            NODE_B,
            0,
            0,
            VIEW_W0,
            Body::Headers {
                normal: true,
                log_view: VIEW_W0,
                head: 2,
                head_hash: h2_w0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&b1), make_marked_header(&b2_w0)],
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rx, &mut store, 6 * MS, &mut out);
    for (first, frame, hash) in [(1, b1, h1), (2, b2_w0, h2_w0)] {
        rx.receive(
            7 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                NODE_B,
                0,
                0,
                VIEW_W0,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame),
                },
            ),
            &mut out,
        );
        let _ = drain_disk(&mut rx, &mut store, 7 * MS, &mut out);
    }
    assert!(rx.is_anchored());
    assert_eq!(
        rx.healing_mark(),
        Some(HealingMark {
            view: VIEW_W0,
            position: 2
        })
    );
}

/// Test 28: single-member trust rule — anchors only from a trusted whole copy
/// listing it alone; stays idle with no superblock, with a `recovering`
/// superblock, or when an open removal-to-1 forces R10 with nobody to ask.
#[test]
fn test28_single_member_trust_rule_and_open_removal_to_one() {
    let mut cfg = Config::new(CLUSTER, 0, 0, 1, 280);
    quick(&mut cfg);

    // 1. No whole copy (`superblock: None`) -> idle, ZERO disk writes, ZERO sends.
    let mut out = Vec::new();
    let mut r_none = Replica::new(
        cfg.clone(),
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("constructs idle");
    assert!(r_none.is_idle());
    assert!(!r_none.is_anchored());
    assert!(r_none.is_healing());
    assert!(r_none.wait_reason().is_some());
    assert_eq!(r_none.role(), Role::Recovering);
    assert!(!out.iter().any(|o| matches!(o, Output::Disk(_))));
    assert!(sent(&out).is_empty());
    let mut recs = Records::new();
    recs.push(b"nope");
    assert!(r_none.submit(&recs, &mut out).is_err());
    assert!(r_none.read(MS, 1, &mut out).is_err());
    out.clear();
    for step in 1..=20u64 {
        r_none.tick(step * cfg.election_timeout, &mut out);
    }
    assert!(
        out.is_empty(),
        "idle single member must stay silent on tick"
    );

    // 2. Trusted `recovering: true` copy -> idle, ZERO disk writes, ZERO sends.
    out.clear();
    let mut r_rec = Replica::new(
        cfg.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("constructs idle");
    assert!(r_rec.is_idle());
    assert!(r_rec.wait_reason().is_some());
    assert!(!out.iter().any(|o| matches!(o, Output::Disk(_))));
    assert!(sent(&out).is_empty());
    out.clear();
    r_rec.tick(cfg.election_timeout * 5, &mut out);
    assert!(out.is_empty());

    // 3. Trusted non-recovering whole copy -> anchors and commits on its own.
    let mut st = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            ..SuperblockState::default()
        }),
        ..Store::default()
    };
    out.clear();
    let mut r_ok = Replica::new(cfg, st.boot(), 0, &mut out).expect("anchors");
    assert!(!r_ok.is_idle());
    assert!(r_ok.is_anchored());
    let _ = drain_disk(&mut r_ok, &mut st, MS, &mut out);
    assert_eq!(r_ok.role(), Role::Primary);
    let lsn1 = r_ok.submit(&recs, &mut out).expect("commits alone");
    let _ = drain_disk(&mut r_ok, &mut st, 2 * MS, &mut out);
    assert_eq!(r_ok.commit(), lsn1);

    // 4. Open removal-to-1 `[10, 20] -> [10]` where 10 carries mark (3, 2) and E has view 1 < 3:
    // enters epoch 1 unanchored, has nobody to ask for R10, stays idle with wait_reason.
    let m2 = addressed_members(&[(10, 0), (20, 0)]);
    let rec0 = GroupRecord::formation(m2.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (_, rec1, e_rm, _) = make_remove_entry(&m2, 20, 10, 2, 1, h1, 1);
    assert_eq!(rec1.members.len(), 1);
    let mut rm_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            10,
            0,
            MemberRole::Member,
            AreaMark::Mark(HealingMark {
                view: 3,
                position: 2,
            }),
            &rec0,
        )),
        ..Store::default()
    };
    rm_store.batches.insert(1, b1);
    rm_store.batches.insert(2, e_rm);
    let mut cfg10 = Config::new(CLUSTER, 0, 10, 1, 281);
    quick(&mut cfg10);
    out.clear();
    let mut r10 = Replica::new(cfg10, rm_store.boot(), 0, &mut out).expect("starts");
    out.clear();
    r10.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r10, &mut rm_store, 2 * MS, &mut out);
    assert_eq!(r10.epoch(), 1);
    assert!(r10.is_idle(), "sole member forced into R10 must stay idle");
    assert!(!r10.is_anchored());
    assert!(r10.wait_reason().is_some());
    assert!(
        !sent(&obs)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::Recovery { .. })),
        "sole member sends no Recovery frames"
    );
}

/// Test 32: choice-(a) premises P1 (encode with `self.view`, never re-encode on
/// inherit), P2 (refuse `Prepare` with `h.view > msg.view`), D313 hand-over on
/// primary restart, and last-view bar (`LAST_VIEW`).
#[test]
fn test32_premises_p1_p2_d313_handover_and_last_view_bar() {
    // P1: primary encodes with self.view, and inheriting primary preserves original batch view.
    let (b1_v0, h1) = ord_batch(1, 0, 0, b"written-in-v0");
    let mut st0 = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(0),
            commit_chain_hash: 0,
            ..SuperblockState::default()
        }),
        ..Store::default()
    };
    st0.batches.insert(1, b1_v0.clone());
    let mut cfg0 = Config::new(CLUSTER, 0, 0, 3, 320);
    quick(&mut cfg0);
    let mut out = Vec::new();
    let mut r0 = Replica::new(cfg0, st0.boot(), 0, &mut out).expect("starts");
    let _ = drain_disk(&mut r0, &mut st0, 0, &mut out);
    // Win view 3 (3 % 3 == 0 -> node 0) inheriting batch 1 of view 0.
    let mut now = MS;
    while r0.role() != Role::Primary {
        out.clear();
        r0.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 1, 0, 0, 3, Body::StartViewChange),
            &mut out,
        );
        r0.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                1,
                0,
                0,
                3,
                Body::DoViewChange {
                    log_view: 0,
                    commit: 0,
                    head: 1,
                    head_hash: h1,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            ),
            &mut out,
        );
        let _ = drain_disk(&mut r0, &mut st0, now, &mut out);
        now += MS;
        assert!(now < 20 * MS);
    }
    assert_eq!(r0.view(), 3);
    assert_eq!(
        r0.hash_at(Lsn(1)),
        Some(h1),
        "P1: inheriting primary must keep original batch hash (never re-encode)"
    );
    let (inherited_hdr, _) = check_replica_batch(&st0.batches[&1]).expect("batch 1");
    assert_eq!(inherited_hdr.view, 0);

    // New submit in view 3 encodes with self.view == 3.
    let mut recs = Records::new();
    recs.push(b"written-in-v3");
    out.clear();
    let lsn2 = r0.submit(&recs, &mut out).expect("submit");
    assert_eq!(lsn2, Lsn(2));
    let prep_frame = sent(&out)
        .into_iter()
        .find_map(|(_, m)| match &m.body {
            Body::Prepare { frame, .. } => Some(frame.clone()),
            _ => None,
        })
        .expect("Prepare sent");
    let (new_hdr, _) = check_replica_batch(&prep_frame).expect("valid new batch");
    assert_eq!(new_hdr.view, 3, "P1: primary must encode with self.view");
    let _ = drain_disk(&mut r0, &mut st0, now, &mut out);

    // P2: backup in view 2 refuses Prepare whose batch header has view 4 > 2.
    let mut cfg1 = Config::new(CLUSTER, 0, 1, 3, 321);
    quick(&mut cfg1);
    let mut r1 = Replica::new(
        cfg1,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 2,
                voted_view: 2,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    let (future_batch, _) = ord_batch(1, 4, 0, b"from-future-view");
    let anom_before = r1.counters().anomalies;
    out.clear();
    r1.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            2, // primary of view 2 (2 % 3 == 2)
            0,
            0,
            2,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: future_batch,
            },
        ),
        &mut out,
    );
    assert_eq!(
        r1.head(),
        Lsn(0),
        "P2: batch with h.view > msg.view must be refused"
    );
    assert!(r1.counters().anomalies > anom_before);

    // D313: trusted primary of view 4 (4 % 3 == 1 -> node 1) hands view on to 5 at restart.
    let mut cfg_d = Config::new(CLUSTER, 0, 1, 3, 322);
    quick(&mut cfg_d);
    out.clear();
    let rd = Replica::new(
        cfg_d,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 4,
                voted_view: 4,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    assert_eq!(
        rd.view(),
        5,
        "restarted primary must immediately hand view on"
    );
    assert_eq!(rd.role(), Role::ViewChange);

    // Last-view bar: restarted primary of LAST_VIEW in a 3-member group is barred from leading.
    let last_primary = (LAST_VIEW % 3) as u16;
    let peer = (last_primary + 1) % 3;
    let mut cfg_last = Config::new(CLUSTER, 0, last_primary, 3, 323);
    quick(&mut cfg_last);
    let mut st_last = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: LAST_VIEW,
            voted_view: LAST_VIEW,
            ..SuperblockState::default()
        }),
        ..Store::default()
    };
    out.clear();
    let mut rl = Replica::new(cfg_last, st_last.boot(), 0, &mut out).expect("starts");
    assert_eq!(rl.view(), LAST_VIEW);
    assert_eq!(rl.role(), Role::ViewChange);
    // Even if a peer sends StartViewChange + DoViewChange for LAST_VIEW, it stays barred.
    out.clear();
    rl.receive(
        MS,
        Message::in_epoch(CLUSTER, 0, peer, 0, 0, LAST_VIEW, Body::StartViewChange),
        &mut out,
    );
    rl.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            peer,
            0,
            0,
            LAST_VIEW,
            Body::DoViewChange {
                log_view: LAST_VIEW,
                commit: 0,
                head: 0,
                head_hash: 0,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rl, &mut st_last, MS, &mut out);
    assert_eq!(
        rl.role(),
        Role::ViewChange,
        "restarted primary in LAST_VIEW must remain barred"
    );
    assert!(rl.submit(&recs, &mut out).is_err());

    // Sanity check unused helper/import guard: encode/decode round-trip at VERSION works.
    let mut wire = Vec::new();
    let sample = Message::in_epoch(CLUSTER, 0, 0, 0, 0, 1, Body::Recovery { nonce: 7 });
    sample.encode_at(VERSION, &mut wire).expect("encode");
    let decoded = Message::decode_at(VERSION, &Bytes::from(wire)).expect("decode");
    assert_eq!(decoded.view, 1);
}

/// Regression S1: fake notices with `rec.q <= self.record.q`, aimed at a
/// committed unmarked batch, or answered with `base == rec.q` / empty `Headers`
/// are rejected without adopting.
#[test]
fn s1_empty_headers_and_lower_q_fake_notices_are_refused() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (b2_ord, h2_ord) = ord_batch(2, 0, h1, b"two-unmarked");
    let (_, rec1, _, _) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);

    // 1. In epoch 1 (q = 2), notice for epoch 2 with q = 2 <= record.q is rejected.
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 801);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r_ep1 = Replica::new(
        cfg.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: rec1.first_view,
                voted_view: rec1.first_view,
                base: Lsn(2),
                base_chain_hash: rec1.hash,
                commit_lsn: Lsn(2),
                commit_chain_hash: rec1.hash,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec1)),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts in epoch 1");
    r_ep1.note_time(Lsn(2), Timestamp(20), &[]);
    let bad_q = GroupRecord {
        epoch: 2,
        q: 2,
        hash: rec1.hash,
        first_view: rec1.first_view + 4,
        members: rec1.members.clone(),
    };
    out.clear();
    r_ep1.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            bad_q.first_view,
            Body::Epoch {
                record: bad_q.to_bytes(),
            },
        ),
        &mut out,
    );
    assert_eq!(r_ep1.epoch(), 1);
    assert_eq!(r_ep1.counters().bad_notices, 1);

    // 2. Uncommitted unmarked batch b2 at LSN 2: base == 2 jump must NOT adopt via empty Headers.
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, b2_ord.clone());
    out.clear();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("starts");
    let fake_u = GroupRecord {
        epoch: 1,
        q: 2,
        hash: h2_ord,
        first_view: rec1.first_view,
        members: rec1.members,
    };
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fake_u.first_view,
            Body::Epoch {
                record: fake_u.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());
    // Peer tries base == rec.q with empty headers -> must NOT advance shown to 2 or adopt.
    out.clear();
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fake_u.first_view,
            Body::Headers {
                normal: true,
                log_view: fake_u.first_view,
                head: 2,
                head_hash: h2_ord,
                after: 1,
                after_hash: h1,
                base: 2,
                base_hash: h2_ord,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    assert_eq!(r.epoch(), 0);
    // Peer delivers unmarked header for b2 -> rejected with bad_notices += 1.
    let bad_before = r.counters().bad_notices;
    out.clear();
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fake_u.first_view,
            Body::Headers {
                normal: true,
                log_view: fake_u.first_view,
                head: 2,
                head_hash: h2_ord,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&b2_ord)],
            },
        ),
        &mut out,
    );
    assert_eq!(r.epoch(), 0);
    assert!(!r.is_crossing());
    assert_eq!(r.counters().bad_notices, bad_before + 1);
}

/// Regression S2: stale `sb_durable` after R8+R10, `echo` before anchor in
/// `epoch > 0`, and `blank.recovering = true` on lost-disk start all prevent
/// sending `PrepareOk`, votes, pre-vote answers, or `RecoveryResponse` prematurely.
#[test]
fn s2_stale_sb_durable_echo_and_blank_recovering_block_premature_epoch_action() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    // Entry at view 1 names first_view = 5 (lower than old epoch's view 8!).
    let (_, rec1, e_frame, hq) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    assert_eq!(rec1.first_view, 5);

    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 8,
            voted_view: 8,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(
            10,
            0,
            MemberRole::Member,
            AreaMark::Mark(HealingMark {
                view: 9,
                position: 2,
            }),
            &rec0,
        )),
        ..Store::default()
    };
    store.batches.insert(1, b1.clone());
    store.batches.insert(2, e_frame);

    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 802);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("starts");
    out.clear();

    // Notice enters epoch 1 via R10; hold SuperblockWithArea IN FLIGHT (stale sb_durable.view == 8!).
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let sb_op = out
        .iter()
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::SuperblockWithArea(..)) => Some(op.clone()),
            _ => None,
        })
        .expect("R10 recovering SuperblockWithArea queued");
    let nonce = recovery_nonce(&out).expect("Recovery sent");
    out.clear();

    // Finish R10 recovery round in view 8 (8 % 4 == 0 -> primary 10? Use view 5: primary 20).
    for peer in [20u16, 30] {
        r.receive(
            2 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                1,
                0,
                5,
                Body::RecoveryResponse {
                    nonce,
                    commit: 2,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 5,
                    head_hash: hq,
                },
            ),
            &mut out,
        );
    }
    // Deliver Commit (sets echo = true), PreVote, StartViewChange, Recovery BEFORE superblock completes.
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Commit {
                commit: 2,
                commit_mem: 2,
                head: 2,
                round: 1,
            },
        ),
        &mut out,
    );
    r.receive(
        4 * MS,
        Message::in_epoch(CLUSTER, 0, 30, 1, 0, 5, Body::PreVote { nonce: 99 }),
        &mut out,
    );
    r.receive(
        4 * MS,
        Message::in_epoch(CLUSTER, 0, 30, 1, 0, 6, Body::StartViewChange),
        &mut out,
    );
    r.receive(
        4 * MS,
        Message::in_epoch(CLUSTER, 0, 30, 1, 0, 0, Body::Recovery { nonce: 88 }),
        &mut out,
    );
    let check_no_action = |ev: &[Output], why: &str| {
        assert!(
            !sent(ev).iter().any(|(_, m)| matches!(
                m.body,
                Body::PrepareOk { .. }
                    | Body::PreVoteAnswer { .. }
                    | Body::StartViewChange
                    | Body::DoViewChange { .. }
                    | Body::RecoveryResponse { .. }
            )),
            "{why}"
        );
    };
    check_no_action(
        &out,
        "must not act in epoch 1 while epoch-1 superblock is un-durable",
    );

    // Even AFTER recovering SuperblockWithArea finishes, replica is still unanchored in epoch 1 -> still NO echo/vote!
    let done = apply_op(&mut store, sb_op);
    out.clear();
    r.disk_done(5 * MS, done, &mut out);
    r.receive(
        6 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Commit {
                commit: 2,
                commit_mem: 2,
                head: 2,
                round: 2,
            },
        ),
        &mut out,
    );
    check_no_action(
        &out,
        "must not echo PrepareOk in epoch 1 before anchor is durable",
    );

    // Lost-disk start (`boot.superblock = None`) in epoch 0 view 0: sends ZERO PrepareOk!
    let mut cfg0 = Config::new(CLUSTER, 0, 1, 3, 803);
    quick(&mut cfg0);
    let mut lout = Vec::new();
    let mut rl = Replica::new(
        cfg0,
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut lout,
    )
    .expect("starts");
    let ln = recovery_nonce(&lout).expect("Recovery sent");
    lout.clear();
    for peer in [0u16, 2] {
        rl.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                0,
                0,
                0,
                Body::RecoveryResponse {
                    nonce: ln,
                    commit: 1,
                    head: 1,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: h1,
                },
            ),
            &mut lout,
        );
    }
    rl.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            0,
            0,
            0,
            Body::Prepare {
                commit: 1,
                commit_mem: 1,
                want: 0,
                frame: b1,
            },
        ),
        &mut lout,
    );
    rl.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            0,
            0,
            0,
            Body::Commit {
                commit: 1,
                commit_mem: 1,
                head: 1,
                round: 1,
            },
        ),
        &mut lout,
    );
    let mut lstore = Store::default();
    let lobs = drain_disk(&mut rl, &mut lstore, 3 * MS, &mut lout);
    check_no_action(
        &lobs,
        "lost-disk replica with blank.recovering must not ack in view 0",
    );
}

/// Regressions S3 and S4: a higher-epoch notice arriving mid-adoption is
/// ignored until the active adoption pair completes cleanly with `crossing == None`,
/// and a superseded `SuperblockWithArea` completion never marks a newer
/// un-durable epoch record as whole/sendable.
#[test]
fn s3_s4_higher_epoch_notice_mid_adoption_and_superseded_superblock_with_area() {
    let m0 = addressed_members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (_, rec1, e2, h2) = make_add_entry(&m0, (3, 1), 1, 2, 1, h1, 1);
    let (b3_old, _) = ord_batch(3, 1, h2, b"cut-me");
    let (_, rec2, _, _) = make_add_entry(&rec1.members, (4, 2), 1, 4, rec1.first_view, h2, 2);

    // S3: higher-epoch notice mid-adoption (during Cutting and during Writing).
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(0, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, e2);
    store.batches.insert(3, b3_old);
    let mut cfg = Config::new(CLUSTER, 0, 0, 1, 804);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("starts");
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    // Complete cold-cache VerifyNotice read -> enters AdoptPhase::Cutting.
    let rd = apply_op(&mut store, DiskOp::Read { first: 2 });
    out.clear();
    r.disk_done(MS, rd, &mut out);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 2 })))
    );
    // Higher-epoch notice during Cutting is ignored.
    out.clear();
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            2,
            0,
            rec2.first_view,
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "S3: must ignore higher-epoch notice during Cutting"
    );
    // Complete Truncate -> AdoptPhase::Writing.
    let td = apply_op(&mut store, DiskOp::Truncate { after: 2 });
    r.disk_done(3 * MS, td, &mut out);
    let sb_op = out
        .drain(..)
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::SuperblockWithArea(..)) => Some(op),
            _ => None,
        })
        .expect("SuperblockWithArea");
    // Higher-epoch notice during Writing is ignored.
    r.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            2,
            0,
            rec2.first_view,
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "S3: must ignore higher-epoch notice during Writing"
    );
    let sbd = apply_op(&mut store, sb_op);
    r.disk_done(5 * MS, sbd, &mut out);
    assert_eq!(r.epoch(), 1);
    assert!(!r.is_crossing());
    assert_eq!(r.commit(), Lsn(2));

    // S4: superseded SuperblockWithArea for epoch 1 completing after R10 jumped to epoch 2.
    let mut cfg4 = Config::new(CLUSTER, 0, 0, 3, 805);
    quick(&mut cfg4);
    let mut s4 = Store::default();
    out.clear();
    let mut r4 = Replica::new(
        cfg4,
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    out.clear();
    r4.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let sb1 = out
        .drain(..)
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::SuperblockWithArea(..)) => Some(op),
            _ => None,
        })
        .expect("epoch-1 SuperblockWithArea");
    // Before sb1 completes, epoch-2 notice arrives and queues sb2.
    r4.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            2,
            0,
            rec2.first_view,
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ),
        &mut out,
    );
    let sb2 = out
        .drain(..)
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::SuperblockWithArea(..)) => Some(op),
            _ => None,
        })
        .expect("epoch-2 SuperblockWithArea");
    assert_eq!(r4.epoch(), 2);

    // Complete superseded sb1 -> must NOT send any epoch-2 notice yet!
    let d1 = apply_op(&mut s4, sb1);
    r4.disk_done(3 * MS, d1, &mut out);
    out.clear();
    r4.receive(
        100 * MS,
        Message::in_epoch(CLUSTER, 0, 2, 0, 0, 1, Body::StartViewChange),
        &mut out,
    );
    assert!(
        !sent(&out)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::Epoch { .. })),
        "S4: superseded epoch-1 write must not mark epoch-2 record sendable"
    );

    // Complete sb2 -> NOW epoch-2 notice is durable and sent!
    let d2 = apply_op(&mut s4, sb2);
    r4.disk_done(101 * MS, d2, &mut out);
    out.clear();
    r4.receive(
        200 * MS,
        Message::in_epoch(CLUSTER, 0, 2, 0, 0, 1, Body::StartViewChange),
        &mut out,
    );
    assert!(sent(&out).iter().any(|(_, m)| {
        m.epoch == 2 && matches!(&m.body, Body::Epoch { record } if *record == rec2.to_bytes())
    }));
}

/// Regression S5: `install_cross_epoch` preserves committed matching tails above
/// `id.base` in the R10 branch without emitting `Truncate`, and a stale
/// `SnapInstall` completing after `retire_to` does not fall through to same-epoch install.
#[test]
fn s5_install_cross_epoch_preserves_committed_tail_and_ignores_retired_snap() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"b1");
    let (b2, h2) = ord_batch(2, 0, h1, b"b2");
    let (b3, h3) = ord_batch(3, 0, h2, b"b3");
    let (b4, h4) = ord_batch(4, 0, h3, b"b4");
    let (_, rec1, _, h5) = make_add_entry(&m0, (40, 1), 20, 5, 1, h4, 1);
    let (_, rec2_drop10, _, _) =
        make_remove_entry(&rec1.members, 10, 20, 6, rec1.first_view, h5, 2);

    // Part A: committed b1..b4 with b2 faulty (hash h2 known); peer answers Repair(2) with
    // frame=None, base=2 so snapshot at base=2 installs under rec1 (q=5 > 2 -> R10 branch).
    let (h1_hdr, _) = check_replica_batch(&b1).expect("h1");
    let (h2_hdr, _) = check_replica_batch(&b2).expect("h2");
    let (h3_hdr, _) = check_replica_batch(&b3).expect("h3");
    let (h4_hdr, _) = check_replica_batch(&b4).expect("h4");
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 806);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(
        cfg.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(4),
                commit_chain_hash: h4,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1_hdr),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(h2_hdr),
                    intact: false,
                    marked: false,
                },
                Found {
                    first: 3,
                    header: Some(h3_hdr),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 4,
                    header: Some(h4_hdr),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    let (_, _, e5, _) = make_add_entry(&m0, (40, 1), 20, 5, 1, h4, 1);
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());
    // Crossing started at anchor_pos = 1 (before faulty b2).
    out.clear();
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 5,
                head_hash: h5,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![
                    make_marked_header(&b2),
                    make_marked_header(&b3),
                    make_marked_header(&b4),
                    make_marked_header(&e5),
                ],
            },
        ),
        &mut out,
    );
    // Peer reports it already released batch 2 (base = 2), triggering snapshot transfer at base = 2.
    out.clear();
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Repair {
                first: 2,
                hash: h2,
                base: 2,
                frame: None,
            },
        ),
        &mut out,
    );
    let snap2 = Bytes::from_static(b"snap-at-2");
    out.clear();
    r.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::InstallSnap {
                snap_lsn: 2,
                total_len: snap2.len() as u64,
                base: 2,
                base_hash: h2,
                offset: 0,
                crc: crc32c(&snap2),
                chunk: snap2,
            },
        ),
        &mut out,
    );
    let mut st = Store::default();
    let obs = drain_disk(&mut r, &mut st, 5 * MS, &mut out);
    assert!(
        !obs.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
        "S5: R10 snapshot install must preserve matching committed tail without Truncate"
    );
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.commit(), Lsn(4));
    assert_eq!(r.hash_at(Lsn(4)), Some(h4));

    // Part B: retire_to clears transfer while SnapInstall is in flight -> stale SnapInstall ignored.
    let mut st_b = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    st_b.batches.insert(1, b1);
    out.clear();
    let mut rb = Replica::new(cfg, st_b.boot(), 0, &mut out).expect("starts");
    out.clear();
    rb.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    out.clear();
    rb.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 5,
                head_hash: h5,
                after: 1,
                after_hash: h1,
                base: 3,
                base_hash: h3,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    let snap3 = Bytes::from_static(b"snap-at-3");
    out.clear();
    rb.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::InstallSnap {
                snap_lsn: 3,
                total_len: snap3.len() as u64,
                base: 3,
                base_hash: h3,
                offset: 0,
                crc: crc32c(&snap3),
                chunk: snap3,
            },
        ),
        &mut out,
    );
    // Complete SnapWrite so SnapInstall is now in flight.
    let mut q: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    let w = q.pop_front().expect("SnapWrite");
    let wd = apply_op(&mut st_b, w);
    rb.disk_done(4 * MS, wd, &mut out);
    for o in out.drain(..) {
        if let Output::Disk(next) = o {
            q.push_back(next);
        }
    }
    assert!(matches!(q.front(), Some(DiskOp::SnapInstall { .. })));

    // Now epoch-2 notice removes node 10; peer answers Headers base > after -> retire_to runs!
    rb.receive(
        5 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2_drop10.first_view,
            Body::Epoch {
                record: rec2_drop10.to_bytes(),
            },
        ),
        &mut out,
    );
    rb.receive(
        6 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            rec2_drop10.first_view,
            Body::Headers {
                normal: true,
                log_view: rec2_drop10.first_view,
                head: 6,
                head_hash: rec2_drop10.hash,
                after: 1,
                after_hash: h1,
                base: 3,
                base_hash: h3,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    // Queue now holds SnapInstall followed by SuperblockWithArea(Retired).
    for o in out.drain(..) {
        if let Output::Disk(next) = o {
            q.push_back(next);
        }
    }
    let inst_op = q.pop_front().expect("stale SnapInstall");
    let id_done = apply_op(&mut st_b, inst_op);
    rb.disk_done(7 * MS, id_done, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Installed { .. })),
        "S5: stale SnapInstall after retire_to must not run same-epoch install"
    );
    assert_eq!(rb.base(), Lsn(0));
    while let Some(op) = q.pop_front() {
        let d = apply_op(&mut st_b, op);
        rb.disk_done(8 * MS, d, &mut out);
    }
    assert_eq!(rb.epoch(), 2);
    assert_eq!(rb.member_role(), MemberRole::Retired);
}

/// Regression S6: unparseable marked batch payload on disk (`parse_marked_batch_body`
/// returning `Err`) rejects the notice instead of silently skipping validation.
#[test]
fn s6_unparseable_marked_batch_on_disk_rejects_notice() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let mut bad_buf = Vec::new();
    let bad_hash = encode_marked_batch(&mut bad_buf, 2, 1, h1, b"not-a-group-record");
    let bad_frame = Bytes::from(bad_buf);
    let (bad_hdr, is_marked) = check_replica_batch(&bad_frame).expect("valid framing");
    assert!(is_marked);
    assert_eq!(header_hash(&bad_hdr, true), bad_hash);

    let rec1 = GroupRecord {
        epoch: 1,
        q: 2,
        hash: bad_hash,
        first_view: 5,
        members: addressed_members(&[(10, 0), (20, 0), (30, 0), (40, 1)]),
    };
    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, bad_frame);

    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 807);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("starts");
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r, &mut store, 2 * MS, &mut out);
    assert!(
        obs.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Read { first: 2 })))
    );
    assert_eq!(r.epoch(), 0);
    assert_eq!(r.counters().bad_notices, 1);
}

/// Regression S7: same-epoch protocol messages with `view < first_view` (and
/// `DoViewChange.log_view < first_view`) are rejected as anomalies, while
/// `Recovery` and read-only requests at `view == 0` stay accepted.
#[test]
fn s7_same_epoch_messages_below_first_view_rejected_while_recovery_and_ro_allowed() {
    let rec2 = GroupRecord {
        epoch: 2,
        q: 10,
        hash: 0xfeed,
        first_view: 5,
        members: addressed_members(&[(10, 1), (20, 5), (30, 9)]),
    };
    let mut cfg = Config::new(CLUSTER, 0, 20, 1, 808);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 5,
                voted_view: 5,
                base: Lsn(10),
                base_chain_hash: 0xfeed,
                commit_lsn: Lsn(10),
                commit_chain_hash: 0xfeed,
                ..SuperblockState::default()
            }),
            area: Some(area_for(20, 5, MemberRole::Member, AreaMark::None, &rec2)),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    r.note_time(Lsn(10), Timestamp(100), &[]);

    let rejected: Vec<(u64, Body)> = vec![
        (
            4,
            Body::Prepare {
                commit: 10,
                commit_mem: 10,
                want: 0,
                frame: Bytes::new(),
            },
        ),
        (
            4,
            Body::PrepareOk {
                head: 10,
                hash: 0xfeed,
                round: 1,
                lease: 0,
                memory: 10,
                memory_hash: 0xfeed,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
        (
            4,
            Body::Commit {
                commit: 10,
                commit_mem: 10,
                head: 10,
                round: 1,
            },
        ),
        (4, Body::StartViewChange),
        (
            4,
            Body::DoViewChange {
                log_view: 4,
                commit: 10,
                head: 10,
                head_hash: 0xfeed,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        (
            5,
            Body::DoViewChange {
                log_view: 4,
                commit: 10,
                head: 10,
                head_hash: 0xfeed,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        (
            4,
            Body::StartView {
                commit: 10,
                head: 10,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        (4, Body::PreVote { nonce: 1 }),
        (
            4,
            Body::PreVoteAnswer {
                nonce: 1,
                yes: true,
            },
        ),
        (
            4,
            Body::RecoveryResponse {
                nonce: 1,
                commit: 10,
                head: 10,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 4,
                head_hash: 0xfeed,
            },
        ),
    ];
    let before = r.counters().anomalies;
    for (v, body) in rejected {
        out.clear();
        r.receive(
            MS,
            Message::in_epoch(CLUSTER, 0, 10, 2, 1, v, body),
            &mut out,
        );
        assert!(sent(&out).is_empty());
    }
    assert_eq!(r.counters().anomalies, before + 10);

    // Recovery and read-only frames at view 0 are NOT counted as anomalies.
    let anom_after_rejects = r.counters().anomalies;
    for body in [
        Body::Recovery { nonce: 7 },
        Body::HeadersRequest { after: 10 },
        Body::RepairRequest { first: 11, hash: 1 },
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    ] {
        out.clear();
        r.receive(
            2 * MS,
            Message::in_epoch(CLUSTER, 0, 10, 2, 1, 0, body),
            &mut out,
        );
    }
    assert_eq!(r.counters().anomalies, anom_after_rejects);
}

/// Regressions S8 and B18: R10 sync passes historical marked entries (`<= record.q`)
/// while verifying exact `(marked, hash)` at `record.q`; stale minority marked
/// entries above `s.matched` trigger no false anomaly on out-of-order `Prepare`;
/// R2 blocks `q + 1` via both `Headers` and `early` `Prepare` buffering.
#[test]
fn s8_b18_r2_historical_mark_stale_minority_headers_and_early() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"b1");
    let (_, rec1, e2, h2) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    let (b3_after_e, h3_e) = ord_batch(3, rec1.first_view, h2, b"b3-ep1");
    let (b2_ord, h2_ord) = ord_batch(2, 2, h1, b"b2-ord");
    let (b3_after_ord, _h3_ord) = ord_batch(3, 2, h2_ord, b"b3-ord");

    // Part A (S8): R10 sync in epoch 1 (commit = 0 < record.q = 2) past historical mark at LSN 2.
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 809);
    quick(&mut cfg);
    let mut st_a = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec1)),
        ..Store::default()
    };
    let mut out = Vec::new();
    let mut ra = Replica::new(cfg.clone(), st_a.boot(), 0, &mut out).expect("starts");
    let na = recovery_nonce(&out).expect("Recovery");
    out.clear();
    let fv = rec1.first_view;
    for peer in [20u16, 30] {
        ra.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                1,
                0,
                fv,
                Body::RecoveryResponse {
                    nonce: na,
                    commit: 0,
                    head: 3,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: fv,
                    head_hash: h3_e,
                },
            ),
            &mut out,
        );
    }
    ra.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fv,
            Body::Headers {
                normal: true,
                log_view: fv,
                head: 3,
                head_hash: h3_e,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    make_marked_header(&b1),
                    make_marked_header(&e2),
                    make_marked_header(&b3_after_e),
                ],
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut ra, &mut st_a, 2 * MS, &mut out);
    for (first, frame, hash) in [
        (1, b1.clone(), h1),
        (2, e2.clone(), h2),
        (3, b3_after_e.clone(), h3_e),
    ] {
        ra.receive(
            3 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                20,
                1,
                0,
                fv,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame),
                },
            ),
            &mut out,
        );
        let _ = drain_disk(&mut ra, &mut st_a, 3 * MS, &mut out);
    }
    assert_eq!(ra.head(), Lsn(3));
    assert_eq!(ra.counters().marked_refused, 0);
    assert_eq!(ra.counters().anomalies, 0);

    // Part B (B18): R10 sync in epoch 1 rejects unmarked batch at LSN 2 == record.q.
    out.clear();
    let mut rb = Replica::new(
        cfg.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec1)),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    let nb = recovery_nonce(&out).expect("Recovery");
    out.clear();
    for peer in [20u16, 30] {
        rb.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                peer,
                1,
                0,
                fv,
                Body::RecoveryResponse {
                    nonce: nb,
                    commit: 0,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: fv,
                    head_hash: h2_ord,
                },
            ),
            &mut out,
        );
    }
    rb.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fv,
            Body::Headers {
                normal: true,
                log_view: fv,
                head: 2,
                head_hash: h2_ord,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&b1), make_marked_header(&b2_ord)],
            },
        ),
        &mut out,
    );
    assert_eq!(rb.counters().marked_refused, 1);
    assert_eq!(rb.counters().anomalies, 1);

    // Part C (S8): stale minority mark at LSN 2 > s.matched (1) does NOT fire false anomaly
    // when primary of view 2 (node 30) sends out-of-order Prepare(3) before Prepare(2).
    let mut st_c = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
        ..Store::default()
    };
    st_c.batches.insert(1, b1.clone());
    st_c.batches.insert(2, e2.clone());
    out.clear();
    let mut rc = Replica::new(cfg.clone(), st_c.boot(), 0, &mut out).expect("starts");
    out.clear();
    rc.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Prepare {
                commit: 1,
                commit_mem: 1,
                want: 0,
                frame: b3_after_ord,
            },
        ),
        &mut out,
    );
    assert_eq!(rc.counters().marked_refused, 0);
    assert_eq!(rc.counters().anomalies, 0);
    rc.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Prepare {
                commit: 1,
                commit_mem: 1,
                want: 0,
                frame: b2_ord,
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rc, &mut st_c, 2 * MS, &mut out);
    assert_eq!(rc.head(), Lsn(3));
    assert_eq!(rc.hash_at(Lsn(2)), Some(h2_ord));
    assert_eq!(rc.counters().anomalies, 0);

    // Part D (S8): R2 blocks LSN 3 after open marked LSN 2 via Headers AND via early Prepare.
    let (b3_bad, h3_bad) = ord_batch(3, 2, h2, b"illegal-after-mark");
    let make_ep0 = || {
        let mut st = Store {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
            ..Store::default()
        };
        st.batches.insert(1, b1.clone());
        let r = Replica::new(cfg.clone(), st.boot(), 0, &mut Vec::new()).expect("starts");
        (r, st)
    };
    let (mut rh, mut sth) = make_ep0();
    out.clear();
    rh.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Commit {
                commit: 1,
                commit_mem: 1,
                head: 3,
                round: 1,
            },
        ),
        &mut out,
    );
    rh.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Headers {
                normal: true,
                log_view: 2,
                head: 3,
                head_hash: h3_bad,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&e2), make_marked_header(&b3_bad)],
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rh, &mut sth, 2 * MS, &mut out);
    assert_eq!(rh.counters().marked_refused, 1);
    assert_eq!(rh.counters().anomalies, 1);

    let (mut re, mut ste) = make_ep0();
    out.clear();
    // Out-of-order Prepare(3) goes into early, then Prepare(2=marked) drains early -> rejected!
    re.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Prepare {
                commit: 1,
                commit_mem: 1,
                want: 0,
                frame: b3_bad,
            },
        ),
        &mut out,
    );
    re.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            0,
            0,
            2,
            Body::Prepare {
                commit: 1,
                commit_mem: 1,
                want: 0,
                frame: e2,
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut re, &mut ste, 2 * MS, &mut out);
    assert_eq!(re.head(), Lsn(2));
    assert_eq!(re.counters().marked_refused, 1);
    assert_eq!(re.counters().anomalies, 1);
}

/// Focused regressions covering crossing faulty committed batch repair (B8),
/// removal-to-1 crossing source fallback (B9), learner following 1-member group
/// (B10), same-view recovery response non-regression (B14), higher-epoch probe
/// before wrong-stint drop (B15), Boot marked validation (B16), retired
/// `confirmed() == None` & learner silent on `Recovery` (B17), and
/// `Crossing::headers` bound at `max_batches` (P2).
#[test]
fn b8_b9_b10_b14_b15_b16_b17_p2_regression_checks() {
    let m2 = addressed_members(&[(10, 0), (20, 0)]);
    let rec0 = GroupRecord::formation(m2.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"b1");
    let (_, rec1_solo, e2, h2) = make_remove_entry(&m2, 20, 10, 2, 1, h1, 1);
    let (h1_hdr, _) = check_replica_batch(&b1).expect("h1");
    let (e2_hdr, _) = check_replica_batch(&e2).expect("e2");

    // B8 + B9: removal-to-1 `[10, 20] -> [10]` notice from departed node 20 while b1 is faulty.
    let mut cfg10 = Config::new(CLUSTER, 0, 10, 1, 810);
    quick(&mut cfg10);
    let mut st = Store::default();
    st.batches.insert(2, e2.clone());
    let mut out = Vec::new();
    let mut r10 = Replica::new(
        cfg10.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1_hdr),
                    intact: false,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(e2_hdr),
                    intact: true,
                    marked: true,
                },
            ],
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    out.clear();
    r10.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1_solo.first_view,
            Body::Epoch {
                record: rec1_solo.to_bytes(),
            },
        ),
        &mut out,
    );
    let obs = drain_disk(&mut r10, &mut st, 2 * MS, &mut out);
    assert!(
        r10.is_crossing(),
        "B8+B9: must cross via departed member 20 to repair faulty b1"
    );
    assert!(sent(&obs).iter().any(|&(to, m)| {
        to == 20 && m.epoch == 0 && matches!(m.body, Body::HeadersRequest { after: 0 })
    }));
    out.clear();
    r10.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1_solo.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1_solo.first_view,
                head: 2,
                head_hash: h2,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![make_marked_header(&b1), make_marked_header(&e2)],
            },
        ),
        &mut out,
    );
    assert!(sent(&out).iter().any(|&(to, m)| {
        to == 20 && matches!(m.body, Body::RepairRequest { first: 1, hash } if hash == h1)
    }));
    out.clear();
    r10.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1_solo.first_view,
            Body::Repair {
                first: 1,
                hash: h1,
                base: 0,
                frame: Some(b1.clone()),
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut r10, &mut st, 5 * MS, &mut out);
    assert_eq!(
        r10.epoch(),
        1,
        "B8+B9: repairs faulty committed b1 and adopts solo epoch 1"
    );
    assert_eq!(r10.commit(), Lsn(2));

    // B10: learner following 1-member group boots with damaged log & asks sole member for repair.
    let mut cfgl = Config::new(CLUSTER, 0, 99, 1, 811);
    quick(&mut cfgl);
    out.clear();
    let mut learner = Replica::new(
        cfgl,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: rec1_solo.first_view,
                voted_view: rec1_solo.first_view,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1,
                ..SuperblockState::default()
            }),
            area: Some(area_for(
                99,
                0,
                MemberRole::Learner,
                AreaMark::None,
                &rec1_solo,
            )),
            batches: vec![Found {
                first: 1,
                header: Some(h1_hdr),
                intact: false,
                marked: false,
            }],
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("B10: learner following 1-member group starts");
    assert!(
        sent(&out)
            .iter()
            .any(|&(to, m)| { to == 10 && matches!(m.body, Body::RepairRequest { first: 1, .. }) })
    );
    // B17: learner never answers Recovery with normal: true.
    out.clear();
    learner.receive(
        MS,
        Message::in_epoch(CLUSTER, 0, 10, 1, 0, 0, Body::Recovery { nonce: 42 }),
        &mut out,
    );
    assert!(
        sent(&out).is_empty(),
        "B17: learner must not answer Recovery"
    );

    // B17: retired node returns confirmed() == None.
    out.clear();
    let retired = Replica::new(
        Config::new(CLUSTER, 0, 20, 1, 812),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: rec1_solo.first_view,
                voted_view: rec1_solo.first_view,
                ..SuperblockState::default()
            }),
            area: Some(area_for(
                20,
                0,
                MemberRole::Retired,
                AreaMark::None,
                &rec1_solo,
            )),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("retired starts");
    assert_eq!(
        retired.confirmed(),
        None,
        "B17: retired node has no confirmed time"
    );

    // B14: same-view RecoveryResponse regression ignored (head 5 kept over late head 1).
    let mut cfg_r = Config::new(CLUSTER, 0, 1, 3, 813);
    quick(&mut cfg_r);
    out.clear();
    let mut rr = Replica::new(
        cfg_r,
        Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    let rn = recovery_nonce(&out).expect("Recovery");
    out.clear();
    rr.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            0,
            0,
            3,
            Body::RecoveryResponse {
                nonce: rn,
                commit: 4,
                head: 5,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0x55,
            },
        ),
        &mut out,
    );
    // Late smaller (commit=1, head=1) in same view 3 must NOT overwrite (4, 5).
    rr.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            0,
            0,
            3,
            Body::RecoveryResponse {
                nonce: rn,
                commit: 1,
                head: 1,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0x11,
            },
        ),
        &mut out,
    );
    rr.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            2,
            0,
            0,
            3,
            Body::RecoveryResponse {
                nonce: rn,
                commit: 4,
                head: 5,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0x55,
            },
        ),
        &mut out,
    );
    assert_eq!(rr.role(), Role::Backup);
    // Anchoring after syncing 5 batches yields mark position 5 (not regressed 1).
    let (s1, sh1) = ord_batch(1, 3, 0, b"1");
    let (s2, sh2) = ord_batch(2, 3, sh1, b"2");
    let (s3, sh3) = ord_batch(3, 3, sh2, b"3");
    let (s4, sh4) = ord_batch(4, 3, sh3, b"4");
    let (s5, sh5) = ord_batch(5, 3, sh4, b"5");
    let mut rst = Store::default();
    rr.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            0,
            0,
            3,
            Body::Headers {
                normal: true,
                log_view: 3,
                head: 5,
                head_hash: sh5,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    make_marked_header(&s1),
                    make_marked_header(&s2),
                    make_marked_header(&s3),
                    make_marked_header(&s4),
                    make_marked_header(&s5),
                ],
            },
        ),
        &mut out,
    );
    let _ = drain_disk(&mut rr, &mut rst, 4 * MS, &mut out);
    for (first, frame, hash) in [
        (1, s1, sh1),
        (2, s2, sh2),
        (3, s3, sh3),
        (4, s4, sh4),
        (5, s5, sh5),
    ] {
        rr.receive(
            5 * MS,
            Message::in_epoch(
                CLUSTER,
                0,
                0,
                0,
                0,
                3,
                Body::Repair {
                    first,
                    hash,
                    base: 0,
                    frame: Some(frame),
                },
            ),
            &mut out,
        );
        let _ = drain_disk(&mut rr, &mut rst, 5 * MS, &mut out);
    }
    assert_eq!(
        rr.healing_mark(),
        Some(HealingMark {
            view: 3,
            position: 5
        }),
        "B14: same-view lower head must not regress recovery answer"
    );

    // B15: higher-epoch read-only request from re-added member with new stint still triggers probe.
    let mut rp = Replica::new(
        cfg10.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    out.clear();
    rp.receive(
        cfg10.heartbeat,
        Message::in_epoch(CLUSTER, 0, 20, 2, 99, 5, Body::HeadersRequest { after: 0 }),
        &mut out,
    );
    assert_eq!(rp.counters().stint_mismatches, 1);
    assert!(
        sent(&out)
            .iter()
            .any(|&(to, m)| to == 20 && matches!(m.body, Body::HeadersRequest { .. })),
        "B15: must probe higher epoch even when sender carries a newer stint"
    );
    assert!(
        !sent(&out)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::Headers { .. })),
        "B15: still must not serve read-only reply on wrong stint"
    );

    // B16: Boot rejects marked batch without header and marked batch with count != 1.
    let mut bad_hdr_two = h1_hdr;
    bad_hdr_two.count = 2;
    for bad_found in [
        Found {
            first: 1,
            header: None,
            intact: false,
            marked: true,
        },
        Found {
            first: 1,
            header: Some(bad_hdr_two),
            intact: true,
            marked: true,
        },
    ] {
        assert!(
            Replica::new(
                Config::new(CLUSTER, 0, 0, 3, 814),
                Boot {
                    superblock: Some(SuperblockState {
                        cluster_id: CLUSTER,
                        ..SuperblockState::default()
                    }),
                    area: None,
                    batches: vec![bad_found],
                    repairs: true,
                },
                0,
                &mut Vec::new(),
            )
            .is_err()
        );
    }

    // P2: Crossing::headers capped at cfg.max_batches.
    let mut cfg_cap = Config::new(CLUSTER, 0, 10, 1, 815);
    quick(&mut cfg_cap);
    cfg_cap.max_batches = 2;
    let mut rcap = Replica::new(
        cfg_cap,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            }),
            area: Some(area_for(10, 0, MemberRole::Member, AreaMark::None, &rec0)),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");
    let (p2, ph2) = ord_batch(2, 0, h1, b"p2");
    let (p3, ph3) = ord_batch(3, 0, ph2, b"p3");
    let big_rec = GroupRecord {
        epoch: 1,
        q: 4,
        hash: 0x9999,
        first_view: 5,
        members: rec1_solo.members,
    };
    out.clear();
    rcap.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Epoch {
                record: big_rec.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(rcap.is_crossing());
    out.clear();
    rcap.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::Headers {
                normal: true,
                log_view: 5,
                head: 3,
                head_hash: ph3,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    make_marked_header(&b1),
                    make_marked_header(&p2),
                    make_marked_header(&p3),
                ],
            },
        ),
        &mut out,
    );
    assert!(
        !rcap.is_crossing(),
        "P2: crossing headers exceeding max_batches must exit"
    );
    assert_eq!(rcap.counters().bad_notices, 1);
}
