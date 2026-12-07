//! Integration, crash-cut, corruption, and parity tests for the block-addressed
//! batch store seam (`zero_rs_store::block`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_store::block::{
    BlockConfig, BlockDevice, BlockStore, ClusterMeta, CopyStatus, FileBlockDevice, InspectOptions,
    RecoveryReport, SECTOR_BYTES, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA, SegmentTable, SimBlockDevice,
    SlotState, Superblock, check_block_range, dump_device_summary, dump_device_summary_with,
    table_units_for,
};
use zero_rs_store::segments::{Shape, segment_file, verify_segments};
use zr_base::crc32c;
use zr_core::{Lsn, Records, StoreError};
use zr_io::{Dir, ReadOnlyDir, SimClock, SimDisk, StdDir, StdOptions};
use zr_wal::batch::check_batch;
use zr_wal::segments::{Layout, ReplicaSegment, encode_replica_frame};
use zr_wal::{LogSecret, encode_batch};

const CLUSTER: u64 = 42;
const PARTITION: u32 = 3;
const FORMAT_ID: u64 = 0x1020_3040_5060_7080;
const SECRET: LogSecret = LogSecret::new(0x9e37_79b9_7f4a_7c15);
const OTHER_SECRET: LogSecret = LogSecret::new(0x517c_c1b7_2722_0a95);

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_batch(first: u64, view: u64, parent: u64, payloads: &[&[u8]]) -> (Vec<u8>, u64) {
    let mut records = Records::new();
    for payload in payloads {
        records.push(payload);
    }
    let mut out = Vec::new();
    let hash = encode_batch(&mut out, Lsn(first), view, parent, &records);
    (out, hash)
}

fn temp_dir_path(label: &str) -> PathBuf {
    let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("zr-block-test-{label}-{pid}-{n}"))
}

fn re_crc_superblock(unit: &mut [u8]) {
    let hdr_crc = crc32c(&unit[..156]);
    unit[156..160].copy_from_slice(&hdr_crc.to_le_bytes());
    let unit_crc_at = unit.len() - 4;
    let unit_crc = crc32c(&unit[..unit_crc_at]);
    unit[unit_crc_at..].copy_from_slice(&unit_crc.to_le_bytes());
}

fn re_crc_table(bytes: &mut [u8]) {
    let crc_at = bytes.len() - 4;
    let crc = crc32c(&bytes[..crc_at]);
    bytes[crc_at..].copy_from_slice(&crc.to_le_bytes());
}

fn write_table_both(dev: &mut SimBlockDevice, sb: &Superblock, table: &SegmentTable) {
    let buf_a = table.encode(&sb.geometry, 0).unwrap();
    let buf_b = table.encode(&sb.geometry, 1).unwrap();
    let unit = u64::from(sb.geometry.unit_bytes);
    dev.corrupt_bytes(sb.geometry.table_a_lba * unit, &buf_a)
        .unwrap();
    dev.corrupt_bytes(sb.geometry.table_b_lba * unit, &buf_b)
        .unwrap();
}

fn assert_corrupt<T>(res: Result<T, StoreError>, ctx: &str) {
    match res {
        Err(StoreError::Corrupt(_)) => {}
        Err(e) => panic!("expected StoreError::Corrupt for {ctx}, got Err({e:?})"),
        Ok(_) => panic!("expected StoreError::Corrupt for {ctx}, got Ok(..)"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogicalState {
    base_lsn: u64,
    base_hash: u64,
    meta: ClusterMeta,
    /// Visible batches (`last > base_lsn`) keyed by `first.0`.
    batches: BTreeMap<u64, Vec<u8>>,
}

impl LogicalState {
    fn from_store<D: BlockDevice>(store: &BlockStore<D>) -> Self {
        let mut batches = BTreeMap::new();
        for info in store.batch_infos() {
            let raw = store.read_batch(info.header.first).unwrap();
            assert_eq!(check_batch(&raw).unwrap(), info.header);
            batches.insert(info.header.first.0, raw);
        }
        Self {
            base_lsn: store.base_lsn().0,
            base_hash: store.base_chain_hash(),
            meta: store.superblock().meta,
            batches,
        }
    }
}

fn verify_recovered_matches_any(
    snap: SimBlockDevice,
    allowed: &[LogicalState],
    label: &str,
) -> (BlockStore<SimBlockDevice>, RecoveryReport) {
    let store = BlockStore::open(snap, SECRET)
        .unwrap_or_else(|e| panic!("recovery failed for {label}: {e}"));
    let first_report = *store.recovery();
    let actual = LogicalState::from_store(&store);
    assert!(
        allowed.contains(&actual),
        "unexpected recovered state for {label}: got base={} meta={:?} keys={:?}, allowed={:?}",
        actual.base_lsn,
        actual.meta,
        actual.batches.keys().collect::<Vec<_>>(),
        allowed
            .iter()
            .map(|s| (
                s.base_lsn,
                s.meta.view,
                s.batches.keys().copied().collect::<Vec<_>>()
            ))
            .collect::<Vec<_>>(),
    );
    // Reopening a second time must be idempotent with zero recovery steps.
    let dev = store.into_device();
    let reopened = BlockStore::open(dev, SECRET)
        .unwrap_or_else(|e| panic!("second reopen failed for {label}: {e}"));
    assert_eq!(
        reopened.recovery().steps_executed,
        0,
        "second reopen should not execute recovery steps for {label}"
    );
    assert!(
        !reopened.recovery().superblock_repaired && !reopened.recovery().table_repaired,
        "second reopen should not repair metadata for {label}"
    );
    assert_eq!(LogicalState::from_store(&reopened), actual);
    (reopened, first_report)
}

#[test]
fn format_and_round_trip_append_read_rotate_seal_release_recycle_truncate() {
    let unit = 4096u32;
    let seg_units = 10u32;
    let seg_count = 3u32;
    let cfg = BlockConfig::new(unit, seg_units, seg_count, CLUSTER, PARTITION, FORMAT_ID);
    let req = cfg.required_units().unwrap();
    // 2 superblocks + 2 * 1 table + 3 * 10 data = 34 units.
    assert_eq!(req, 34);

    // Device too small is rejected cleanly.
    let tiny = SimBlockDevice::new(unit, req - 1).unwrap();
    assert!(matches!(
        BlockStore::format(tiny, cfg, SECRET),
        Err(StoreError::Invalid(_))
    ));

    let dev = SimBlockDevice::new(unit, req + 4).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    assert_eq!(store.free_slot_count(), 3);
    assert_eq!(store.batch_count(), 0);
    assert_eq!(store.first_lsn(), None);
    assert_eq!(store.last_lsn(), None);
    assert_eq!(store.active_seq(), None);
    assert_eq!(store.seal_active().unwrap(), None);
    assert!(matches!(
        store.read_batch(Lsn(1)),
        Err(StoreError::NotFound)
    ));

    // Reject wrong starting LSN or parent hash without touching device.
    let writes_before = store.device().write_count();
    let (bad_first, _) = make_batch(2, 1, 0, &[b"nope"]);
    assert!(matches!(
        store.append(&bad_first),
        Err(StoreError::Invalid(_))
    ));
    let (bad_parent, _) = make_batch(1, 1, 99, &[b"nope"]);
    assert!(matches!(
        store.append(&bad_parent),
        Err(StoreError::Invalid(_))
    ));
    // Reject oversized batch that cannot fit even an empty segment (10 units -> max frame 5 units).
    let huge_payload = vec![0xabu8; 6 * unit as usize];
    let (too_big, _) = make_batch(1, 1, 0, &[&huge_payload]);
    assert!(matches!(
        store.append(&too_big),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(store.device().write_count(), writes_before);
    assert!(!store.stopped());

    // Batch 1: multi-record (LSNs 1..=3), 1 unit.
    let (b1, h1) = make_batch(1, 1, 0, &[b"alpha", b"beta", b"gamma"]);
    let i1 = store.append(&b1).unwrap();
    assert_eq!(i1.seq, 1);
    assert_eq!(i1.units, 1);

    // Batch 2: multi-unit (LSN 4), payload > 4096 so 2 units.
    // Tail after b1 is 4; frame_fits(4, 2, 10) -> 4 + 2 + 4 = 10 <= 10 (fits!).
    // Steady-state append in an active segment must issue exactly 2 FUA writes
    // (head mark + frame, then covering mark) with zero segment table writes.
    let big2 = [0x22u8; 5000];
    let (b2, h2) = make_batch(4, 1, h1, &[&big2]);
    let writes_before_steady = store.device().write_count();
    let i2 = store.append(&b2).unwrap();
    assert_eq!(store.device().write_count() - writes_before_steady, 2);
    assert_eq!(i2.seq, 1);
    assert_eq!(i2.units, 2);

    // Interior LSN lookup inside multi-record batch returns the whole batch.
    assert_eq!(store.read_batch(Lsn(1)).unwrap(), b1);
    assert_eq!(store.read_batch(Lsn(2)).unwrap(), b1);
    assert_eq!(store.read_batch(Lsn(3)).unwrap(), b1);
    assert_eq!(store.read_batch(Lsn(4)).unwrap(), b2);
    assert!(matches!(
        store.read_batch(Lsn(5)),
        Err(StoreError::NotFound)
    ));

    // Batch 3: triggers automatic rotation to seq 2 (tail is 8, frame_fits(8, 1, 10) is false).
    let (b3, h3) = make_batch(5, 2, h2, &[b"seg2-first", b"seg2-second"]);
    let i3 = store.append(&b3).unwrap();
    assert_eq!(i3.seq, 2);
    assert_eq!(store.stats().rotations, 1);
    assert_eq!(store.live_segment_seqs(), vec![1, 2]);
    assert_eq!(store.free_slot_count(), 1);

    // Explicit seal of seq 2, idempotent on second call.
    assert_eq!(store.seal_active().unwrap(), Some(2));
    assert_eq!(store.seal_active().unwrap(), None);
    assert_eq!(store.active_seq(), None);

    // Batch 4 opens seq 3 in the last free slot.
    let (b4, h4) = make_batch(7, 2, h3, &[b"seg3-a"]);
    let i4 = store.append(&b4).unwrap();
    assert_eq!(i4.seq, 3);
    assert_eq!(store.free_slot_count(), 0);

    // Seal seq 3 so next append needs a free slot -> StoreError::Full without stopping store!
    assert_eq!(store.seal_active().unwrap(), Some(3));
    let (b5, h5) = make_batch(8, 2, h4, &[b"needs-slot"]);
    let writes_full = store.device().write_count();
    assert!(matches!(store.append(&b5), Err(StoreError::Full(_))));
    assert_eq!(store.device().write_count(), writes_full);
    assert!(!store.stopped());

    // Read by segment sequence.
    let seg1_batches = store.read_segment_batches(1).unwrap();
    assert_eq!(seg1_batches.len(), 2);
    assert_eq!(seg1_batches[0].1, b1);
    assert_eq!(seg1_batches[1].1, b2);
    assert!(matches!(
        store.read_segment_batches(99),
        Err(StoreError::NotFound)
    ));

    // Reject mid-batch release; allow exact batch-boundary mid-segment release.
    assert!(matches!(store.release(Lsn(2)), Err(StoreError::Invalid(_))));
    let rel_mid = store.release(Lsn(3)).unwrap();
    assert_eq!(rel_mid.batches_hidden, 1);
    assert_eq!(rel_mid.slots_freed, 0);
    assert_eq!(store.base_lsn(), Lsn(3));
    assert_eq!(store.base_chain_hash(), h1);
    assert_eq!(store.first_lsn(), Some(Lsn(4)));
    assert!(matches!(
        store.read_batch(Lsn(3)),
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.read_batch(Lsn(4)).unwrap(), b2);
    assert_eq!(store.read_segment_batches(1).unwrap().len(), 1);

    // Release remainder of segment 1 -> frees slot 0 and advances write_generation.
    let old_slot0_gen = store.table().slots[i1.slot_index as usize].write_generation;
    let rel_full = store.release(Lsn(4)).unwrap();
    assert_eq!(rel_full.batches_hidden, 1);
    assert_eq!(rel_full.slots_freed, 1);
    assert_eq!(store.free_slot_count(), 1);
    assert_eq!(store.live_segment_seqs(), vec![2, 3]);
    let freed_slot = store.table().slots[i1.slot_index as usize];
    assert_eq!(freed_slot.state, SlotState::Free);
    assert_eq!(freed_slot.write_generation, old_slot0_gen + 1);
    // Idempotent release below base.
    assert_eq!(store.release(Lsn(4)).unwrap().batches_hidden, 0);

    // Now b5 succeeds by recycling slot 0!
    let i5 = store.append(&b5).unwrap();
    assert_eq!(i5.seq, 4);
    assert_eq!(i5.slot_index, i1.slot_index);
    assert_eq!(
        store.table().slots[i5.slot_index as usize].write_generation,
        old_slot0_gen + 2
    );

    // Append b6 into seq 4.
    let (b6, _h6) = make_batch(9, 2, h5, &[b"seg4-b"]);
    let i6 = store.append(&b6).unwrap();
    assert_eq!(i6.seq, 4);

    // Truncate validation: below base and splitting batch fail cleanly.
    assert!(matches!(
        store.truncate_after(Lsn(3)),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.truncate_after(Lsn(5)),
        Err(StoreError::Invalid(_))
    ));
    // Truncate at/above tip is a no-op.
    assert_eq!(store.truncate_after(Lsn(9)).unwrap(), 0);
    assert_eq!(store.truncate_after(Lsn(50)).unwrap(), 0);

    // Mid-segment truncate inside seq 4 (drops b6, keeps b5).
    assert_eq!(store.truncate_after(Lsn(8)).unwrap(), 1);
    assert_eq!(store.last_lsn(), Some(Lsn(8)));
    assert!(matches!(
        store.read_batch(Lsn(9)),
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.read_batch(Lsn(8)).unwrap(), b5);

    // Truncate at segment boundary (keeps seq 2 ending at LSN 6, drops seq 3 and seq 4).
    assert_eq!(store.truncate_after(Lsn(6)).unwrap(), 2);
    assert_eq!(store.live_segment_seqs(), vec![2]);
    assert_eq!(store.free_slot_count(), 2);
    assert_eq!(store.last_lsn(), Some(Lsn(6)));
    assert_eq!(store.table().next_seq, 3);

    // Append replacement batch at LSN 7 (seq 3).
    let (b4_alt, h4_alt) = make_batch(7, 3, h3, &[b"replacement-7"]);
    let i4_alt = store.append(&b4_alt).unwrap();
    assert_eq!(i4_alt.seq, 3);
    assert_eq!(store.read_batch(Lsn(7)).unwrap(), b4_alt);

    // Reopen reconciles active seq 3, and subsequent reopen issues zero writes.
    let dev = store.into_device();
    let store = BlockStore::open(dev, SECRET).unwrap();
    assert_eq!(store.read_batch(Lsn(6)).unwrap(), b3);
    assert_eq!(store.read_batch(Lsn(7)).unwrap(), b4_alt);
    assert_eq!(store.last_chain_hash(), h4_alt);

    let dev = store.into_device();
    let w_before = dev.write_count();
    let mut store = BlockStore::open(dev, SECRET).unwrap();
    assert_eq!(store.device().write_count(), w_before);

    // Truncate everything back to base_lsn (4).
    assert_eq!(store.truncate_after(Lsn(4)).unwrap(), 2);
    assert_eq!(store.batch_count(), 0);
    assert_eq!(store.free_slot_count(), 3);
    assert_eq!(store.last_lsn(), None);
    assert_eq!(store.last_chain_hash(), h2);

    // Append anew starting at base_lsn + 1 (LSN 5, parent = h2).
    let (b3_new, h3_new) = make_batch(5, 4, h2, &[b"restarted"]);
    store.append(&b3_new).unwrap();
    let dev = store.into_device();
    let store = BlockStore::open(dev, SECRET).unwrap();
    assert_eq!(store.read_batch(Lsn(5)).unwrap(), b3_new);
    assert_eq!(store.last_chain_hash(), h3_new);

    // Snapshot-anchored format starting at base_lsn = 100.
    let snap_cfg = BlockConfig {
        base_lsn: Lsn(100),
        base_chain_hash: 0xdead_beef_cafe_babe,
        ..cfg
    };
    let sdev = SimBlockDevice::new(unit, req).unwrap();
    let mut sstore = BlockStore::format(sdev, snap_cfg, SECRET).unwrap();
    let (b101, h101) = make_batch(101, 5, 0xdead_beef_cafe_babe, &[b"from-snap"]);
    sstore.append(&b101).unwrap();
    let sstore = BlockStore::open(sstore.into_device(), SECRET).unwrap();
    assert_eq!(sstore.base_lsn(), Lsn(100));
    assert_eq!(sstore.read_batch(Lsn(101)).unwrap(), b101);
    assert_eq!(sstore.last_chain_hash(), h101);
}

#[test]
fn multi_unit_segment_table_and_larger_unit_sizes() {
    // 64 slots * 80 B + 64 B header + 16 B trailer = 5200 B -> 2 units at 4 KiB.
    assert_eq!(table_units_for(4096, 64).unwrap(), 2);
    let cfg = BlockConfig::new(4096, 6, 64, CLUSTER, 0, FORMAT_ID);
    let total = cfg.required_units().unwrap();
    assert_eq!(total, 2 + 2 * 2 + 64 * 6);
    let dev = SimBlockDevice::new(4096, total).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"u1"]);
    let (b2, _h2) = make_batch(2, 1, h1, &[b"u2"]);
    store.append(&b1).unwrap();
    store.append(&b2).unwrap();
    let geom = store.geometry();
    let mut dev = store.into_device();

    // Corrupt the SECOND unit of table copy A (simulating a torn multi-unit write).
    let second_unit_byte = (geom.table_a_lba + 1) * 4096 + 123;
    dev.flip_bit(second_unit_byte, 3).unwrap();
    let store = BlockStore::open(dev, SECRET).unwrap();
    assert_eq!(store.recovery().table_source, 1);
    assert!(store.recovery().table_repaired);
    assert_eq!(store.read_batch(Lsn(1)).unwrap(), b1);
    assert_eq!(store.read_batch(Lsn(2)).unwrap(), b2);

    // 8 KiB and 16 KiB unit sizes.
    for unit in [8192u32, 16_384u32] {
        let ucfg = BlockConfig::new(unit, 6, 2, CLUSTER, 1, FORMAT_ID + u64::from(unit));
        let udev = SimBlockDevice::new(unit, ucfg.required_units().unwrap()).unwrap();
        let mut ustore = BlockStore::format(udev, ucfg, SECRET).unwrap();
        let (batch, _) = make_batch(1, 1, 0, &[b"wide-unit"]);
        ustore.append(&batch).unwrap();
        let ustore = BlockStore::open(ustore.into_device(), SECRET).unwrap();
        assert_eq!(ustore.geometry().unit_bytes, unit);
        assert_eq!(ustore.read_batch(Lsn(1)).unwrap(), batch);
    }
}

#[test]
fn crash_cut_at_every_write_and_torn_sectors() {
    let unit = 4096u32;
    let seg_units = 10u32;
    let seg_count = 3u32;
    let cfg = BlockConfig::new(unit, seg_units, seg_count, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::recording(unit, cfg.required_units().unwrap()).unwrap();

    struct OpSpan {
        name: &'static str,
        start: usize,
        end: usize,
        pre: Option<LogicalState>,
        post: LogicalState,
    }

    let mut ops: Vec<OpSpan> = Vec::new();

    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let s0 = LogicalState::from_store(&store);
    ops.push(OpSpan {
        name: "format",
        start: 0,
        end: store.device().recorded_writes().len(),
        pre: None,
        post: s0.clone(),
    });

    let mut run_op = |name: &'static str,
                      store: &mut BlockStore<SimBlockDevice>,
                      f: &mut dyn FnMut(&mut BlockStore<SimBlockDevice>)| {
        let pre = LogicalState::from_store(store);
        let start = store.device().recorded_writes().len();
        f(store);
        let end = store.device().recorded_writes().len();
        let post = LogicalState::from_store(store);
        ops.push(OpSpan {
            name,
            start,
            end,
            pre: Some(pre),
            post,
        });
    };

    let (b1, h1) = make_batch(1, 1, 0, &[b"b1"]);
    let (b2, h2) = make_batch(2, 1, h1, &[b"b2-a", b"b2-b"]);
    let (b3, h3) = make_batch(4, 1, h2, &[&[0x33u8; 4500]]); // 2 units -> rotates to seg 2
    let (b4, h4) = make_batch(5, 2, h3, &[b"b4"]);
    let (b5, h5) = make_batch(6, 2, h4, &[b"b5"]);
    let (b6, _h6) = make_batch(7, 2, h5, &[b"b6-recycled"]);
    let (b5_alt, _h5_alt) = make_batch(6, 3, h4, &[b"b5-replacement"]);

    run_op("append-b1", &mut store, &mut |s| {
        s.append(&b1).unwrap();
    });
    run_op("append-b2", &mut store, &mut |s| {
        s.append(&b2).unwrap();
    });
    run_op("append-b3-rotate", &mut store, &mut |s| {
        s.append(&b3).unwrap();
    });
    run_op("update-meta", &mut store, &mut |s| {
        s.update_cluster_meta(ClusterMeta {
            view: 2,
            voted_view: 2,
            commit_lsn: Lsn(4),
            commit_chain_hash: h3,
        })
        .unwrap();
    });
    run_op("append-b4", &mut store, &mut |s| {
        s.append(&b4).unwrap();
    });
    run_op("seal-seg2", &mut store, &mut |s| {
        assert_eq!(s.seal_active().unwrap(), Some(2));
    });
    run_op("append-b5-seg3", &mut store, &mut |s| {
        s.append(&b5).unwrap();
    });
    run_op("release-seg1", &mut store, &mut |s| {
        let r = s.release(Lsn(3)).unwrap();
        assert_eq!(r.slots_freed, 1);
    });
    run_op("append-b6-recycle", &mut store, &mut |s| {
        s.seal_active().unwrap();
        s.append(&b6).unwrap();
    });
    run_op("truncate-across-segs", &mut store, &mut |s| {
        // Truncates back to LSN 4 (mid-segment inside sealed seg 2, dropping b4, b5, b6).
        let removed = s.truncate_after(Lsn(4)).unwrap();
        assert_eq!(removed, 3);
    });
    run_op("append-b4-again", &mut store, &mut |s| {
        s.append(&b4).unwrap();
    });
    run_op("append-b5-alt", &mut store, &mut |s| {
        s.append(&b5_alt).unwrap();
    });

    let dev = store.into_device();
    let total_writes = dev.recorded_writes().len();
    assert!(
        total_writes >= 25,
        "expected rich write trace, got {total_writes}"
    );

    // During format (writes 0..4): cuts 0, 1, 2 have neither superblock valid -> Corrupt.
    for cut in 0..=2 {
        let snap = dev.snapshot_at(cut).unwrap();
        assert_corrupt(
            BlockStore::open(snap, SECRET),
            &format!("pre-sb format cut {cut}"),
        );
    }
    // Cut 3 has table A, table B, and superblock A durable -> recovers clean empty store!
    verify_recovered_matches_any(
        dev.snapshot_at(3).unwrap(),
        std::slice::from_ref(&s0),
        "format cut 3",
    );
    verify_recovered_matches_any(
        dev.snapshot_at(4).unwrap(),
        std::slice::from_ref(&s0),
        "format cut 4",
    );

    let mut torn_checks = 0usize;
    let mut double_crash_checks = 0usize;
    for op in &ops[1..] {
        let name = op.name;
        let start = op.start;
        let end = op.end;
        let pre_state = op.pre.as_ref().unwrap();
        let post = &op.post;
        let allowed = [pre_state.clone(), post.clone()];
        for w in start..end {
            // Exact cut right before write `w`.
            verify_recovered_matches_any(
                dev.snapshot_at(w).unwrap(),
                &allowed,
                &format!("{name} cut@{w}"),
            );

            let len = dev.recorded_writes()[w].after.len();
            // Prefix tears at 512-byte sector boundaries covering first/middle/unit-boundary/last.
            let mut prefix_cuts = vec![
                SECTOR_BYTES,
                SECTOR_BYTES * 2,
                len / 2,
                len.saturating_sub(SECTOR_BYTES),
            ];
            let unit_usize = unit as usize;
            let mut u = unit_usize;
            while u < len {
                prefix_cuts.push(u.saturating_sub(SECTOR_BYTES));
                prefix_cuts.push(u);
                prefix_cuts.push((u + SECTOR_BYTES).min(len));
                u += unit_usize;
            }
            prefix_cuts.sort_unstable();
            prefix_cuts.dedup();
            for kept in prefix_cuts {
                if kept == 0 || kept >= len {
                    continue;
                }
                let snap = dev.snapshot_torn_prefix(w, kept).unwrap();
                let (mut rec, first_report) = verify_recovered_matches_any(
                    snap,
                    &allowed,
                    &format!("{name} prefix@{w}:{kept}/{len}"),
                );
                torn_checks += 1;
                // Double-crash check whenever the first open performed steps or repaired metadata.
                if first_report.steps_executed > 0
                    || first_report.superblock_repaired
                    || first_report.table_repaired
                {
                    let mut snap2 = dev.snapshot_torn_prefix(w, kept).unwrap();
                    snap2.set_recording(true).unwrap();
                    let first_open = BlockStore::open(snap2, SECRET).unwrap();
                    let expected_after = LogicalState::from_store(&first_open);
                    let rdev = first_open.into_device();
                    let rwrites = rdev.recorded_writes().len();
                    for rc in 0..=rwrites {
                        let rsnap = rdev.snapshot_at(rc).unwrap();
                        let second = BlockStore::open(rsnap, SECRET).unwrap();
                        assert_eq!(
                            LogicalState::from_store(&second),
                            expected_after,
                            "double crash diverged at {name} w={w} kept={kept} rc={rc}/{rwrites}"
                        );
                        double_crash_checks += 1;
                    }
                }
                // Verify we can still append a valid next batch on the recovered store.
                let next_lsn = rec.last_lsn().map_or(rec.base_lsn().0 + 1, |l| l.0 + 1);
                let next_parent = rec.last_chain_hash();
                let (follow, _) = make_batch(next_lsn, 9, next_parent, &[b"post-crash"]);
                match rec.append(&follow) {
                    Ok(_) => assert_eq!(rec.read_batch(Lsn(next_lsn)).unwrap(), follow),
                    Err(StoreError::Full(_)) => {}
                    Err(e) => panic!("post-crash append failed for {name}@{w}:{kept}: {e}"),
                }
            }

            // Out-of-order suffix tears (NVMe sector reordering within one FUA write).
            for kept in [
                SECTOR_BYTES,
                unit_usize.min(len),
                len.saturating_sub(SECTOR_BYTES),
            ] {
                if kept == 0 || kept >= len {
                    continue;
                }
                let snap = dev.snapshot_torn_suffix(w, kept).unwrap();
                verify_recovered_matches_any(
                    snap,
                    &allowed,
                    &format!("{name} suffix@{w}:{kept}/{len}"),
                );
                torn_checks += 1;
            }

            // Alternating 512-byte sector checkerboard tears.
            for parity in [0usize, 1usize] {
                let snap = dev
                    .snapshot_torn_sectors(w, SECTOR_BYTES, |idx| idx % 2 == parity)
                    .unwrap();
                verify_recovered_matches_any(
                    snap,
                    &allowed,
                    &format!("{name} checker{parity}@{w}"),
                );
                torn_checks += 1;
            }
        }
        // Final cut after operation `name` completes must strictly equal `post`.
        verify_recovered_matches_any(
            dev.snapshot_at(end).unwrap(),
            std::slice::from_ref(post),
            &format!("{name} end@{end}"),
        );
    }
    assert!(torn_checks > 150);
    assert!(double_crash_checks > 10);
}

#[test]
fn damaged_superblock_copies_and_generation_mismatch() {
    let unit = 4096u32;
    let cfg = BlockConfig::new(unit, 8, 2, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"hello"]);
    store.append(&b1).unwrap();
    let base_dev = store.into_device();

    // 1. Corrupt copy A -> copy B selected and copy A repaired.
    let mut d = base_dev.clone_image().unwrap();
    d.flip_bit(20, 0).unwrap();
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert!(!insp.is_clean());
    assert!(matches!(insp.superblock_a, CopyStatus::Invalid { .. }));
    assert!(matches!(
        insp.superblock_b,
        CopyStatus::Valid { generation: 1 }
    ));
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 1);
    assert!(s.recovery().superblock_repaired);
    assert_eq!(s.read_batch(Lsn(1)).unwrap(), b1);
    let s2 = BlockStore::open(s.into_device(), SECRET).unwrap();
    assert!(!s2.recovery().superblock_repaired);

    // 2. Corrupt copy B -> copy A selected and copy B repaired.
    let mut d = base_dev.clone_image().unwrap();
    d.flip_bit(u64::from(unit) + 20, 4).unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 0);
    assert!(s.recovery().superblock_repaired);
    assert_eq!(s.read_batch(Lsn(1)).unwrap(), b1);

    // 3. Torn trailer on copy A (header CRC valid, full-unit CRC broken) -> copy B wins.
    let mut d = base_dev.clone_image().unwrap();
    d.flip_bit(u64::from(unit) - 8, 1).unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 1);
    assert!(s.recovery().superblock_repaired);

    // 4. Misdirected write: copy B bytes written into copy A (copy_index == 1 at LBA 0).
    let mut d = base_dev.clone_image().unwrap();
    let copy_b_bytes = d.unit_slice(SUPERBLOCK_B_LBA).unwrap().to_vec();
    d.corrupt_bytes(0, &copy_b_bytes).unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 1);
    assert!(s.recovery().superblock_repaired);

    // 5. Torn generation mismatch: copy A at gen 2, copy B at gen 1 -> gen 2 wins.
    let mut d = base_dev.clone_image().unwrap();
    let mut sb_gen2 = Superblock::decode(d.unit_slice(SUPERBLOCK_A_LBA).unwrap(), 0).unwrap();
    sb_gen2.generation = 2;
    sb_gen2.meta = ClusterMeta {
        view: 7,
        voted_view: 7,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1,
    };
    let enc_a = sb_gen2.encode(0).unwrap();
    d.corrupt_bytes(0, &enc_a).unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 0);
    assert!(s.recovery().superblock_repaired);
    assert_eq!(s.superblock().generation, 2);
    assert_eq!(s.superblock().meta.view, 7);

    // Reverse: copy B at gen 3, copy A at gen 1 -> copy B wins.
    let mut d = base_dev.clone_image().unwrap();
    let mut sb_gen3 = sb_gen2;
    sb_gen3.generation = 3;
    sb_gen3.meta.view = 11;
    let enc_b = sb_gen3.encode(1).unwrap();
    d.corrupt_bytes(u64::from(unit), &enc_b).unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().superblock_source, 1);
    assert!(s.recovery().superblock_repaired);
    assert_eq!(s.superblock().generation, 3);
    assert_eq!(s.superblock().meta.view, 11);

    // 6. Same generation, differing payload (re-CRC'd) -> fail-closed Corrupt.
    let mut d = base_dev.clone_image().unwrap();
    let mut sb_diff = Superblock::decode(d.unit_slice(SUPERBLOCK_B_LBA).unwrap(), 1).unwrap();
    sb_diff.meta.view = 99;
    d.corrupt_bytes(u64::from(unit), &sb_diff.encode(1).unwrap())
        .unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "same-gen differing superblock");

    // 7. Higher generation with different geometry (cluster_id) -> fail-closed Corrupt.
    let mut d = base_dev.clone_image().unwrap();
    let mut sb_foreign = sb_gen2;
    sb_foreign.cluster_id = CLUSTER + 1;
    d.corrupt_bytes(0, &sb_foreign.encode(0).unwrap()).unwrap();
    assert_corrupt(
        BlockStore::open(d, SECRET),
        "cross-gen differing superblock geometry",
    );

    // 8. Both copies corrupted -> fail-closed Corrupt, inspect reports both invalid.
    let mut d = base_dev.clone_image().unwrap();
    d.flip_bit(0, 0).unwrap();
    d.flip_bit(u64::from(unit), 0).unwrap();
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert!(!insp.is_clean());
    assert!(insp.selected_superblock.is_none());
    assert_corrupt(BlockStore::open(d, SECRET), "both superblocks corrupt");

    // 9. Unknown version, non-zero flags, non-zero reserved/padding bytes -> fail-closed Corrupt.
    type BytesMutator = (&'static str, fn(&mut [u8]));
    let sb_mutators: [BytesMutator; 4] = [
        ("unknown version", |u| {
            u[8..12].copy_from_slice(&2u32.to_le_bytes());
        }),
        ("non-zero flags", |u| {
            u[12..16].copy_from_slice(&1u32.to_le_bytes());
        }),
        ("non-zero header reserved", |u| u[140] = 0x55),
        ("non-zero unit padding", |u| u[512] = 0xaa),
    ];
    for (label, mutate) in sb_mutators {
        let mut d = base_dev.clone_image().unwrap();
        for lba in [SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA] {
            let mut copy = d.unit_slice(lba).unwrap().to_vec();
            mutate(&mut copy);
            re_crc_superblock(&mut copy);
            d.corrupt_bytes(lba * u64::from(unit), &copy).unwrap();
        }
        assert_corrupt(BlockStore::open(d, SECRET), label);
    }

    // 10. Wrong LogSecret fails closed on both populated and empty stores.
    assert_corrupt(
        BlockStore::open(base_dev.clone_image().unwrap(), OTHER_SECRET),
        "wrong secret on populated store",
    );
    let empty_dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let empty_store = BlockStore::format(empty_dev, cfg, SECRET).unwrap();
    assert_corrupt(
        BlockStore::open(empty_store.into_device(), OTHER_SECRET),
        "wrong secret on empty store",
    );

    // 11. Shrunk device fails closed.
    let truncated_img =
        base_dev.image()[..(cfg.required_units().unwrap() as usize - 1) * unit as usize].to_vec();
    let shrunk = SimBlockDevice::from_image(unit, truncated_img).unwrap();
    assert_corrupt(BlockStore::open(shrunk, SECRET), "shrunk device");
}

#[test]
fn segment_table_damage_and_disagreements_with_data_area() {
    let unit = 4096u32;
    let seg_units = 10u32;
    let cfg = BlockConfig::new(unit, seg_units, 3, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"one"]);
    let (b2, h2) = make_batch(2, 1, h1, &[b"two"]);
    let (b3, h3) = make_batch(3, 1, h2, &[b"three"]);
    store.append(&b1).unwrap();
    store.append(&b2).unwrap();
    store.seal_active().unwrap();
    store.append(&b3).unwrap();
    let sb = *store.superblock();
    let table_steady = store.table().clone();
    let geom = sb.geometry;
    let steady_dev = store.into_device();

    // 1. Table copy A corrupt -> copy B wins and repairs copy A.
    let mut d = steady_dev.clone_image().unwrap();
    d.flip_bit(geom.table_a_lba * u64::from(unit) + 10, 2)
        .unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().table_source, 1);
    assert!(s.recovery().table_repaired);
    assert_eq!(s.read_batch(Lsn(3)).unwrap(), b3);

    // 2. Both table copies corrupt -> fail-closed Corrupt.
    let mut d = steady_dev.clone_image().unwrap();
    d.flip_bit(geom.table_a_lba * u64::from(unit) + 4, 0)
        .unwrap();
    d.flip_bit(geom.table_b_lba * u64::from(unit) + 4, 0)
        .unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "both table copies corrupt");

    // 3. Same generation differing table payloads -> fail-closed Corrupt.
    let mut d = steady_dev.clone_image().unwrap();
    let mut bad_tb = table_steady.clone();
    bad_tb.next_seq += 1;
    let enc_b = bad_tb.encode(&geom, 1).unwrap();
    d.corrupt_bytes(geom.table_b_lba * u64::from(unit), &enc_b)
        .unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "same-gen differing tables");

    // 4. Unknown table version, non-zero flags, unknown slot state, format_id mismatch -> Corrupt.
    type BytesMutator = (&'static str, fn(&mut [u8]));
    let tb_mutators: [BytesMutator; 5] = [
        ("table version", |t| {
            t[8..12].copy_from_slice(&9u32.to_le_bytes());
        }),
        ("table flags", |t| {
            t[12..16].copy_from_slice(&4u32.to_le_bytes());
        }),
        ("table format_id", |t| {
            t[24..32].copy_from_slice(&0x9999u64.to_le_bytes());
        }),
        ("slot state byte", |t| t[64 + 4] = 7),
        ("slot reserved byte", |t| t[64 + 6] = 1),
    ];
    for (label, mutate) in tb_mutators {
        let mut d = steady_dev.clone_image().unwrap();
        for (lba, copy_idx) in [(geom.table_a_lba, 0u32), (geom.table_b_lba, 1u32)] {
            let mut raw = table_steady.encode(&geom, copy_idx).unwrap();
            mutate(&mut raw);
            re_crc_table(&mut raw);
            d.corrupt_bytes(lba * u64::from(unit), &raw).unwrap();
        }
        assert_corrupt(BlockStore::open(d, SECRET), label);
    }

    // 5. Data ahead of table on Active slot (table has last_lsn = 0, data has b3) -> reconciles!
    assert_eq!(table_steady.slots[1].last_lsn, 0);
    let s = BlockStore::open(steady_dev.clone_image().unwrap(), SECRET).unwrap();
    assert_eq!(s.read_batch(Lsn(3)).unwrap(), b3);
    assert_eq!(s.table().slots[1].last_lsn, 3);
    assert_eq!(s.table().slots[1].last_chain_hash, h3);
    assert!(s.recovery().reconciled_slots >= 1);

    // 6. Data ahead of table: Active slot has closing mark already written -> promoted to Sealed.
    let mut d = steady_dev.clone_image().unwrap();
    let mut s_tmp = BlockStore::open(d.clone_image().unwrap(), SECRET).unwrap();
    s_tmp.seal_active().unwrap();
    let sealed_slot1_bytes = s_tmp.read_segment_raw(2).unwrap();
    d.corrupt_bytes(
        table_steady.slots[1].start_lba * u64::from(unit),
        &sealed_slot1_bytes,
    )
    .unwrap();
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.table().slots[1].state, SlotState::Sealed);
    assert_eq!(s.active_seq(), None);
    assert_eq!(s.read_batch(Lsn(3)).unwrap(), b3);

    // 7. Table ahead of data: freshly activated empty Active slot (last_lsn = 0) -> reclaimed Free.
    let mut s_sealed = BlockStore::open(steady_dev.clone_image().unwrap(), SECRET).unwrap();
    s_sealed.seal_active().unwrap();
    let mut tb_extra = s_sealed.table().clone();
    tb_extra.generation += 1;
    tb_extra.slots[2].mark_active(3, 4, h3).unwrap();
    tb_extra.next_seq = 4;
    let mut d = s_sealed.into_device();
    write_table_both(&mut d, &sb, &tb_extra);
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.recovery().empty_slots_reclaimed, 1);
    assert_eq!(s.table().slots[2].state, SlotState::Free);
    assert_eq!(s.table().next_seq, 3);
    assert_eq!(s.live_segment_seqs(), vec![1, 2]);

    // 7b. Table ahead of data zero-fill: shortened valid_units from interrupted truncate.
    // Slot 0 holds b1 (unit 2, cover@3) and b2 (head@4, frame@5, cover@6).
    let mut d = steady_dev.clone_image().unwrap();
    let mut tb_trunc = table_steady.clone();
    tb_trunc.generation += 1;
    tb_trunc.slots[1].mark_free().unwrap();
    tb_trunc.slots[0].state = SlotState::Active;
    tb_trunc.slots[0].valid_units = 5;
    tb_trunc.slots[0].last_lsn = 1;
    tb_trunc.slots[0].last_chain_hash = h1;
    tb_trunc.next_seq = 2;
    write_table_both(&mut d, &sb, &tb_trunc);
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert!(!insp.is_clean());
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.batch_count(), 1);
    assert_eq!(s.read_batch(Lsn(1)).unwrap(), b1);
    assert!(matches!(s.read_batch(Lsn(2)), Err(StoreError::NotFound)));
    assert_eq!(s.table().slots[0].valid_units, seg_units);
    assert!(
        dump_device_summary(s.device(), Some(SECRET))
            .unwrap()
            .is_clean()
    );

    // 8. Table ahead of data: Active slot claims last_lsn = 99 when data ends at 3 -> Corrupt!
    let mut d = steady_dev.clone_image().unwrap();
    let mut tb_ahead = table_steady.clone();
    tb_ahead.generation += 1;
    tb_ahead.slots[1].last_lsn = 99;
    tb_ahead.slots[1].last_chain_hash = h3;
    write_table_both(&mut d, &sb, &tb_ahead);
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert!(!insp.is_clean());
    assert_corrupt(
        BlockStore::open(d, SECRET),
        "active table last_lsn ahead of data",
    );

    // 9. Table ahead of data: Sealed slot has valid last_lsn = 2 but missing batch 2 in data -> Corrupt!
    let mut d = steady_dev.clone_image().unwrap();
    let mut zero_slot = vec![0u8; seg_units as usize * unit as usize];
    // Wipe slot 0 completely while table says Sealed with last_lsn = 2.
    d.corrupt_bytes(
        table_steady.slots[0].start_lba * u64::from(unit),
        &zero_slot,
    )
    .unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "sealed slot wiped on disk");

    // 10. Table says Sealed on last slot lacking closing mark (batches intact) -> writes closing mark.
    let mut d = steady_dev.clone_image().unwrap();
    let mut tb_sealed = table_steady.clone();
    tb_sealed.generation += 1;
    tb_sealed.slots[1].state = SlotState::Sealed;
    tb_sealed.slots[1].last_lsn = 3;
    tb_sealed.slots[1].last_chain_hash = h3;
    write_table_both(&mut d, &sb, &tb_sealed);
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert!(!insp.is_clean());
    let s = BlockStore::open(d, SECRET).unwrap();
    assert_eq!(s.table().slots[1].state, SlotState::Sealed);
    assert_eq!(s.active_seq(), None);
    assert!(
        dump_device_summary(s.device(), Some(SECRET))
            .unwrap()
            .is_clean()
    );

    // 11. Sealed slot with lower table last_lsn than actual data -> fail-closed Corrupt.
    let mut d = steady_dev.clone_image().unwrap();
    let mut tb_short = table_steady.clone();
    tb_short.generation += 1;
    tb_short.slots[0].last_lsn = 1;
    tb_short.slots[0].last_chain_hash = h1;
    tb_short.slots[1].mark_free().unwrap();
    tb_short.next_seq = 2;
    write_table_both(&mut d, &sb, &tb_short);
    assert_corrupt(
        BlockStore::open(d, SECRET),
        "sealed slot last_lsn disagrees with extra data frame",
    );

    // 12. Cross-slot mismatch: swap raw bytes of slot 0 (seq 1) and slot 1 (seq 2) -> Corrupt!
    let mut d = steady_dev.clone_image().unwrap();
    let s0_off = table_steady.slots[0].start_lba * u64::from(unit);
    let s1_off = table_steady.slots[1].start_lba * u64::from(unit);
    let s0_raw = d.image()[s0_off as usize..s0_off as usize + zero_slot.len()].to_vec();
    let s1_raw = d.image()[s1_off as usize..s1_off as usize + zero_slot.len()].to_vec();
    d.corrupt_bytes(s0_off, &s1_raw).unwrap();
    d.corrupt_bytes(s1_off, &s0_raw).unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "swapped live segment slots");

    // 13. Stale recycled slot rollback: same seq=2, same first=3, same last=3, different hash!
    let mut s_rb = BlockStore::open(steady_dev.clone_image().unwrap(), SECRET).unwrap();
    s_rb.seal_active().unwrap();
    let old_seg2 = s_rb.read_segment_raw(2).unwrap();
    s_rb.truncate_after(Lsn(2)).unwrap();
    let (b3_new, _h3_new) = make_batch(3, 5, h2, &[b"three-new-generation"]);
    let i3_new = s_rb.append(&b3_new).unwrap();
    assert_eq!(i3_new.seq, 2);
    s_rb.seal_active().unwrap();
    let new_slot_lba = s_rb.table().slots[i3_new.slot_index as usize].start_lba;
    let mut d = s_rb.into_device();
    d.corrupt_bytes(new_slot_lba * u64::from(unit), &old_seg2)
        .unwrap();
    assert!(!dump_device_summary(&d, Some(SECRET)).unwrap().is_clean());
    assert_corrupt(
        BlockStore::open(d, SECRET),
        "stale recycled slot with mismatched last_chain_hash",
    );

    // 14. Stale seq header in recycled slot -> Corrupt.
    let mut s_seq = BlockStore::open(steady_dev.clone_image().unwrap(), SECRET).unwrap();
    let seg1_raw = s_seq.read_segment_raw(1).unwrap();
    s_seq.release(Lsn(2)).unwrap();
    let (b4, _) = make_batch(4, 1, h3, &[b"four"]);
    s_seq.seal_active().unwrap();
    let i4 = s_seq.append(&b4).unwrap();
    let lba4 = s_seq.table().slots[i4.slot_index as usize].start_lba;
    let mut d = s_seq.into_device();
    d.corrupt_bytes(lba4 * u64::from(unit), &seg1_raw).unwrap();
    assert_corrupt(
        BlockStore::open(d, SECRET),
        "recycled slot carrying stale seq header",
    );

    // 15. Foreign segment header (different secret) -> Corrupt.
    let mut d = steady_dev.clone_image().unwrap();
    let foreign_layout = Layout::new(unit, OTHER_SECRET).unwrap();
    let mut fhdr = Vec::new();
    ReplicaSegment {
        seq: 2,
        first: Lsn(3),
        size: u64::from(seg_units) * u64::from(unit),
        cluster_id: CLUSTER,
        prev_chain_hash: h2,
    }
    .encode(foreign_layout, &mut fhdr);
    d.corrupt_bytes(s1_off, &fhdr).unwrap();
    assert_corrupt(BlockStore::open(d, SECRET), "foreign segment header");

    // 16. Corrupt frame body CRC caught by inspect and open.
    let mut d = steady_dev.clone_image().unwrap();
    // Slot 0 frame 1 starts at unit 2; body starts at byte offset 48 inside unit 2.
    d.flip_bit(s0_off + 2 * u64::from(unit) + 50, 0).unwrap();
    let insp = dump_device_summary(&d, Some(SECRET)).unwrap();
    assert_eq!(insp.damaged_frames, 1);
    assert!(!insp.is_clean());
    assert_corrupt(BlockStore::open(d, SECRET), "corrupt frame body CRC");

    // 17. Residual valid bytes in a Free slot never resurrect on open and are wiped on reuse.
    let mut d = steady_dev.clone_image().unwrap();
    let free_off = table_steady.slots[2].start_lba * u64::from(unit);
    let layout = Layout::new(unit, SECRET).unwrap();
    zero_slot.clear();
    ReplicaSegment {
        seq: 99,
        first: Lsn(99),
        size: u64::from(seg_units) * u64::from(unit),
        cluster_id: CLUSTER,
        prev_chain_hash: 0,
    }
    .encode(layout, &mut zero_slot);
    let (phantom, _) = make_batch(99, 1, 0, &[b"ghost"]);
    encode_replica_frame(&mut zero_slot, layout, &phantom).unwrap();
    d.corrupt_bytes(free_off, &zero_slot).unwrap();
    let mut s = BlockStore::open(d, SECRET).unwrap();
    assert!(matches!(s.read_batch(Lsn(99)), Err(StoreError::NotFound)));
    assert_eq!(s.batch_count(), 3);
    s.seal_active().unwrap();
    let (b4_real, _) = make_batch(4, 1, h3, &[b"real-four"]);
    s.append(&b4_real).unwrap();
    assert_eq!(s.read_batch(Lsn(4)).unwrap(), b4_real);
    assert!(
        dump_device_summary(s.device(), Some(SECRET))
            .unwrap()
            .is_clean()
    );
}

#[test]
fn write_and_flush_failure_latches_stopped_with_zero_retries() {
    let unit = 4096u32;
    let cfg = BlockConfig::new(unit, 8, 2, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"committed"]);
    store.append(&b1).unwrap();

    // Fail the very first write of append(b2) with a torn 512-byte prefix.
    let (b2, _h2) = make_batch(2, 1, h1, &[b"fails"]);
    let mut dev = store.into_device();
    dev.clear_faults();
    let store = BlockStore::open(dev, SECRET).unwrap();
    let writes_before = store.device().write_count();
    let flushes_before = store.device().flush_count();

    // Inject fault directly via reopened mutable borrow.
    let mut dev = store.into_device();
    dev.fail_write_torn_after(0, SECTOR_BYTES);
    let mut store = BlockStore::open(&mut dev, SECRET).unwrap();
    assert!(!store.stopped());
    let res = store.append(&b2);
    assert!(matches!(res, Err(StoreError::Io(_))));
    assert!(store.stopped());
    // Exactly one failed write attempt — zero retries!
    let writes_after_fail = store.device().write_count();
    assert_eq!(writes_after_fail, writes_before + 1);

    // Every subsequent operation fails immediately with zero extra device writes/flushes.
    assert!(matches!(store.append(&b2), Err(StoreError::Io(_))));
    assert!(matches!(store.seal_active(), Err(StoreError::Io(_))));
    assert!(matches!(store.release(Lsn(1)), Err(StoreError::Io(_))));
    assert!(matches!(
        store.truncate_after(Lsn(0)),
        Err(StoreError::Io(_))
    ));
    assert!(matches!(
        store.update_cluster_meta(ClusterMeta::default()),
        Err(StoreError::Io(_))
    ));
    assert!(matches!(store.flush(), Err(StoreError::Io(_))));
    assert!(matches!(store.read_batch(Lsn(1)), Err(StoreError::Io(_))));
    assert_eq!(store.device().write_count(), writes_after_fail);
    assert_eq!(store.device().flush_count(), flushes_before);
    drop(store);

    // Reopen recovers b1 cleanly after the torn failed write.
    let store = BlockStore::open(&mut dev, SECRET).unwrap();
    assert_eq!(store.read_batch(Lsn(1)).unwrap(), b1);
    assert!(matches!(
        store.read_batch(Lsn(2)),
        Err(StoreError::NotFound)
    ));
    drop(store);

    // Flush failure also latches stopped with zero retries.
    dev.fail_flush_after(0);
    let flushes_pre = dev.flush_count();
    let mut store = BlockStore::open(&mut dev, SECRET).unwrap();
    assert!(matches!(store.flush(), Err(StoreError::Io(_))));
    assert!(store.stopped());
    assert_eq!(store.device().flush_count(), flushes_pre + 1);
    assert!(matches!(store.flush(), Err(StoreError::Io(_))));
    assert_eq!(store.device().flush_count(), flushes_pre + 1);
}

#[test]
fn file_backed_device_round_trip_dump_and_wal_segment_parity() {
    // 1. Validate check_block_range edge cases.
    assert_eq!(
        check_block_range(4096, 10, 0, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        check_block_range(4096, 10, 0, 5000).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        check_block_range(4096, 10, u64::MAX, 4096)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        check_block_range(4096, 10, 9, 8192).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(check_block_range(4096, 10, 8, 8192).unwrap(), (32_768, 2));

    // 2. Real filesystem test via zr_io::StdDir in a unique temp dir.
    let dir_path = temp_dir_path("std");
    std::fs::create_dir_all(&dir_path).unwrap();
    let std_dir = StdDir::open(&dir_path, StdOptions::default()).unwrap();
    let unit = Shape::unit_for(std_dir.write_unit());
    let cfg = BlockConfig::new(unit, 8, 3, CLUSTER, PARTITION, FORMAT_ID);
    let total = cfg.required_units().unwrap();

    let fdev = FileBlockDevice::create(&*std_dir, "store.blk", unit, total).unwrap();
    let mut store = BlockStore::format(fdev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"fs-one", b"fs-two"]);
    let (b2, h2) = make_batch(3, 1, h1, &[b"fs-three"]);
    let (b3, h3) = make_batch(4, 2, h2, &[b"fs-four"]);
    store.append(&b1).unwrap();
    store.seal_active().unwrap();
    store.append(&b2).unwrap();
    store.seal_active().unwrap();
    store.append(&b3).unwrap();
    store
        .update_cluster_meta(ClusterMeta {
            view: 2,
            voted_view: 2,
            commit_lsn: Lsn(4),
            commit_chain_hash: h3,
        })
        .unwrap();
    store.flush().unwrap();

    // Cross-check exact raw segment bytes against `zero_rs_store::segments::verify_segments`!
    let sim = SimDisk::new(7, SimClock::new(0));
    let export_dir = sim.dir("export");
    for seq in store.live_segment_seqs() {
        let raw = store.read_segment_raw(seq).unwrap();
        let mut f = export_dir.create(&segment_file(seq)).unwrap();
        f.write_at(0, &raw).unwrap();
        f.sync().unwrap();
    }
    export_dir.sync().unwrap();
    let wal_report = verify_segments(&*export_dir, None).unwrap();
    assert!(
        wal_report.is_clean(),
        "exported block segments failed verify_segments: {:?}",
        wal_report.findings
    );
    assert_eq!(wal_report.files_checked, 3);
    assert_eq!(wal_report.batches_checked, 3);
    assert_eq!(wal_report.records_checked, 4);
    assert_eq!(wal_report.first_lsn, Some(Lsn(1)));
    assert_eq!(wal_report.last_lsn, Some(Lsn(4)));
    drop(store);

    // Strictly read-only inspection via ReadOnlyDir + secret auto-discovery.
    let ro_dir = ReadOnlyDir::open(&dir_path).unwrap();
    let ro_dev = FileBlockDevice::open_auto(&*ro_dir, "store.blk").unwrap();
    assert_eq!(ro_dev.unit_bytes(), unit);
    let report = dump_device_summary(&ro_dev, None).unwrap();
    assert!(report.is_clean(), "findings: {:?}", report.findings);
    assert!(report.secret_discovered);
    assert_eq!(report.secret_tag_matches, Some(true));
    assert_eq!(report.total_frames, 3);
    assert_eq!(report.intact_frames, 3);
    assert_eq!(report.damaged_frames, 0);
    assert_eq!(report.total_records, 4);

    let text = report.format_text();
    assert!(text.contains("clean=true"));
    assert!(text.contains("frames: total=3 intact=3 damaged=0 records=4"));
    let json = report.format_json();
    assert!(json.starts_with('{') && json.ends_with('}'));
    assert!(json.contains("\"clean\":true"));
    assert!(json.contains("\"total_frames\":3"));
    drop(ro_dev);
    drop(ro_dir);

    // Corrupt superblock copy A on disk and confirm `open_auto` falls back to copy B!
    {
        let mut raw_file = std_dir.open("store.blk").unwrap();
        raw_file.write_at(0, b"BADMAGIC").unwrap();
        raw_file.sync().unwrap();
    }
    let fdev = FileBlockDevice::open_auto(&*std_dir, "store.blk").unwrap();
    let mut store = BlockStore::open(fdev, SECRET).unwrap();
    assert_eq!(store.recovery().superblock_source, 1);
    assert!(store.recovery().superblock_repaired);
    assert_eq!(store.read_batch(Lsn(1)).unwrap(), b1);
    assert_eq!(store.read_batch(Lsn(3)).unwrap(), b2);
    assert_eq!(store.read_batch(Lsn(4)).unwrap(), b3);
    assert_eq!(store.superblock().generation, 2);

    // Release seq 1 on real file, recycle slot, reopen cleanly.
    let rel = store.release(Lsn(2)).unwrap();
    assert_eq!(rel.slots_freed, 1);
    store.seal_active().unwrap();
    let (b4, _) = make_batch(5, 2, h3, &[b"fs-recycled"]);
    store.append(&b4).unwrap();
    drop(store);

    let fdev = FileBlockDevice::open(&*std_dir, "store.blk", unit).unwrap();
    let store = BlockStore::open(fdev, SECRET).unwrap();
    assert!(matches!(
        store.read_batch(Lsn(2)),
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.read_batch(Lsn(5)).unwrap(), b4);
    // Bit-flip on the underlying file is caught immediately by read_batch.
    let info5 = store.batch_infos().pop().unwrap();
    {
        let mut raw_file = std_dir.open("store.blk").unwrap();
        let off = info5.lba * u64::from(unit) + 50;
        let mut byte = [0u8; 1];
        assert_eq!(raw_file.read_at(off, &mut byte).unwrap(), 1);
        byte[0] ^= 0x01;
        raw_file.write_at(off, &byte).unwrap();
        raw_file.sync().unwrap();
    }
    assert_corrupt(store.read_batch(Lsn(5)), "live read_batch bit-flip");
    drop(store);
    drop(std_dir);

    let _ = std::fs::remove_dir_all(&dir_path);

    // 3. FileBlockDevice over SimDisk (verifying SimDisk compatibility).
    let sim2 = SimDisk::new(19, SimClock::new(0));
    let sdir = sim2.dir("blk");
    let scfg = BlockConfig::new(4096, 6, 2, CLUSTER, 0, 77);
    let sdev =
        FileBlockDevice::create(&*sdir, "ns0.blk", 4096, scfg.required_units().unwrap()).unwrap();
    let mut sstore = BlockStore::format(sdev, scfg, SECRET).unwrap();
    sstore.append(&b1).unwrap();
    drop(sstore);
    let sdev = FileBlockDevice::open(&*sdir, "ns0.blk", 4096).unwrap();
    let sstore = BlockStore::open(sdev, SECRET).unwrap();
    assert_eq!(sstore.read_batch(Lsn(1)).unwrap(), b1);
}

#[test]
fn rotation_errors_either_issue_zero_writes_or_latch_stopped() {
    let unit = 4096u32;
    let seg_units = 6u32;
    let cfg = BlockConfig::new(unit, seg_units, 2, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let mut store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"seg1-only"]);
    store.append(&b1).unwrap();
    let (b2, _h2) = make_batch(2, 1, h1, &[b"rotates-to-seg2"]);
    let sb = *store.superblock();
    // Reopen once so slot 0's table metadata is synced and clean.
    let base_store = BlockStore::open(store.into_device(), SECRET).unwrap();
    let base_table = base_store.table().clone();
    let base_dev = base_store.into_device();

    // 1. Pre-write overflow cases during rotation must return Invalid with ZERO
    //    writes issued and must NOT stop the store.
    type TableMutator = (&'static str, fn(&mut SegmentTable));
    let overflow_cases: [TableMutator; 2] = [
        ("slot write_generation == u64::MAX", |t| {
            t.slots[1].write_generation = u64::MAX;
        }),
        ("table generation == u64::MAX", |t| {
            t.generation = u64::MAX;
        }),
    ];
    for (label, mutate) in overflow_cases {
        let mut d = base_dev.clone_image().unwrap();
        let mut t = base_table.clone();
        mutate(&mut t);
        write_table_both(&mut d, &sb, &t);
        let mut s = BlockStore::open(d, SECRET).unwrap();
        let writes_before = s.device().write_count();
        let res = s.append(&b2);
        assert!(
            matches!(res, Err(StoreError::Invalid(_))),
            "{label}: expected Invalid, got {res:?}"
        );
        assert_eq!(
            s.device().write_count(),
            writes_before,
            "{label}: must not issue any write before pre-flight failure"
        );
        assert!(
            !s.stopped(),
            "{label}: pre-flight failure must not stop store"
        );
        assert_eq!(s.read_batch(Lsn(1)).unwrap(), b1);
    }

    // Empty store with next_seq == u64::MAX also fails pre-flight with zero writes.
    let edev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let estore = BlockStore::format(edev, cfg, SECRET).unwrap();
    let mut etable = estore.table().clone();
    etable.next_seq = u64::MAX;
    let mut edev = estore.into_device();
    write_table_both(&mut edev, &sb, &etable);
    let mut estore = BlockStore::open(edev, SECRET).unwrap();
    let ewrites = estore.device().write_count();
    assert!(matches!(estore.append(&b1), Err(StoreError::Invalid(_))));
    assert_eq!(estore.device().write_count(), ewrites);
    assert!(!estore.stopped());

    // 2. Injecting an I/O failure at EVERY write step during rotation (closing
    //    mark, zero-fill, table A, table B, w1, w2) must latch stopped with
    //    zero retries, keep prev_seg intact, and never yield two Active slots.
    for fail_at in 0..6usize {
        let mut d = base_dev.clone_image().unwrap();
        let before = d.write_count();
        d.fail_write_after(fail_at);
        let mut s = BlockStore::open(&mut d, SECRET).unwrap();
        let res = s.append(&b2);
        assert!(
            matches!(res, Err(StoreError::Io(_))),
            "fail_at={fail_at}: expected Io error, got {res:?}"
        );
        assert!(s.stopped(), "fail_at={fail_at}: store must latch stopped");
        assert_eq!(
            s.device().write_count(),
            before + fail_at as u64 + 1,
            "fail_at={fail_at}: must not retry failed write"
        );
        drop(s);

        let recovered = BlockStore::open(&mut d, SECRET)
            .unwrap_or_else(|e| panic!("fail_at={fail_at}: reopen failed: {e}"));
        let active_slots = recovered
            .table()
            .slots
            .iter()
            .filter(|slot| slot.state == SlotState::Active)
            .count();
        assert!(
            active_slots <= 1,
            "fail_at={fail_at}: found {active_slots} active slots"
        );
        assert_eq!(recovered.read_batch(Lsn(1)).unwrap(), b1);
        if fail_at == 5 {
            // Write 1 succeeded before Write 2 (covering mark) failed, so b2 is recovered whole.
            assert_eq!(recovered.read_batch(Lsn(2)).unwrap(), b2);
        } else {
            assert!(matches!(
                recovered.read_batch(Lsn(2)),
                Err(StoreError::NotFound)
            ));
        }
    }
}

#[test]
fn probe_unit_bytes_prefers_full_valid_copy_over_torn_header() {
    let sim = SimDisk::new(31, SimClock::new(0));
    let dir = sim.dir("probe");
    let unit = 4096u32;
    let cfg = BlockConfig::new(unit, 6, 2, CLUSTER, PARTITION, FORMAT_ID);
    let total = cfg.required_units().unwrap();
    let fdev = FileBlockDevice::create(&*dir, "store.blk", unit, total).unwrap();
    let store = BlockStore::format(fdev, cfg, SECRET).unwrap();
    drop(store);

    // Replace copy A's 160-byte header with a checksum-valid header claiming
    // wrong unit_bytes (8192) and leave its trailer invalid (simulating a torn
    // copy A); copy B at offset 4096 stays completely valid at 4096.
    {
        let mut file = dir.open("store.blk").unwrap();
        let mut copy_a = vec![0u8; unit as usize];
        assert_eq!(file.read_at(0, &mut copy_a).unwrap(), unit as usize);
        copy_a[24..28].copy_from_slice(&8192u32.to_le_bytes());
        let hdr_crc = crc32c(&copy_a[..156]);
        copy_a[156..160].copy_from_slice(&hdr_crc.to_le_bytes());
        // Flip trailer byte so full-unit decode fails.
        copy_a[unit as usize - 1] ^= 0xff;
        file.write_at(0, &copy_a).unwrap();
        file.sync().unwrap();
    }
    let file = dir.open("store.blk").unwrap();
    assert_eq!(FileBlockDevice::probe_unit_bytes(&*file).unwrap(), unit);
    drop(file);
    let opened = FileBlockDevice::open_auto(&*dir, "store.blk").unwrap();
    assert_eq!(opened.unit_bytes(), unit);
    let store = BlockStore::open(opened, SECRET).unwrap();
    assert_eq!(store.recovery().superblock_source, 1);
    assert!(store.recovery().superblock_repaired);
    drop(store);

    // If BOTH copies have torn trailers (valid 160-byte header on copy A),
    // probe_unit_bytes falls back to the header so dump_device_summary can report it.
    {
        let mut file = dir.open("store.blk").unwrap();
        let mut b = [0u8; 1];
        for off in [u64::from(unit) - 1, u64::from(unit) * 2 - 1] {
            assert_eq!(file.read_at(off, &mut b).unwrap(), 1);
            b[0] ^= 0x80;
            file.write_at(off, &b).unwrap();
        }
        file.sync().unwrap();
    }
    let opened = FileBlockDevice::open_auto(&*dir, "store.blk").unwrap();
    assert_eq!(opened.unit_bytes(), unit);
    let report = dump_device_summary(&opened, Some(SECRET)).unwrap();
    assert!(!report.is_clean());
    assert!(report.selected_superblock.is_none());
}

#[test]
fn inspect_skips_free_slots_by_default_and_matches_open_chain_checks() {
    let unit = 4096u32;
    let cfg = BlockConfig::new(unit, 6, 64, CLUSTER, PARTITION, FORMAT_ID);
    let dev = SimBlockDevice::new(unit, cfg.required_units().unwrap()).unwrap();
    let store = BlockStore::format(dev, cfg, SECRET).unwrap();
    let mut dev = store.into_device();

    // Default inspection reads ONLY superblock A, superblock B, table A, table B (4 reads).
    let reads_before = dev.read_count();
    let fast = dump_device_summary(&dev, Some(SECRET)).unwrap();
    assert_eq!(dev.read_count() - reads_before, 4);
    assert!(fast.is_clean());
    assert!(fast.slots.iter().all(|s| s.all_zero.is_none()));
    assert!(fast.format_text().contains("all_zero=unchecked"));
    assert!(fast.format_json().contains("\"all_zero\":null"));

    // Plant residual non-zero bytes in Free slot 5 and opt into check_free_slots.
    let slot5_lba = fast.slots[5].slot.start_lba;
    dev.corrupt_bytes(slot5_lba * u64::from(unit), b"residual")
        .unwrap();
    let reads_before_full = dev.read_count();
    let full = dump_device_summary_with(
        &dev,
        Some(SECRET),
        InspectOptions {
            check_free_slots: true,
        },
    )
    .unwrap();
    assert!(dev.read_count() - reads_before_full >= 68);
    assert_eq!(full.slots[0].all_zero, Some(true));
    assert_eq!(full.slots[5].all_zero, Some(false));

    // Broken table.base_chain_hash is flagged by dump_device_summary just like BlockStore::open.
    let mut s = BlockStore::open(dev, SECRET).unwrap();
    let (b1, h1) = make_batch(1, 1, 0, &[b"one"]);
    let (b2, h2) = make_batch(2, 1, h1, &[b"two"]);
    let (b3, _h3) = make_batch(3, 1, h2, &[b"three"]);
    s.append(&b1).unwrap();
    s.seal_active().unwrap();
    s.append(&b2).unwrap();
    s.seal_active().unwrap();
    s.release(Lsn(1)).unwrap();
    s.append(&b3).unwrap();
    let sb = *s.superblock();
    let mut bad_base_table = s.table().clone();
    let live_dev = s.into_device();

    let mut d_base = live_dev.clone_image().unwrap();
    bad_base_table.base_chain_hash ^= 0xdead;
    write_table_both(&mut d_base, &sb, &bad_base_table);
    assert!(
        !dump_device_summary(&d_base, Some(SECRET))
            .unwrap()
            .is_clean()
    );
    assert_corrupt(
        BlockStore::open(d_base, SECRET),
        "bad table base_chain_hash",
    );

    // Auto-discovery skips a foreign header in the first live slot and finds the
    // real secret matching secret_tag in the next live slot.
    let mut d_disc = live_dev.clone_image().unwrap();
    let live_slots = bad_base_table.live_slot_indices();
    let first_live = bad_base_table.slots[live_slots[0]];
    let foreign_layout = Layout::new(unit, OTHER_SECRET).unwrap();
    let mut fhdr = Vec::new();
    ReplicaSegment {
        seq: first_live.seq,
        first: Lsn(first_live.base_lsn),
        size: 6 * u64::from(unit),
        cluster_id: CLUSTER,
        prev_chain_hash: first_live.base_chain_hash,
    }
    .encode(foreign_layout, &mut fhdr);
    d_disc
        .corrupt_bytes(first_live.start_lba * u64::from(unit), &fhdr)
        .unwrap();
    let disc = dump_device_summary(&d_disc, None).unwrap();
    assert!(disc.secret_discovered);
    assert_eq!(disc.secret_tag_matches, Some(true));
    assert!(!disc.is_clean());
    assert!(disc.slots[live_slots[0]].header_foreign);
    assert_corrupt(
        BlockStore::open(d_disc, SECRET),
        "foreign first live header",
    );
}
