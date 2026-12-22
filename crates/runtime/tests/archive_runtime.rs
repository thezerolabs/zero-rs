//! Runtime archive follower integration tests: cross-replica byte-identical
//! segment generation, durable-commit gating, log truncation floor hold,
//! local quota 80%/95% health and primary `Overloaded` (cause `archive`) with
//! recovery on eviction, backup full-archive policy without primary refusal or
//! step-down, peer segment fetch protocol tags (control/bulk classes, unknown
//! tag fallback, multi-chunk transfer, tamper rejection, second-copy fallback),
//! 7-day verification scrub scheduling, snapshot-installed multi-segment gap
//! backfill, crash safety at every step of second-copy upload and eviction,
//! and live-vs-restored partition state equality.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_runtime::{
    ARCHIVE_CAUSE, ArchiveFollowerConfig, ArchiveFollowerHealth, ArchivePeerContext, ArchiveRole,
    DEFAULT_ARCHIVE_SCRUB_INTERVAL, DirLock, Health, Outcome, PartitionArchive, PeerFetchOutcome,
    RunBook, RunEntry, Runtime, RuntimeError, Storage, message_class_for_tag,
};
use zr_archive::{
    ArchiveConfig, ArchiveError, CutPolicy, DamageKind, HeadComparison, MemSecondCopy,
    SEGMENT_HEADER_LEN, SecondCopy, SecondCopyKey, compare_heads, segment_file_name,
};
use zr_cluster::{Body, DecodeError, Message};
use zr_core::record::RecordWriter;
use zr_core::{
    IdemKey, Log, Lsn, PartitionId, Position, Records, RefusalCode, SnapshotStore, StoreError,
    Timestamp,
};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_store::MemSnapshotStore;
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const CLUSTER_ID: u64 = 0x5050_0001;
const PARTITION: PartitionId = 0;
const INCARNATION: u64 = 3;

fn sim_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn encode_record(ts: Timestamp, seq: u64, pad_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let key = format!("acct-{}", seq % 5);
    let reply = format!("ok-{seq}");
    let mut writer =
        RecordWriter::begin(&mut out, ts, None, None, key.as_bytes(), reply.as_bytes());
    writer.fact(|buf| {
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.resize(buf.len() + pad_len, (seq as u8).wrapping_mul(17));
    });
    writer.finish();
    out
}

fn append_to_mem_log(log: &mut MemLog, payload: &[u8]) -> Lsn {
    let mut batch = Records::new();
    batch.push(payload);
    log.begin_append(&batch).expect("begin_append");
    log.poll_append()
        .expect("poll_append ready")
        .expect("poll_append ok")
}

fn read_raw_file(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let file = dir.open(name).expect("open raw file");
    let len = usize::try_from(file.len().expect("file len")).expect("fits usize");
    let mut buf = vec![0u8; len];
    let n = file.read_at(0, &mut buf).expect("read raw file");
    assert_eq!(n, len);
    buf
}

fn flip_file_bit(dir: &dyn Dir, name: &str, offset: usize, mask: u8) {
    let mut bytes = read_raw_file(dir, name);
    bytes[offset] ^= mask;
    let mut file = dir.open(name).expect("open file for flip");
    file.set_len(bytes.len() as u64).expect("set_len");
    file.write_at(0, &bytes).expect("write flipped bytes");
    file.sync().expect("sync flipped file");
}

fn wire_round_trip(msg: &Message) -> Message {
    let mut wire = Vec::new();
    msg.encode_at(2, &mut wire).expect("encode at v2");
    Message::decode_at(2, &Bytes::from(wire)).expect("decode at v2")
}

fn peer_ctx(node: u16) -> ArchivePeerContext {
    ArchivePeerContext {
        cluster_id: CLUSTER_ID,
        local_node: node,
        epoch: 1,
        stint: u64::from(node) + 10,
        view: 5,
    }
}

#[derive(Clone)]
struct SinglePartitionStorage {
    log: MemLog,
    snaps: MemSnapshotStore,
}

impl SinglePartitionStorage {
    fn new(log: MemLog) -> Self {
        SinglePartitionStorage {
            log,
            snaps: MemSnapshotStore::new(),
        }
    }
}

impl Storage for SinglePartitionStorage {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.log.reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(Some(Box::new(self.snaps.clone())))
    }

    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, StoreError> {
        Ok(None)
    }
}

fn accepted_balance(outcome: Outcome<Ledger>) -> (Position, u64) {
    match outcome {
        Outcome::Accepted {
            position,
            reply: Balance(b),
            ..
        } => (position, b),
        other => panic!("expected Accepted, got {other:?}"),
    }
}

fn query_answer(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        other => panic!("expected Answer, got {other:?}"),
    }
}

/// Fault-injecting wrapper around [`MemSecondCopy`] for second-copy upload and
/// read-back failure scenarios.
struct FaultySecondCopy {
    inner: MemSecondCopy,
    fail_put: AtomicBool,
    corrupt_get: AtomicBool,
}

impl FaultySecondCopy {
    fn new() -> Self {
        FaultySecondCopy {
            inner: MemSecondCopy::new(),
            fail_put: AtomicBool::new(false),
            corrupt_get: AtomicBool::new(false),
        }
    }
}

impl SecondCopy for FaultySecondCopy {
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
        if self.fail_put.load(Ordering::Relaxed) {
            return Err(ArchiveError::SecondCopy("injected put failure".into()));
        }
        self.inner.put(key, bytes)
    }

    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        let mut bytes = self.inner.get(key)?;
        if self.corrupt_get.load(Ordering::Relaxed) && bytes.len() > SEGMENT_HEADER_LEN + 4 {
            bytes[SEGMENT_HEADER_LEN + 4] ^= 0x80;
        }
        Ok(bytes)
    }

    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        self.inner.exists(key)
    }

    fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
        self.inner.list(partition)
    }

    fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
        self.inner.put_manifest(partition, bytes)
    }

    fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        self.inner.get_manifest(partition)
    }
}

#[test]
fn three_members_write_byte_identical_segments_and_gate_on_durable_commit() {
    let cut = CutPolicy {
        max_segment_bytes: 420,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let disks = [sim_disk(1), sim_disk(2), sim_disk(3)];
    let dirs = [
        disks[0].dir("arch0"),
        disks[1].dir("arch1"),
        disks[2].dir("arch2"),
    ];
    let mut members = [
        PartitionArchive::open(
            dirs[0].clone(),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
        )
        .unwrap(),
        PartitionArchive::open(
            dirs[1].clone(),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup),
        )
        .unwrap(),
        PartitionArchive::open(
            dirs[2].clone(),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup),
        )
        .unwrap(),
    ];

    // Prepare 18 committed records in a log, simulating memory acknowledgements
    // ahead of durable_commit.
    let mut log = MemLog::new();
    let mut payloads = Vec::new();
    for seq in 1..=18u64 {
        let ts = Timestamp(1_000_000 + seq * 1_000);
        let payload = encode_record(ts, seq, 40);
        append_to_mem_log(&mut log, &payload);
        payloads.push((Lsn(seq), ts, payload));
    }

    // Durable commit is only at LSN 3 while records 4..=6 are acknowledged in
    // memory only: archive must never record past Lsn(3).
    members[0].advance_durable_commit(Lsn(3));
    for &(lsn, ts, ref payload) in &payloads[..6] {
        let archived = members[0].append_if_durable(lsn, ts, payload).unwrap();
        assert_eq!(archived, lsn <= Lsn(3));
    }
    assert_eq!(members[0].stats().records_archived, 3);
    assert_eq!(members[0].archive().expected_next_lsn(), Some(Lsn(4)));

    // Same durable-commit gating holds through `poll_from_log`.
    let mut reader1 = log.reader().unwrap();
    let mut reader2 = log.reader().unwrap();
    assert_eq!(
        members[1]
            .poll_from_log(&mut *reader1, Lsn(3), 100)
            .unwrap(),
        3
    );
    assert_eq!(
        members[2]
            .poll_from_log(&mut *reader2, Lsn(3), 100)
            .unwrap(),
        3
    );
    // Calling again without advancing durable_commit archives zero records.
    assert_eq!(
        members[1]
            .poll_from_log(&mut *reader1, Lsn(3), 100)
            .unwrap(),
        0
    );

    // Advance durable_commit across all 18 records.
    members[0].advance_durable_commit(Lsn(18));
    for &(lsn, ts, ref payload) in &payloads[3..] {
        assert!(members[0].append_if_durable(lsn, ts, payload).unwrap());
    }
    assert_eq!(
        members[1]
            .poll_from_log(&mut *reader1, Lsn(18), 100)
            .unwrap(),
        15
    );
    assert_eq!(
        members[2]
            .poll_from_log(&mut *reader2, Lsn(18), 100)
            .unwrap(),
        15
    );
    for m in &mut members {
        m.flush_segment().unwrap();
    }

    // Every member has multiple closed segments, identical heads, and
    // byte-for-byte identical `.zra` files.
    let seg_count = members[0].archive().manifest().segments.len();
    assert!(seg_count >= 3, "expected >= 3 segments, got {seg_count}");
    assert_eq!(
        compare_heads(&members[0].head(), &members[1].head()),
        HeadComparison::Equal
    );
    assert_eq!(
        compare_heads(&members[0].head(), &members[2].head()),
        HeadComparison::Equal
    );
    for seg in &members[0].archive().manifest().segments {
        let name = segment_file_name(seg.first_lsn);
        let b0 = read_raw_file(dirs[0].as_ref(), &name);
        let b1 = read_raw_file(dirs[1].as_ref(), &name);
        let b2 = read_raw_file(dirs[2].as_ref(), &name);
        assert_eq!(b0, b1, "member 0 vs 1 mismatch for {name}");
        assert_eq!(b0, b2, "member 0 vs 2 mismatch for {name}");
    }
}

#[test]
fn log_truncation_floor_holds_until_segment_closes() {
    let cut = CutPolicy {
        max_segment_bytes: 400,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);
    let disk = sim_disk(11);
    let mut pa = PartitionArchive::open(
        disk.dir("arch"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();

    let mut log = MemLog::new();
    for seq in 1..=10u64 {
        let payload = encode_record(Timestamp(5_000 + seq * 100), seq, 32);
        append_to_mem_log(&mut log, &payload);
    }

    // Archive 2 records into an open staging `.part` (no segment closed yet).
    let mut reader = log.reader().unwrap();
    assert_eq!(pa.poll_from_log(&mut *reader, Lsn(2), 2).unwrap(), 2);
    assert_eq!(pa.log_floor(), None);
    assert_eq!(pa.release_before_limit(), Lsn::ZERO);
    assert_eq!(pa.clamp_release_before(Lsn(10)), Lsn::ZERO);
    log.release_before(pa.clamp_release_before(Lsn(10)))
        .unwrap();
    assert_eq!(log.first(), Lsn(1), "unclosed .part must hold WAL at LSN 1");

    // Advance until at least one segment closes while leaving newer records
    // buffered in the next `.part`.
    let mut closed_floor = None;
    for end in 3..=10u64 {
        pa.poll_from_log(&mut *reader, Lsn(end), 1).unwrap();
        if let Some(floor) = pa.log_floor()
            && pa.archive().open_record_count() > 0
        {
            closed_floor = Some(floor);
            break;
        }
    }
    let floor = closed_floor.expect("expected a closed segment with trailing open .part");
    assert_eq!(pa.release_before_limit(), Lsn(floor.0 + 1));
    assert_eq!(pa.clamp_release_before(Lsn(11)), Lsn(floor.0 + 1));

    // Releasing up to the clamped floor drops closed records but keeps the
    // first unclosed record intact in the WAL.
    log.release_before(pa.clamp_release_before(Lsn(11)))
        .unwrap();
    assert_eq!(log.first(), Lsn(floor.0 + 1));
}

#[test]
fn primary_quota_80_degraded_95_overloaded_and_recovery_after_eviction() {
    // Each single-record segment with 120-byte padding has a fixed encoded size.
    let probe_payload = encode_record(Timestamp(1_000), 1, 120);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    // Set `max_segment_bytes` so each record closes its own segment cleanly,
    // and `local_max_bytes` so 3 segments < 80%, 4 segments in [80%, 95%),
    // and 5 segments >= 95%.
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };
    let local_max = one_seg_bytes * 5;
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, local_max);

    let disk = sim_disk(21);
    let mut pa = PartitionArchive::open(
        disk.dir("arch"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    pa.advance_durable_commit(Lsn(10));

    // Segments 1..=3 => 60% => Healthy.
    for seq in 1..=3u64 {
        let p = encode_record(Timestamp(1_000 + seq), seq, 120);
        pa.append_if_durable(Lsn(seq), Timestamp(1_000 + seq), &p)
            .unwrap();
    }
    assert_eq!(pa.local_bytes(), one_seg_bytes * 3);
    assert_eq!(pa.health(), ArchiveFollowerHealth::Healthy);
    assert!(pa.health_follower_entry().is_none());
    assert!(!pa.should_refuse_overloaded());
    assert!(pa.overloaded_refusal(50).is_none());
    assert!(!pa.is_archive_full_for_leader_pref());

    // Segment 4 => 80% => Degraded("archive"), no Overloaded refusal yet.
    let p4 = encode_record(Timestamp(1_004), 4, 120);
    pa.append_if_durable(Lsn(4), Timestamp(1_004), &p4).unwrap();
    assert!(pa.health().is_degraded());
    assert_eq!(pa.health().cause(), Some(ARCHIVE_CAUSE));
    let mut runtime_health = Health::default();
    runtime_health.partitions = 1;
    let entry = pa
        .health_follower_entry()
        .expect("degraded archive reports health entry");
    assert_eq!(entry.0, PARTITION);
    assert_eq!(entry.1, ARCHIVE_CAUSE);
    assert!(entry.2.contains("degraded"));
    runtime_health.followers.push(entry);
    assert!(!runtime_health.is_ok());
    assert!(!pa.should_refuse_overloaded());
    assert!(!pa.is_archive_full_for_leader_pref());

    // Segment 5 => 100% (>= 95%) => Full("archive") + primary Overloaded("archive").
    let p5 = encode_record(Timestamp(1_005), 5, 120);
    pa.append_if_durable(Lsn(5), Timestamp(1_005), &p5).unwrap();
    assert!(pa.health().is_full());
    assert_eq!(pa.health().cause(), Some(ARCHIVE_CAUSE));
    assert!(pa.should_refuse_overloaded());
    assert!(pa.is_archive_full_for_leader_pref());
    let refusal = pa
        .overloaded_refusal(75)
        .expect("full primary archive must return Overloaded refusal");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(refusal.retry_after_ms, 75);
    assert_eq!(refusal.detail, ARCHIVE_CAUSE);

    // Local eviction before second-copy verification is strictly refused.
    assert!(pa.evict_oldest_verified().unwrap().is_none());

    // Upload, verify read-back, and evict oldest verified segments via SecondCopy.
    let remote = MemSecondCopy::new();
    let (uploaded, freed) = pa.maintain_second_copy(&remote).unwrap();
    assert_eq!(uploaded, 5);
    assert_eq!(freed, one_seg_bytes * 2);
    assert_eq!(pa.local_bytes(), one_seg_bytes * 3);
    assert_eq!(pa.health(), ArchiveFollowerHealth::Healthy);
    assert!(pa.health_follower_entry().is_none());
    assert!(!pa.should_refuse_overloaded());
    assert!(pa.overloaded_refusal(75).is_none());
    assert!(!pa.is_archive_full_for_leader_pref());
    assert!(pa.is_whole());

    // New writes succeed again and full restore across remote + local segments loses nothing.
    let p6 = encode_record(Timestamp(1_006), 6, 120);
    pa.append_if_durable(Lsn(6), Timestamp(1_006), &p6).unwrap();
    let restored = pa
        .archive()
        .restore_records(Lsn::ZERO, Some(&remote))
        .unwrap();
    assert_eq!(restored.len(), 6);
    assert_eq!(restored[0].position.lsn, Lsn(1));
    assert_eq!(restored[5].position.lsn, Lsn(6));
}

#[test]
fn backup_full_archive_reports_health_holds_log_without_primary_refusal_or_step_down() {
    let probe_payload = encode_record(Timestamp(1_000), 1, 100);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };

    let primary_disk = sim_disk(31);
    let backup_disk = sim_disk(32);
    let mut primary = PartitionArchive::open(
        primary_disk.dir("p"),
        ArchiveFollowerConfig::new(
            ArchiveConfig::new(PARTITION, INCARNATION, cut, one_seg_bytes * 20),
            ArchiveRole::Primary,
        ),
    )
    .unwrap();
    let mut backup = PartitionArchive::open(
        backup_disk.dir("b"),
        ArchiveFollowerConfig::new(
            ArchiveConfig::new(PARTITION, INCARNATION, cut, one_seg_bytes * 2),
            ArchiveRole::Backup,
        ),
    )
    .unwrap();
    primary.advance_durable_commit(Lsn(10));
    backup.advance_durable_commit(Lsn(10));

    // Close 2 segments on both: backup hits 100% (>= 95%), primary stays at 10%.
    for seq in 1..=2u64 {
        let p = encode_record(Timestamp(2_000 + seq), seq, 100);
        primary
            .append_if_durable(Lsn(seq), Timestamp(2_000 + seq), &p)
            .unwrap();
        backup
            .append_if_durable(Lsn(seq), Timestamp(2_000 + seq), &p)
            .unwrap();
    }

    assert!(backup.health().is_full());
    assert_eq!(backup.health().cause(), Some(ARCHIVE_CAUSE));
    assert!(backup.is_archive_full_for_leader_pref());
    // Backup NEVER directly triggers primary Overloaded refusal.
    assert!(!backup.should_refuse_overloaded());
    assert!(backup.overloaded_refusal(50).is_none());
    let backup_entry = backup
        .health_follower_entry()
        .expect("full backup reports health entry");
    assert_eq!(backup_entry.1, ARCHIVE_CAUSE);
    assert!(backup_entry.2.contains("full"));

    // Primary stays healthy and does not refuse for the backup's archive threshold.
    assert!(primary.health().is_ok());
    assert!(!primary.should_refuse_overloaded());
    assert_eq!(primary.role(), ArchiveRole::Primary);

    // If backup disk fills and archive cannot write, backup latches Stopped and
    // freezes its log_floor so its WAL holds instead of losing records.
    backup_disk.set_room(Some(0));
    let p3 = encode_record(Timestamp(2_003), 3, 100);
    let err = backup
        .append_if_durable(Lsn(3), Timestamp(2_003), &p3)
        .expect_err("disk full must stop backup archive");
    assert!(err.is_storage_full());
    assert!(backup.is_stopped());
    assert!(backup.health().is_stopped());
    assert_eq!(backup.log_floor(), Some(Lsn(2)));
    assert_eq!(backup.clamp_release_before(Lsn(10)), Lsn(3));

    // Primary reaching Full sets leader-preference mark without stepping down.
    let full_primary_disk = sim_disk(33);
    let mut full_primary = PartitionArchive::open(
        full_primary_disk.dir("fp"),
        ArchiveFollowerConfig::new(
            ArchiveConfig::new(PARTITION, INCARNATION, cut, one_seg_bytes),
            ArchiveRole::Primary,
        ),
    )
    .unwrap();
    full_primary.advance_durable_commit(Lsn(2));
    let p1 = encode_record(Timestamp(2_001), 1, 100);
    full_primary
        .append_if_durable(Lsn(1), Timestamp(2_001), &p1)
        .unwrap();
    assert!(full_primary.should_refuse_overloaded());
    assert!(full_primary.is_archive_full_for_leader_pref());
    assert_eq!(
        full_primary.role(),
        ArchiveRole::Primary,
        "full archive never triggers an automatic primary step-down"
    );
}

#[test]
fn peer_wire_classes_7day_scrub_flipped_bit_repair_and_unknown_tag_fallback() {
    // Verify peer archive tags map to Control (1) and Bulk (2) link classes.
    assert_eq!(message_class_for_tag(Body::ARCHIVE_SEG_REQUEST_TAG), 1);
    assert_eq!(message_class_for_tag(Body::ARCHIVE_SEG_REPLY_TAG), 2);

    let cut = CutPolicy {
        max_segment_bytes: 360,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);
    let start_ns = 1_000_000_000u64;

    let d0 = sim_disk(41);
    let d2 = sim_disk(42);
    let dir0 = d0.dir("n0");
    let dir2 = d2.dir("n2");

    // Configure node 0 with default 7-day scrub interval and small 64-byte
    // peer chunks to force multi-chunk wire reassembly.
    let cfg0 =
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary).with_peer_chunk_bytes(64);
    assert_eq!(cfg0.scrub_interval, DEFAULT_ARCHIVE_SCRUB_INTERVAL);
    let mut node0 = PartitionArchive::open_at(dir0.clone(), cfg0, start_ns).unwrap();
    let mut node2 = PartitionArchive::open_at(
        dir2.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup).with_peer_chunk_bytes(64),
        start_ns,
    )
    .unwrap();

    node0.advance_durable_commit(Lsn(12));
    node2.advance_durable_commit(Lsn(12));
    for seq in 1..=12u64 {
        let ts = Timestamp(10_000 + seq * 50);
        let payload = encode_record(ts, seq, 36);
        node0.append_if_durable(Lsn(seq), ts, &payload).unwrap();
        node2.append_if_durable(Lsn(seq), ts, &payload).unwrap();
    }
    node0.flush_segment().unwrap();
    node2.flush_segment().unwrap();

    let segs = node0.archive().manifest().segments.clone();
    assert!(segs.len() >= 3);
    let target_seg = segs[1];
    let target_name = segment_file_name(target_seg.first_lsn);

    // Flip 1 bit inside node 0's middle closed segment on disk.
    flip_file_bit(dir0.as_ref(), &target_name, SEGMENT_HEADER_LEN + 10, 0x01);

    // At 6 days: 7-day scrub is not due yet.
    let six_days_ns = Duration::from_secs(6 * 24 * 60 * 60).as_nanos() as u64;
    let seven_days_ns = DEFAULT_ARCHIVE_SCRUB_INTERVAL.as_nanos() as u64;
    assert!(!node0.scrub_due(start_ns + six_days_ns));
    assert!(
        node0
            .maybe_scrub::<MemSecondCopy>(start_ns + six_days_ns, None)
            .is_none()
    );

    // At 7 days: scrub fires, catches exact DigestMismatch, and queues repair.
    assert!(node0.scrub_due(start_ns + seven_days_ns));
    let scrub = node0
        .maybe_scrub::<MemSecondCopy>(start_ns + seven_days_ns, None)
        .expect("7-day scrub must fire");
    assert_eq!(scrub.report.damage.len(), 1);
    assert_eq!(scrub.report.damage[0].first_lsn, target_seg.first_lsn);
    assert_eq!(scrub.report.damage[0].last_lsn, target_seg.last_lsn);
    assert_eq!(scrub.report.damage[0].kind, DamageKind::DigestMismatch);
    assert_eq!(scrub.queued_repairs, 1);
    assert_eq!(node0.stats().scrub_passes, 1);
    assert_eq!(node0.stats().scrub_damage_found, 1);

    // Peer 1 does not know v2 archive tags: decoding at v1 fails with
    // `DecodeError::UnknownTag(18)`, causing node 0 to fall back to peer 2.
    let peers = [1u16, 2u16];
    let (asked_peer, req_to_p1) = node0
        .next_peer_request(&peers, peer_ctx(0))
        .expect("request to peer 1");
    assert_eq!(asked_peer, 1);
    let mut wire_req = Vec::new();
    req_to_p1.encode_at(2, &mut wire_req).unwrap();
    assert_eq!(
        Message::decode_at(1, &Bytes::from(wire_req)),
        Err(DecodeError::UnknownTag(Body::ARCHIVE_SEG_REQUEST_TAG))
    );
    node0.on_peer_unknown_tag(1);
    assert_eq!(node0.stats().peer_unknown_tag_fallbacks, 1);

    // Next request rotates to peer 2 and transfers the whole segment in
    // multiple wire-encoded chunks.
    let mut chunks_received = 0usize;
    loop {
        let (peer, req) = node0
            .next_peer_request(&peers, peer_ctx(0))
            .expect("request to peer 2");
        assert_eq!(peer, 2);
        let req_on_wire = wire_round_trip(&req);
        let reply = node2
            .handle_peer_request(&req_on_wire, peer_ctx(2))
            .expect("peer 2 answers archive request");
        let reply_on_wire = wire_round_trip(&reply);
        match node0.handle_peer_reply(&reply_on_wire).unwrap() {
            PeerFetchOutcome::InProgress { peer, .. } => {
                assert_eq!(peer, 2);
                chunks_received += 1;
            }
            PeerFetchOutcome::Installed { peer, meta } => {
                assert_eq!(peer, 2);
                assert_eq!(meta.first_lsn, target_seg.first_lsn);
                assert_eq!(meta.digest, target_seg.digest);
                chunks_received += 1;
                break;
            }
            other => panic!("unexpected peer reply outcome: {other:?}"),
        }
    }
    assert!(
        chunks_received >= 4,
        "expected multi-chunk transfer, got {chunks_received} chunks"
    );
    assert!(!node0.has_pending_repairs());
    assert_eq!(node0.stats().repairs_from_peer, 1);
    assert_eq!(
        read_raw_file(dir0.as_ref(), &target_name),
        read_raw_file(dir2.as_ref(), &target_name)
    );
    let after_scrub = node0.run_scrub_now::<MemSecondCopy>(start_ns + seven_days_ns + 1, None);
    assert!(after_scrub.report.is_ok());

    // Now test peer tamper rejection + fallback to SecondCopy when all peers fail.
    let remote = MemSecondCopy::new();
    node2.sync_second_copy(&remote).unwrap();
    flip_file_bit(dir0.as_ref(), &target_name, SEGMENT_HEADER_LEN + 12, 0x04);
    let scrub2 = node0.run_scrub_now::<MemSecondCopy>(start_ns + seven_days_ns + 2, None);
    assert_eq!(scrub2.queued_repairs, 1);

    // Peer 1 returns UnknownTag; peer 2 sends a tampered chunk -> rejected without disk mutation.
    let (p, _) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert_eq!(p, 1);
    node0.on_peer_unknown_tag(1);
    let (p, req) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert_eq!(p, 2);
    let mut bad_reply = node2.handle_peer_request(&req, peer_ctx(2)).unwrap();
    if let Body::ArchiveSegReply { ref mut digest, .. } = bad_reply.body {
        digest[0] ^= 0xff;
    }
    assert!(matches!(
        node0.handle_peer_reply(&bad_reply).unwrap(),
        PeerFetchOutcome::PeerRejected { peer: 2, .. }
    ));
    assert!(node0.next_peer_request(&peers, peer_ctx(0)).is_none());
    assert!(node0.peers_exhausted(&peers, 0));

    // Fall back to SecondCopy and heal cleanly.
    assert_eq!(node0.repair_pending_from_second_copy(&remote).unwrap(), 1);
    assert_eq!(node0.stats().repairs_from_second_copy, 1);
    assert!(!node0.has_pending_repairs());
    assert!(node0.archive().verify_archive(Some(&remote)).is_ok());
}

#[test]
fn snapshot_installed_member_records_multi_segment_gap_and_refetches_until_whole() {
    let cut = CutPolicy {
        max_segment_bytes: 340,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let d_peer = sim_disk(51);
    let d_installed = sim_disk(52);
    let dir_peer = d_peer.dir("peer");
    let dir_installed = d_installed.dir("installed");

    let mut peer = PartitionArchive::open(
        dir_peer.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary).with_peer_chunk_bytes(80),
    )
    .unwrap();
    peer.advance_durable_commit(Lsn(20));

    let mut records = Vec::new();
    for seq in 1..=20u64 {
        let ts = Timestamp(50_000 + seq * 25);
        let payload = encode_record(ts, seq, 28);
        records.push((Lsn(seq), ts, payload));
    }

    // Peer archives first 15 records across multiple closed segments.
    for &(lsn, ts, ref payload) in &records[..15] {
        peer.append_if_durable(lsn, ts, payload).unwrap();
    }
    peer.flush_segment().unwrap();
    let checkpoint_seg = *peer
        .archive()
        .last_closed()
        .expect("peer closed checkpoint segments");
    assert_eq!(checkpoint_seg.last_lsn, Lsn(15));
    let pre_checkpoint_count = peer.archive().manifest().segments.len();
    assert!(
        pre_checkpoint_count >= 3,
        "expected >= 3 pre-checkpoint segments, got {pre_checkpoint_count}"
    );

    // Installed member boots from peer's checkpoint at LSN 15, records the
    // skipped span with `end_digest`, and immediately archives new records 16..=20.
    let mut installed = PartitionArchive::open(
        dir_installed.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup).with_peer_chunk_bytes(80),
    )
    .unwrap();
    installed
        .record_installed_gap(Lsn(1), Lsn(15), Some(checkpoint_seg.digest))
        .unwrap();
    assert!(!installed.is_whole());
    assert!(installed.has_pending_repairs());

    installed.advance_durable_commit(Lsn(20));
    for &(lsn, ts, ref payload) in &records[15..] {
        peer.append_if_durable(lsn, ts, payload).unwrap();
        installed.append_if_durable(lsn, ts, payload).unwrap();
    }
    peer.flush_segment().unwrap();
    installed.flush_segment().unwrap();

    // Even before backfill finishes, installed member's chain head already
    // matches the peer's head because the gap carried `end_digest`.
    assert_eq!(
        compare_heads(&installed.head(), &peer.head()),
        HeadComparison::Equal
    );

    // Drive wire-encoded peer repair until every pre-checkpoint segment is
    // reverse-backfilled and cryptographically authenticated back to genesis.
    let mut installed_segs = 0usize;
    let peers = [1u16];
    while let Some((target_peer, req)) = installed.next_peer_request(&peers, peer_ctx(0)) {
        assert_eq!(target_peer, 1);
        let req_wire = wire_round_trip(&req);
        let reply = peer
            .handle_peer_request(&req_wire, peer_ctx(1))
            .expect("peer answers gap backfill request");
        let reply_wire = wire_round_trip(&reply);
        match installed.handle_peer_reply(&reply_wire).unwrap() {
            PeerFetchOutcome::InProgress { .. } => {}
            PeerFetchOutcome::Installed { .. } => {
                installed_segs += 1;
            }
            other => panic!("unexpected gap backfill outcome: {other:?}"),
        }
    }

    assert_eq!(installed_segs, pre_checkpoint_count);
    assert!(installed.is_whole());
    assert!(!installed.has_pending_repairs());
    assert!(
        installed
            .archive()
            .verify_archive::<MemSecondCopy>(None)
            .is_ok()
    );
    assert_eq!(
        installed.archive().manifest().segments.len(),
        peer.archive().manifest().segments.len()
    );
    for seg in &peer.archive().manifest().segments {
        let name = segment_file_name(seg.first_lsn);
        assert_eq!(
            read_raw_file(dir_installed.as_ref(), &name),
            read_raw_file(dir_peer.as_ref(), &name),
            "backfilled segment {name} differs from peer"
        );
    }
}

#[test]
fn crash_at_every_step_of_second_copy_upload_and_eviction_preserves_verified_copy() {
    let cut = CutPolicy {
        max_segment_bytes: 280,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    // Step A & B: put failure and corrupted read-back leave local segment intact
    // and verified_remote == false.
    let disk_ab = sim_disk(61);
    let mut pa = PartitionArchive::open(
        disk_ab.dir("arch"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    pa.advance_durable_commit(Lsn(2));
    let p1 = encode_record(Timestamp(1_000), 1, 40);
    pa.append_if_durable(Lsn(1), Timestamp(1_000), &p1).unwrap();
    pa.flush_segment().unwrap();

    let faulty = FaultySecondCopy::new();
    faulty.fail_put.store(true, Ordering::Relaxed);
    assert!(matches!(
        pa.sync_second_copy(&faulty),
        Err(ArchiveError::SecondCopy(_))
    ));
    assert!(!pa.archive().manifest().segments[0].verified_remote);
    assert!(pa.evict_oldest_verified().unwrap().is_none());
    assert!(pa.is_whole());

    faulty.fail_put.store(false, Ordering::Relaxed);
    faulty.corrupt_get.store(true, Ordering::Relaxed);
    assert!(matches!(
        pa.sync_second_copy(&faulty),
        Err(ArchiveError::DigestMismatch { .. })
    ));
    assert!(!pa.archive().manifest().segments[0].verified_remote);
    assert!(pa.archive().manifest().segments[0].local);
    assert!(pa.is_whole());
    assert!(pa.archive().verify_archive::<MemSecondCopy>(None).is_ok());

    // Step C: crash after upload + read-back BEFORE manifest commit (`rename_fail`).
    let disk_c = sim_disk(62);
    let remote_c = MemSecondCopy::new();
    {
        let mut pa_c = PartitionArchive::open(
            disk_c.dir("arch"),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
        )
        .unwrap();
        pa_c.advance_durable_commit(Lsn(1));
        pa_c.append_if_durable(Lsn(1), Timestamp(1_000), &p1)
            .unwrap();
        pa_c.flush_segment().unwrap();

        disk_c.set_faults(Faults {
            latency: (0, 0),
            rename_fail: (1, 1),
            ..Faults::default()
        });
        assert!(pa_c.sync_second_copy(&remote_c).is_err());
        assert!(pa_c.is_stopped());
    }
    disk_c.crash();
    disk_c.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let pa_c_reopened = PartitionArchive::open(
        disk_c.dir("arch"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    assert!(pa_c_reopened.archive().manifest().segments[0].local);
    assert!(pa_c_reopened.is_whole());
    assert!(
        pa_c_reopened
            .archive()
            .verify_archive(Some(&remote_c))
            .is_ok()
    );
    assert_eq!(remote_c.len(), 1);

    // Step D & E: manifest durably commits `verified_remote = true`, then
    // `evict_local` commits `local = false` before `dir.remove` fails + crash.
    let disk_e = sim_disk(63);
    let remote_e = MemSecondCopy::new();
    let seg_name = segment_file_name(Lsn(1));
    {
        let mut pa_e = PartitionArchive::open(
            disk_e.dir("arch"),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
        )
        .unwrap();
        pa_e.advance_durable_commit(Lsn(1));
        pa_e.append_if_durable(Lsn(1), Timestamp(1_000), &p1)
            .unwrap();
        pa_e.flush_segment().unwrap();
        assert_eq!(pa_e.sync_second_copy(&remote_e).unwrap(), 1);

        // Crash right after verified_remote manifest commit, before eviction.
        drop(pa_e);
    }
    disk_e.crash();
    {
        let mut pa_e = PartitionArchive::open(
            disk_e.dir("arch"),
            ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
        )
        .unwrap();
        assert!(pa_e.archive().manifest().segments[0].local);
        assert!(pa_e.archive().manifest().segments[0].verified_remote);

        // Now fail `dir.remove` AFTER the manifest durably clears `FLAG_LOCAL`.
        disk_e.set_faults(Faults {
            latency: (0, 0),
            remove_fail: (1, 1),
            ..Faults::default()
        });
        assert!(pa_e.evict_oldest_verified().is_err());
        assert!(pa_e.is_stopped());
    }
    disk_e.crash();
    disk_e.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    // Reopen cleans up the unreferenced local `.zra`, while the segment stays
    // durably verified in SecondCopy and the archive stays whole.
    let dir_e = disk_e.dir("arch");
    let pa_e_reopened = PartitionArchive::open(
        dir_e.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    assert!(!pa_e_reopened.archive().manifest().segments[0].local);
    assert!(pa_e_reopened.archive().manifest().segments[0].verified_remote);
    assert!(pa_e_reopened.is_whole());
    assert!(
        !dir_e.list().unwrap().contains(&seg_name),
        "reopen must sweep unreferenced local segment after interrupted eviction"
    );
    assert!(
        pa_e_reopened
            .archive()
            .verify_archive(Some(&remote_e))
            .is_ok()
    );
    let restored = pa_e_reopened
        .archive()
        .restore_records(Lsn::ZERO, Some(&remote_e))
        .unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].payload, p1);
}

#[test]
fn live_vs_restored_partition_state_equality_with_ledger_runtime() {
    let live_log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(SinglePartitionStorage::new(live_log.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    // Drive a mixed workload: deposits, withdrawals, rejected over-withdrawals,
    // memos, and an idempotency-keyed deposit.
    accepted_balance(handle.command("alice", Command::Deposit(500)).wait());
    accepted_balance(handle.command("bob", Command::Deposit(300)).wait());
    accepted_balance(handle.command("carol", Command::Deposit(150)).wait());
    accepted_balance(handle.command("alice", Command::Withdraw(125)).wait());
    // Over-withdrawal is rejected and produces no log record.
    assert!(matches!(
        handle.command("bob", Command::Withdraw(999)).wait(),
        Outcome::Rejected(_)
    ));
    accepted_balance(
        handle
            .command("carol", Command::Memo(b"quarterly-close".to_vec()))
            .wait(),
    );
    let idem_key = IdemKey(42_4242);
    let (_, idem_bal) = accepted_balance(
        handle
            .command_once("dave", idem_key, Command::Deposit(250))
            .wait(),
    );
    assert_eq!(idem_bal, 250);
    // Duplicate idempotent command returns the original balance without double-applying.
    let (_, dup_bal) = accepted_balance(
        handle
            .command_once("dave", idem_key, Command::Deposit(250))
            .wait(),
    );
    assert_eq!(dup_bal, 250);

    let accounts = ["alice", "bob", "carol", "dave"];
    let live_balances: Vec<u64> = accounts
        .iter()
        .map(|&acct| query_answer(handle.query(acct, Query::Balance).wait()))
        .collect();
    let live_total = query_answer(handle.query("alice", Query::Total).wait());
    assert_eq!(live_balances, vec![375, 300, 151, 250]);
    assert_eq!(live_total, 1_076);

    let live_stats = handle.stats(0).wait().unwrap();
    let durable = live_stats.durable;
    assert_eq!(durable, Lsn(live_stats.records));
    runtime.shutdown();

    // Archive every committed record from the live log across multiple closed
    // segments, verify in SecondCopy, and evict the oldest segment locally so
    // restore spans both remote-only and local segments.
    let disk = sim_disk(71);
    let cut = CutPolicy {
        max_segment_bytes: 280,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);
    let mut pa = PartitionArchive::open(
        disk.dir("arch"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    let mut reader = live_log.reader().unwrap();
    let archived = pa.poll_from_log(&mut *reader, durable, 1_024).unwrap();
    assert_eq!(archived as u64, durable.0);
    pa.flush_segment().unwrap();
    assert!(pa.archive().manifest().segments.len() >= 2);

    let remote = MemSecondCopy::new();
    pa.sync_second_copy(&remote).unwrap();
    assert!(pa.evict_oldest_verified().unwrap().is_some());
    assert!(pa.is_whole());
    assert!(pa.archive().verify_archive(Some(&remote)).is_ok());

    // Restore every record from the archive and replay into a brand-new Runtime.
    let restored_records = pa
        .archive()
        .restore_records(Lsn::ZERO, Some(&remote))
        .unwrap();
    assert_eq!(restored_records.len() as u64, durable.0);

    let mut restored_log = MemLog::new();
    for rec in &restored_records {
        let lsn = append_to_mem_log(&mut restored_log, &rec.payload);
        assert_eq!(lsn, rec.position.lsn);
    }

    let restored_runtime = Runtime::builder(Ledger)
        .storage(SinglePartitionStorage::new(restored_log))
        .start()
        .unwrap();
    let restored_handle = restored_runtime.handle();
    let restored_balances: Vec<u64> = accounts
        .iter()
        .map(|&acct| query_answer(restored_handle.query(acct, Query::Balance).wait()))
        .collect();
    let restored_total = query_answer(restored_handle.query("alice", Query::Total).wait());
    assert_eq!(restored_balances, live_balances);
    assert_eq!(restored_total, live_total);

    // Idempotency state was faithfully restored too: re-submitting `idem_key`
    // returns the original balance without double-crediting `dave`.
    let (_, replayed_bal) = accepted_balance(
        restored_handle
            .command_once("dave", idem_key, Command::Deposit(250))
            .wait(),
    );
    assert_eq!(replayed_bal, 250);
    assert_eq!(
        query_answer(restored_handle.query("dave", Query::Balance).wait()),
        250
    );
    restored_runtime.shutdown();
}

#[test]
fn maintain_second_copy_evicts_verified_and_queues_corrupt_local_segment() {
    let probe_payload = encode_record(Timestamp(1_000), 1, 120);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };
    let local_max = one_seg_bytes * 5;
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, local_max);

    // Scenario A: oldest local segment is corrupt before upload; maintaining
    // second copy still uploads subsequent healthy segments, enqueues the
    // corrupt segment for repair, and evicts verified segments to clear 95%
    // primary overload.
    let disk_a = sim_disk(81);
    let dir_a = disk_a.dir("a");
    let mut pa_a = PartitionArchive::open(
        dir_a.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    pa_a.advance_durable_commit(Lsn(5));
    for seq in 1..=5u64 {
        let p = encode_record(Timestamp(1_000 + seq), seq, 120);
        pa_a.append_if_durable(Lsn(seq), Timestamp(1_000 + seq), &p)
            .unwrap();
    }
    assert!(pa_a.should_refuse_overloaded());

    // Corrupt segment 1 locally before any upload.
    flip_file_bit(
        dir_a.as_ref(),
        &segment_file_name(Lsn(1)),
        SEGMENT_HEADER_LEN + 8,
        0x01,
    );

    let remote_a = MemSecondCopy::new();
    let err = pa_a
        .maintain_second_copy(&remote_a)
        .expect_err("corrupt segment 1 must surface DigestMismatch");
    assert!(matches!(err, ArchiveError::DigestMismatch { .. }));
    // Healthy segments 2..=5 uploaded, segment 1 queued for repair, and
    // segments 2 & 3 evicted so local usage dropped from 100% to 60%.
    assert_eq!(pa_a.stats().segments_uploaded, 4);
    assert_eq!(pa_a.stats().segments_evicted, 2);
    assert_eq!(pa_a.pending_repairs(), 1);
    assert_eq!(pa_a.stats().second_copy_errors, 1);
    assert!(matches!(
        pa_a.health(),
        ArchiveFollowerHealth::Stalled { cause, ref reason }
            if cause == ARCHIVE_CAUSE && reason.contains("second copy maintenance failed")
    ));
    assert!(!pa_a.should_refuse_overloaded());
    assert!(!pa_a.is_stopped());

    // Scenario B: segments 1..=3 are already verified remote when a transient
    // remote outage blocks uploading 4..=5; maintain_second_copy still evicts
    // already-verified segments to unwedge the 95% overloaded primary.
    let disk_b = sim_disk(82);
    let mut pa_b = PartitionArchive::open(
        disk_b.dir("b"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    pa_b.advance_durable_commit(Lsn(5));
    for seq in 1..=3u64 {
        let p = encode_record(Timestamp(2_000 + seq), seq, 120);
        pa_b.append_if_durable(Lsn(seq), Timestamp(2_000 + seq), &p)
            .unwrap();
    }
    let faulty = FaultySecondCopy::new();
    assert_eq!(pa_b.sync_second_copy(&faulty).unwrap(), 3);
    for seq in 4..=5u64 {
        let p = encode_record(Timestamp(2_000 + seq), seq, 120);
        pa_b.append_if_durable(Lsn(seq), Timestamp(2_000 + seq), &p)
            .unwrap();
    }
    assert!(pa_b.should_refuse_overloaded());

    faulty.fail_put.store(true, Ordering::Relaxed);
    let err = pa_b
        .maintain_second_copy(&faulty)
        .expect_err("remote put failure must surface");
    assert!(matches!(err, ArchiveError::SecondCopy(_)));
    assert_eq!(pa_b.stats().segments_evicted, 2);
    assert_eq!(pa_b.stats().second_copy_errors, 1);
    assert!(matches!(
        pa_b.health(),
        ArchiveFollowerHealth::Stalled { cause, ref reason }
            if cause == ARCHIVE_CAUSE && reason.contains("second copy maintenance failed")
    ));
    assert!(!pa_b.should_refuse_overloaded());
}

#[test]
fn unrepairable_target_rotates_round_robin_without_starving_later_repairs() {
    let probe_payload = encode_record(Timestamp(1_000), 1, 100);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let d0 = sim_disk(91);
    let d1 = sim_disk(92);
    let dir0 = d0.dir("n0");
    let dir1 = d1.dir("n1");
    let mut node0 = PartitionArchive::open(
        dir0.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    let mut node1 = PartitionArchive::open(
        dir1.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup),
    )
    .unwrap();
    node0.advance_durable_commit(Lsn(3));
    node1.advance_durable_commit(Lsn(3));
    for seq in 1..=3u64 {
        let p = encode_record(Timestamp(3_000 + seq), seq, 100);
        node0
            .append_if_durable(Lsn(seq), Timestamp(3_000 + seq), &p)
            .unwrap();
        node1
            .append_if_durable(Lsn(seq), Timestamp(3_000 + seq), &p)
            .unwrap();
    }

    // Corrupt seg 1 on BOTH nodes (unrepairable) and seg 2 & 3 on node 0 only
    // (repairable from peer 1).
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(1)),
        SEGMENT_HEADER_LEN + 6,
        0x01,
    );
    flip_file_bit(
        dir1.as_ref(),
        &segment_file_name(Lsn(1)),
        SEGMENT_HEADER_LEN + 6,
        0x01,
    );
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(2)),
        SEGMENT_HEADER_LEN + 6,
        0x02,
    );
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(3)),
        SEGMENT_HEADER_LEN + 6,
        0x04,
    );

    let scrub = node0.run_scrub_now::<MemSecondCopy>(10_000, None);
    assert_eq!(scrub.queued_repairs, 3);
    let peers = [1u16];

    // Path 1: seg 1 exhausts peer 1 -> empty second copy cannot heal seg 1 ->
    // rotates seg 1 to the back of the queue so seg 2 is repaired immediately.
    let (peer, req1) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert_eq!(peer, 1);
    let rep1 = node1.handle_peer_request(&req1, peer_ctx(1)).unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&rep1).unwrap(),
        PeerFetchOutcome::PeerMissing { peer: 1, .. }
    ));
    assert!(node0.peers_exhausted(&peers, 0));

    let empty_remote = MemSecondCopy::new();
    assert_eq!(
        node0
            .repair_pending_from_second_copy(&empty_remote)
            .unwrap(),
        0
    );

    let (peer, req2) = node0
        .next_peer_request(&peers, peer_ctx(0))
        .expect("rotation after second-copy miss must advance to seg 2");
    assert_eq!(peer, 1);
    assert!(matches!(
        req2.body,
        Body::ArchiveSegRequest { first_lsn: 2, .. }
    ));
    let rep2 = node1.handle_peer_request(&req2, peer_ctx(1)).unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&rep2).unwrap(),
        PeerFetchOutcome::Installed { peer: 1, .. }
    ));

    // Path 2: seg 3 is next (heals), leaving seg 1; or test reset_peer_retries
    // rotating an active unrepairable target behind a repairable one.
    // Re-corrupt seg 3 after testing direct reset_peer_retries rotation.
    let (_, req3) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert!(matches!(
        req3.body,
        Body::ArchiveSegRequest { first_lsn: 3, .. }
    ));
    // Now force seg 3 to the back after seg 1 becomes active and calls reset_peer_retries.
    let rep3 = node1.handle_peer_request(&req3, peer_ctx(1)).unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&rep3).unwrap(),
        PeerFetchOutcome::Installed { peer: 1, .. }
    ));
    assert_eq!(node0.stats().repairs_from_peer, 2);

    // Corrupt seg 2 again while seg 1 is active and call reset_peer_retries().
    let (_, req_unrep) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert!(matches!(
        req_unrep.body,
        Body::ArchiveSegRequest { first_lsn: 1, .. }
    ));
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(2)),
        SEGMENT_HEADER_LEN + 6,
        0x08,
    );
    let scrub2 = node0.run_scrub_now::<MemSecondCopy>(20_000, None);
    assert_eq!(scrub2.queued_repairs, 1);
    node0.reset_peer_retries();
    let (_, req_after_reset) = node0
        .next_peer_request(&peers, peer_ctx(0))
        .expect("reset_peer_retries must rotate active unrepairable target to back");
    assert!(matches!(
        req_after_reset.body,
        Body::ArchiveSegRequest { first_lsn: 2, .. }
    ));
    let rep_after_reset = node1
        .handle_peer_request(&req_after_reset, peer_ctx(1))
        .unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&rep_after_reset).unwrap(),
        PeerFetchOutcome::Installed { peer: 1, .. }
    ));
}

#[test]
fn stale_absent_and_cross_cluster_replies_are_ignored_without_failing_peer() {
    let probe_payload = encode_record(Timestamp(1_000), 1, 100);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let d0 = sim_disk(101);
    let d1 = sim_disk(102);
    let dir0 = d0.dir("n0");
    let mut node0 = PartitionArchive::open(
        dir0.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    let mut node1 = PartitionArchive::open(
        d1.dir("n1"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup),
    )
    .unwrap();
    node0.advance_durable_commit(Lsn(2));
    node1.advance_durable_commit(Lsn(2));
    for seq in 1..=2u64 {
        let p = encode_record(Timestamp(4_000 + seq), seq, 100);
        node0
            .append_if_durable(Lsn(seq), Timestamp(4_000 + seq), &p)
            .unwrap();
        node1
            .append_if_durable(Lsn(seq), Timestamp(4_000 + seq), &p)
            .unwrap();
    }

    // Corrupt segment 2 on node 0 and start active fetch from peer 1.
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(2)),
        SEGMENT_HEADER_LEN + 6,
        0x01,
    );
    assert_eq!(
        node0
            .run_scrub_now::<MemSecondCopy>(10_000, None)
            .queued_repairs,
        1
    );
    let peers = [1u16];
    let (peer, req) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert_eq!(peer, 1);

    // 1. Cross-cluster reply (`cluster_id != CLUSTER_ID`) must be ignored.
    let cross_cluster_absent = Message::in_epoch(
        CLUSTER_ID + 1,
        PARTITION,
        1,
        1,
        11,
        5,
        Body::ArchiveSegReply {
            first_lsn: 2,
            incarnation: INCARNATION,
            total_len: 0,
            offset: 0,
            digest: [0u8; 32],
            found: false,
            chunk: Bytes::new(),
        },
    );
    assert_eq!(
        node0.handle_peer_reply(&cross_cluster_absent).unwrap(),
        PeerFetchOutcome::Ignored
    );

    // 2. Stale `found = false` for a different segment (`first_lsn = 1`) must be ignored.
    let stale_lsn_absent = Message::in_epoch(
        CLUSTER_ID,
        PARTITION,
        1,
        1,
        11,
        5,
        Body::ArchiveSegReply {
            first_lsn: 1,
            incarnation: INCARNATION,
            total_len: 0,
            offset: 0,
            digest: [0u8; 32],
            found: false,
            chunk: Bytes::new(),
        },
    );
    assert_eq!(
        node0.handle_peer_reply(&stale_lsn_absent).unwrap(),
        PeerFetchOutcome::Ignored
    );

    // 3. Stale `found = false` from a wrong incarnation must be ignored.
    let stale_inc_absent = Message::in_epoch(
        CLUSTER_ID,
        PARTITION,
        1,
        1,
        11,
        5,
        Body::ArchiveSegReply {
            first_lsn: 2,
            incarnation: INCARNATION + 99,
            total_len: 0,
            offset: 0,
            digest: [0u8; 32],
            found: false,
            chunk: Bytes::new(),
        },
    );
    assert_eq!(
        node0.handle_peer_reply(&stale_inc_absent).unwrap(),
        PeerFetchOutcome::Ignored
    );

    // Peer 1 was never falsely marked failed: genuine reply still installs cleanly.
    assert!(!node0.peers_exhausted(&peers, 0));
    let real_reply = node1.handle_peer_request(&req, peer_ctx(1)).unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&real_reply).unwrap(),
        PeerFetchOutcome::Installed { peer: 1, .. }
    ));

    // 4. Stopped archive clears active_fetch and returns ArchiveError::Stopped on handle_peer_reply.
    flip_file_bit(
        dir0.as_ref(),
        &segment_file_name(Lsn(2)),
        SEGMENT_HEADER_LEN + 6,
        0x02,
    );
    node0.run_scrub_now::<MemSecondCopy>(20_000, None);
    let _ = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    d0.set_room(Some(0));
    node0.advance_durable_commit(Lsn(3));
    let p3 = encode_record(Timestamp(4_003), 3, 100);
    assert!(
        node0
            .append_if_durable(Lsn(3), Timestamp(4_003), &p3)
            .expect_err("full disk latches stopped")
            .is_storage_full()
    );
    assert!(
        node0
            .handle_peer_reply(&real_reply)
            .expect_err("stopped archive must fail handle_peer_reply")
            .is_stopped()
    );
    assert_eq!(node0.pending_repairs(), 0);
}

#[test]
fn stopped_archive_below_95_percent_refuses_primary_and_ranks_last_for_leader_pref() {
    let probe_payload = encode_record(Timestamp(1_000), 1, 100);
    let one_seg_bytes = (zr_archive::SEGMENT_OVERHEAD_LEN
        + zr_archive::RECORD_HEADER_LEN
        + probe_payload.len()) as u64;
    let cut = CutPolicy {
        max_segment_bytes: one_seg_bytes,
        max_segment_age_ns: 0,
    };
    // 10x cap so 1 closed segment is only 10% (well below 80%/95%).
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, one_seg_bytes * 10);

    let d_primary = sim_disk(111);
    let d_backup = sim_disk(112);
    let mut primary = PartitionArchive::open(
        d_primary.dir("p"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary),
    )
    .unwrap();
    let mut backup = PartitionArchive::open(
        d_backup.dir("b"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup),
    )
    .unwrap();
    primary.advance_durable_commit(Lsn(2));
    backup.advance_durable_commit(Lsn(2));

    let p1 = encode_record(Timestamp(5_001), 1, 100);
    primary
        .append_if_durable(Lsn(1), Timestamp(5_001), &p1)
        .unwrap();
    backup
        .append_if_durable(Lsn(1), Timestamp(5_001), &p1)
        .unwrap();
    assert_eq!(primary.quota().used_percent_floor(), 10);
    assert!(!primary.should_refuse_overloaded());
    assert!(!primary.is_archive_full_for_leader_pref());
    assert!(!backup.is_archive_full_for_leader_pref());

    // Exhaust disk room while quota usage is only 10%.
    d_primary.set_room(Some(0));
    d_backup.set_room(Some(0));
    let p2 = encode_record(Timestamp(5_002), 2, 100);
    assert!(
        primary
            .append_if_durable(Lsn(2), Timestamp(5_002), &p2)
            .expect_err("primary StorageFull")
            .is_storage_full()
    );
    assert!(
        backup
            .append_if_durable(Lsn(2), Timestamp(5_002), &p2)
            .expect_err("backup StorageFull")
            .is_storage_full()
    );

    // Primary: stopped archive refuses commands with Overloaded("archive") and
    // sets leader-preference full mark without stepping down.
    assert!(primary.is_stopped());
    assert!(primary.is_archive_full_for_leader_pref());
    assert!(primary.should_refuse_overloaded());
    let refusal = primary
        .overloaded_refusal(50)
        .expect("stopped primary must refuse with Overloaded");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(refusal.detail, ARCHIVE_CAUSE);
    assert_eq!(primary.role(), ArchiveRole::Primary);

    // Backup: sets leader-preference full mark without triggering primary refusal.
    assert!(backup.is_stopped());
    assert!(backup.is_archive_full_for_leader_pref());
    assert!(!backup.should_refuse_overloaded());
    assert!(backup.overloaded_refusal(50).is_none());
}

#[test]
fn peer_request_cache_reads_segment_once_and_scrub_queues_remote_damage() {
    let cut = CutPolicy {
        max_segment_bytes: 360,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let d0 = sim_disk(121);
    let d1 = sim_disk(122);
    let mut node0 = PartitionArchive::open(
        d0.dir("n0"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary).with_peer_chunk_bytes(64),
    )
    .unwrap();
    let mut node1 = PartitionArchive::open(
        d1.dir("n1"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup).with_peer_chunk_bytes(64),
    )
    .unwrap();
    node0.advance_durable_commit(Lsn(4));
    node1.advance_durable_commit(Lsn(4));
    for seq in 1..=4u64 {
        let p = encode_record(Timestamp(6_000 + seq), seq, 40);
        node0
            .append_if_durable(Lsn(seq), Timestamp(6_000 + seq), &p)
            .unwrap();
        node1
            .append_if_durable(Lsn(seq), Timestamp(6_000 + seq), &p)
            .unwrap();
    }
    node0.flush_segment().unwrap();
    node1.flush_segment().unwrap();

    // Evict segment 1 on node 0 to SecondCopy, then remove it from SecondCopy
    // so scrub detects `DamageKind::MissingRemote` and queues peer re-hydration.
    let remote = MemSecondCopy::new();
    node0.sync_second_copy(&remote).unwrap();
    let seg0 = node0.archive().manifest().segments[0];
    assert!(node0.evict_oldest_verified().unwrap().is_some());
    assert!(remote.remove(&SecondCopyKey {
        partition: PARTITION,
        first_lsn: seg0.first_lsn,
        digest: seg0.digest,
    }));

    let scrub = node0.run_scrub_now(100_000, Some(&remote));
    assert_eq!(scrub.report.damage.len(), 1);
    assert_eq!(scrub.report.damage[0].kind, DamageKind::MissingRemote);
    assert_eq!(scrub.queued_repairs, 1);

    // Serve chunk 0 from node 1, then inject 100% disk read failures on node 1:
    // remaining chunks succeed strictly from node 1's 1-entry verified cache!
    let peers = [1u16];
    let (_, req0) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
    let rep0 = node1.handle_peer_request(&req0, peer_ctx(1)).unwrap();
    assert!(matches!(
        node0.handle_peer_reply(&rep0).unwrap(),
        PeerFetchOutcome::InProgress { peer: 1, .. }
    ));

    d1.set_faults(Faults {
        latency: (0, 0),
        read_fail: (1, 1),
        ..Faults::default()
    });
    let mut cached_chunks = 0usize;
    loop {
        let (_, req) = node0.next_peer_request(&peers, peer_ctx(0)).unwrap();
        let rep = node1.handle_peer_request(&req, peer_ctx(1)).unwrap();
        match node0.handle_peer_reply(&rep).unwrap() {
            PeerFetchOutcome::InProgress { .. } => cached_chunks += 1,
            PeerFetchOutcome::Installed { peer: 1, meta } => {
                assert_eq!(meta.first_lsn, seg0.first_lsn);
                cached_chunks += 1;
                break;
            }
            other => panic!("expected cached chunk progress/install, got {other:?}"),
        }
    }
    assert!(
        cached_chunks >= 3,
        "expected >= 3 cached chunks under read_fail, got {cached_chunks}"
    );
    assert!(node0.archive().manifest().segments[0].local);
    assert!(
        node0
            .archive()
            .verify_archive::<MemSecondCopy>(None)
            .is_ok()
    );

    // Evicting seg0 on node 1 invalidates the served cache so subsequent
    // requests return `found = false`.
    d1.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let remote1 = MemSecondCopy::new();
    node1.sync_second_copy(&remote1).unwrap();
    assert!(node1.evict_oldest_verified().unwrap().is_some());
    let after_evict = node1.handle_peer_request(&req0, peer_ctx(1)).unwrap();
    assert!(matches!(
        after_evict.body,
        Body::ArchiveSegReply { found: false, .. }
    ));
}

#[test]
fn out_of_range_reconciliation_open_tail_fallback_remote_peer_serving_and_stalled_health() {
    struct CustomRangeReader {
        first_hint: Option<Lsn>,
        min_retained: Lsn,
        records: Vec<(Lsn, Vec<u8>)>,
        corrupt_at: Option<Lsn>,
    }

    impl zr_core::LogReader for CustomRangeReader {
        fn first(&self) -> Option<Lsn> {
            self.first_hint
        }

        fn last(&self) -> Lsn {
            self.records.last().map_or(Lsn::ZERO, |(lsn, _)| *lsn)
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), zr_core::LogError> {
            Ok(())
        }

        fn read(
            &mut self,
            from: Lsn,
            max: usize,
            visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), zr_core::LogError>,
        ) -> Result<Lsn, zr_core::LogError> {
            if from < self.min_retained {
                return Err(zr_core::LogError::OutOfRange(from));
            }
            if let Some(bad) = self.corrupt_at
                && from <= bad
            {
                return Err(zr_core::LogError::Corrupt {
                    lsn: bad,
                    detail: "injected log corruption".into(),
                });
            }
            let mut next = from;
            let mut count = 0usize;
            for (lsn, bytes) in &self.records {
                if *lsn < from {
                    continue;
                }
                if count >= max {
                    break;
                }
                visit(*lsn, bytes)?;
                next = lsn.next();
                count += 1;
            }
            Ok(next)
        }
    }

    // 2 records close a segment; 1 record stays in an open `.part`.
    let sample = encode_record(Timestamp(1_001), 1, 80);
    let two_rec_seg = (zr_archive::SEGMENT_OVERHEAD_LEN
        + 2 * (zr_archive::RECORD_HEADER_LEN + sample.len())) as u64;
    let cut = CutPolicy {
        max_segment_bytes: two_rec_seg,
        max_segment_age_ns: 0,
    };
    let archive_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 64 * 1024);

    let d_src = sim_disk(131);
    let d_bak = sim_disk(132);
    let mut source = PartitionArchive::open(
        d_src.dir("src"),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Primary).with_peer_chunk_bytes(128),
    )
    .unwrap();
    let dir_bak = d_bak.dir("bak");
    let mut backup = PartitionArchive::open(
        dir_bak.clone(),
        ArchiveFollowerConfig::new(archive_cfg, ArchiveRole::Backup).with_peer_chunk_bytes(128),
    )
    .unwrap();

    // Source archives LSNs 1..=5: seg1 = 1..=2 (closed), seg2 = 3..=4 (closed),
    // and LSN 5 sits in an open `.part` on source!
    let mut all_recs = Vec::new();
    source.advance_durable_commit(Lsn(7));
    for seq in 1..=5u64 {
        let p = encode_record(Timestamp(1_000 + seq), seq, 80);
        source
            .append_if_durable(Lsn(seq), Timestamp(1_000 + seq), &p)
            .unwrap();
        all_recs.push((Lsn(seq), p));
    }
    for seq in 6..=7u64 {
        all_recs.push((Lsn(seq), encode_record(Timestamp(1_000 + seq), seq, 80)));
    }
    assert_eq!(source.archive().manifest().segments.len(), 2);
    assert_eq!(source.archive().open_record_count(), 1);

    // Evict seg1 (`1..=2`) from `source` to `remote` so peer backfill must also
    // exercise `handle_peer_request_with_remote` for remote-only segments!
    let remote = MemSecondCopy::new();
    assert_eq!(source.sync_second_copy(&remote).unwrap(), 2);
    assert_eq!(source.evict_oldest_verified().unwrap().unwrap().0, Lsn(1));
    assert!(!source.archive().manifest().segments[0].local);
    assert!(source.archive().manifest().segments[0].verified_remote);

    // Backup stages LSN 1 in an open `.part`, then its log releases 1..=5
    // (`min_retained = LSN 6`) WITH `first() == None` so `poll_from_log` hits `OutOfRange(Lsn(2))`.
    backup.advance_durable_commit(Lsn(1));
    backup
        .append_if_durable(Lsn(1), Timestamp(1_001), &all_recs[0].1)
        .unwrap();
    assert_eq!(backup.archive().open_record_count(), 1);

    let mut reader = CustomRangeReader {
        first_hint: None,
        min_retained: Lsn(6),
        records: all_recs[5..].to_vec(),
        corrupt_at: Some(Lsn(6)),
    };
    // First `poll_from_log` hits `OutOfRange(Lsn(2))` -> reconciles to LSN 3, then
    // next `poll_from_log` with `first_hint = Some(Lsn(6))` coalesces trailing gap `1..=5`
    // and pauses (`Ok(0)`) while `1..=5` has an unknown `end_digest`.
    assert_eq!(backup.poll_from_log(&mut reader, Lsn(7), 16).unwrap(), 0);
    assert_eq!(backup.archive().open_record_count(), 0);
    reader.first_hint = Some(Lsn(6));
    assert_eq!(backup.poll_from_log(&mut reader, Lsn(7), 16).unwrap(), 0);
    assert_eq!(backup.archive().manifest().gaps.len(), 1);
    assert_eq!(
        (
            backup.archive().manifest().gaps[0].first_lsn,
            backup.archive().manifest().gaps[0].last_lsn
        ),
        (Lsn(1), Lsn(5))
    );
    assert!(matches!(
        backup.health(),
        ArchiveFollowerHealth::Stalled { cause, ref reason }
            if cause == ARCHIVE_CAUSE && reason.contains("trailing gap")
    ));

    // Peer 1 (`source`) still has LSN 5 in an open `.part`, so right-edge probe for LSN 5
    // returns `found = false`; `backup` must fall back to probing LSN 1 on peer 1 WITHOUT
    // marking peer 1 failed, fetch remote-only seg1 (`1..=2`) via `handle_peer_request_with_remote`,
    // then fetch seg2 (`3..=4`), leaving `5..=5` pending until peer 1 closes `5..=6`!
    let peers = [1u16];
    let (peer, req_right) = backup.next_peer_request(&peers, peer_ctx(0)).unwrap();
    assert_eq!(peer, 1);
    assert!(matches!(
        req_right.body,
        Body::ArchiveSegRequest { first_lsn: 5, .. }
    ));
    let rep_right = source
        .handle_peer_request_with_remote(&req_right, peer_ctx(1), Some(&remote))
        .unwrap();
    assert!(matches!(
        rep_right.body,
        Body::ArchiveSegReply { found: false, .. }
    ));
    assert!(matches!(
        backup.handle_peer_reply(&rep_right).unwrap(),
        PeerFetchOutcome::PeerMissing { peer: 1, .. }
    ));
    assert!(
        !backup.peers_exhausted(&peers, 0),
        "right-edge miss on open tail must fall back to left-edge probe without exhausting peer"
    );

    // Drive left-to-right transfer of remote-backed seg1 (`1..=2`) and local seg2 (`3..=4`).
    while backup.archive().manifest().segments.len() < 2 {
        let (_, req) = backup.next_peer_request(&peers, peer_ctx(0)).unwrap();
        let rep = source
            .handle_peer_request_with_remote(&req, peer_ctx(1), Some(&remote))
            .unwrap();
        let _ = backup.handle_peer_reply(&rep).unwrap();
    }
    assert_eq!(backup.archive().manifest().segments.len(), 2);
    assert_eq!(backup.archive().manifest().gaps[0].first_lsn, Lsn(5));
    assert_eq!(backup.archive().manifest().gaps[0].last_lsn, Lsn(5));

    // For single-LSN gap `5..=5`, peer 1 still has LSN 5 open -> exhausts peer 1;
    // empty second copy + `reset_peer_retries` surfaces `ArchiveFollowerHealth::Stalled`!
    let (_, req5_miss) = backup.next_peer_request(&peers, peer_ctx(0)).unwrap();
    let rep5_miss = source
        .handle_peer_request_with_remote(&req5_miss, peer_ctx(1), Some(&remote))
        .unwrap();
    assert!(matches!(
        backup.handle_peer_reply(&rep5_miss).unwrap(),
        PeerFetchOutcome::PeerMissing { peer: 1, .. }
    ));
    assert!(backup.peers_exhausted(&peers, 0));
    backup.reset_peer_retries();
    assert!(backup.health().is_stalled());
    assert_eq!(backup.health().cause(), Some(ARCHIVE_CAUSE));
    let entry = backup
        .health_follower_entry()
        .expect("stalled follower entry");
    assert_eq!(entry.0, PARTITION);
    assert_eq!(entry.1, ARCHIVE_CAUSE);
    assert!(
        entry.2.starts_with("stalled:"),
        "unexpected note: {}",
        entry.2
    );

    // Now `source` appends LSN 6 (closing straddling segment `5..=6`) and LSN 7!
    source
        .append_if_durable(Lsn(6), Timestamp(1_006), &all_recs[5].1)
        .unwrap();
    source
        .append_if_durable(Lsn(7), Timestamp(1_007), &all_recs[6].1)
        .unwrap();
    source.flush_segment().unwrap();

    // Next retry installs straddling segment `5..=6`, clearing `repair_stall` and `gaps`!
    while !backup.is_whole() {
        let (_, req) = backup.next_peer_request(&peers, peer_ctx(0)).unwrap();
        let rep = source
            .handle_peer_request_with_remote(&req, peer_ctx(1), Some(&remote))
            .unwrap();
        let _ = backup.handle_peer_reply(&rep).unwrap();
    }
    assert_eq!(backup.health(), ArchiveFollowerHealth::Healthy);
    assert_eq!(backup.archive().expected_next_lsn(), Some(Lsn(7)));

    // Inject a log corruption error on LSN 7 -> `poll_from_log` surfaces `Stalled`,
    // then clearing the corruption and polling LSN 7 restores `Healthy` and `Equal` heads!
    reader.corrupt_at = Some(Lsn(7));
    assert!(backup.poll_from_log(&mut reader, Lsn(7), 16).is_err());
    assert!(backup.health().is_stalled());

    reader.corrupt_at = None;
    assert_eq!(backup.poll_from_log(&mut reader, Lsn(7), 16).unwrap(), 1);
    backup.flush_segment().unwrap();
    assert_eq!(backup.health(), ArchiveFollowerHealth::Healthy);
    assert!(backup.health_follower_entry().is_none());
    assert_eq!(
        compare_heads(&backup.head(), &source.head()),
        HeadComparison::Equal
    );
}

#[test]
fn paged_archive_cursors_and_local_only_periodic_scrub_default() {
    use std::sync::atomic::AtomicUsize;

    struct CountingRemote {
        inner: MemSecondCopy,
        puts: AtomicUsize,
        gets: AtomicUsize,
        exists_calls: AtomicUsize,
    }

    impl CountingRemote {
        fn new() -> Self {
            Self {
                inner: MemSecondCopy::new(),
                puts: AtomicUsize::new(0),
                gets: AtomicUsize::new(0),
                exists_calls: AtomicUsize::new(0),
            }
        }
    }

    impl SecondCopy for CountingRemote {
        fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.put(key, bytes)
        }

        fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            self.inner.get(key)
        }

        fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
            self.exists_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.exists(key)
        }

        fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
            self.inner.list(partition)
        }

        fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
            self.inner.put_manifest(partition, bytes)
        }

        fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
            self.inner.get_manifest(partition)
        }
    }

    let disk = sim_disk(902);
    let cut = CutPolicy {
        max_segment_bytes: 170,
        max_segment_age_ns: 0,
    };
    let arch_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 10 << 20);
    let fcfg = ArchiveFollowerConfig::new(arch_cfg, ArchiveRole::Primary);
    assert!(
        !fcfg.scrub_remote,
        "periodic remote scrub must default to false"
    );
    assert!(fcfg.clone().with_scrub_remote(true).scrub_remote);

    let mut source =
        PartitionArchive::open(disk.dir("paged-src"), fcfg.clone()).expect("open source archive");
    let mut follower =
        PartitionArchive::open(disk.dir("paged-flw"), fcfg.clone()).expect("open follower archive");

    // Append 160 1-record segments so two 64-segment batches spill into `mpage-*.zrm`
    // (128 sealed segments + 32 active inline segments).
    let total = 160u64;
    source.advance_durable_commit(Lsn(total));
    follower.advance_durable_commit(Lsn(total));
    for lsn in 1..=total {
        let payload = encode_record(Timestamp(2_000 + lsn), lsn, 8);
        assert!(
            source
                .append_if_durable(Lsn(lsn), Timestamp(2_000 + lsn), &payload)
                .unwrap()
        );
        assert!(
            follower
                .append_if_durable(Lsn(lsn), Timestamp(2_000 + lsn), &payload)
                .unwrap()
        );
    }
    assert_eq!(follower.archive().sealed_pages().len(), 1);
    assert_eq!(follower.archive().manifest().sealed.segment_count, 128);

    let remote = CountingRemote::new();
    assert_eq!(follower.sync_second_copy(&remote).unwrap(), total as usize);
    assert_eq!(remote.puts.load(Ordering::Relaxed), total as usize);

    // Steady-state `sync_second_copy` must short-circuit via `unverified_cursor` with zero remote calls.
    let puts_before = remote.puts.load(Ordering::Relaxed);
    let gets_before = remote.gets.load(Ordering::Relaxed);
    let exists_before = remote.exists_calls.load(Ordering::Relaxed);
    assert_eq!(follower.sync_second_copy(&remote).unwrap(), 0);
    assert_eq!(remote.puts.load(Ordering::Relaxed), puts_before);
    assert_eq!(remote.gets.load(Ordering::Relaxed), gets_before);
    assert_eq!(remote.exists_calls.load(Ordering::Relaxed), exists_before);

    // Evict the oldest 100 segments from the sealed page via `evict_oldest_verified`.
    for expected_lsn in 1..=100u64 {
        let expected_bytes = follower
            .archive()
            .find_segment_meta(Lsn(expected_lsn))
            .unwrap()
            .byte_len;
        assert_eq!(
            follower.evict_oldest_verified().unwrap(),
            Some((Lsn(expected_lsn), expected_bytes))
        );
    }

    // Corrupt still-local segment 110 (inside the sealed page `1..=128`) and run the periodic
    // scrub with `scrub_remote == false` (passing `None` for remote, matching `run_archive_worker`).
    flip_file_bit(
        disk.dir("paged-flw").as_ref(),
        &segment_file_name(Lsn(110)),
        SEGMENT_HEADER_LEN + 24,
        0x40,
    );
    let gets_pre_periodic = remote.gets.load(Ordering::Relaxed);
    let interval_ns = u64::try_from(DEFAULT_ARCHIVE_SCRUB_INTERVAL.as_nanos()).unwrap();
    let periodic_remote: Option<&CountingRemote> = if follower.config().scrub_remote {
        Some(&remote)
    } else {
        None
    };
    assert!(follower.maybe_scrub(0, periodic_remote).is_none());
    let outcome = follower
        .maybe_scrub(interval_ns, periodic_remote)
        .expect("periodic scrub due");
    assert_eq!(
        remote.gets.load(Ordering::Relaxed),
        gets_pre_periodic,
        "local-only periodic scrub must not download evicted remote objects"
    );
    assert_eq!(outcome.report.remote_only_unchecked, 100);
    assert!(
        outcome
            .report
            .damage
            .iter()
            .any(|d| d.first_lsn == Lsn(110) && d.kind == DamageKind::DigestMismatch)
    );
    assert!(follower.has_pending_repairs());

    // Repair segment 110 from `source`: `install_repaired_segment` restores the verified local
    // `.zra` file while preserving `verified_remote = true` on the sealed-page entry.
    let peers = [1u16];
    while follower.has_pending_repairs() {
        let (_, req) = follower.next_peer_request(&peers, peer_ctx(0)).unwrap();
        let rep = source.handle_peer_request(&req, peer_ctx(1)).unwrap();
        let _ = follower.handle_peer_reply(&rep).unwrap();
    }
    let meta110 = follower.archive().find_segment_meta(Lsn(110)).unwrap();
    assert!(meta110.local && meta110.verified_remote);
    assert_eq!(follower.sync_second_copy(&remote).unwrap(), 0);

    // Explicit `run_scrub_now(..., Some(&remote))` still downloads and verifies remote-only objects.
    let gets_pre_manual = remote.gets.load(Ordering::Relaxed);
    let full_outcome = follower.run_scrub_now(2 * interval_ns, Some(&remote));
    assert!(
        full_outcome.report.is_ok(),
        "{:?}",
        full_outcome.report.damage
    );
    assert_eq!(full_outcome.report.remote_only_unchecked, 0);
    assert_eq!(
        remote.gets.load(Ordering::Relaxed) - gets_pre_manual,
        100,
        "explicit remote scrub must verify all 100 evicted remote segments"
    );

    // Also verify `unverified_cursor` rewinds when a lower-LSN gap repairs after higher segments
    // have already been uploaded (`unverified_cursor == 11` -> repaired `1..=2` -> rewinds to `1`).
    let mut gapped =
        PartitionArchive::open(disk.dir("gapped-flw"), fcfg).expect("open gapped archive");
    let seg2_digest = source.archive().find_segment_meta(Lsn(2)).unwrap().digest;
    gapped
        .record_installed_gap(Lsn(1), Lsn(2), Some(seg2_digest))
        .unwrap();
    gapped.advance_durable_commit(Lsn(10));
    for lsn in 3..=10u64 {
        let payload = encode_record(Timestamp(2_000 + lsn), lsn, 8);
        assert!(
            gapped
                .append_if_durable(Lsn(lsn), Timestamp(2_000 + lsn), &payload)
                .unwrap()
        );
    }
    let gapped_remote = CountingRemote::new();
    assert_eq!(gapped.sync_second_copy(&gapped_remote).unwrap(), 8);
    assert_eq!(gapped.sync_second_copy(&gapped_remote).unwrap(), 0);
    while gapped.has_pending_repairs() {
        let (_, req) = gapped.next_peer_request(&peers, peer_ctx(0)).unwrap();
        let rep = source.handle_peer_request(&req, peer_ctx(1)).unwrap();
        let _ = gapped.handle_peer_reply(&rep).unwrap();
    }
    assert_eq!(gapped.sync_second_copy(&gapped_remote).unwrap(), 2);
}

#[test]
fn runtime_health_surfaces_trailing_unknown_gap_and_second_copy_put_errors() {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::Instant;
    use zero_rs_runtime::{GroupConfig, Inbound, PeerLinks, ReplicaConfig};
    use zr_core::RoutingSeed;

    const MS: u64 = 1_000_000;
    const PATIENCE: Duration = Duration::from_secs(15);
    const SEED: RoutingSeed = RoutingSeed::from_bytes([0x31; 16]);

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    enum Node {
        Waiting(VecDeque<(u16, Bytes)>),
        Running(Arc<dyn Inbound>),
        Stopped,
    }

    struct ArchiveNet {
        nodes: Mutex<Vec<Node>>,
        drop_archive: AtomicBool,
    }

    impl ArchiveNet {
        fn new(n: usize) -> Arc<Self> {
            Arc::new(Self {
                nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
                drop_archive: AtomicBool::new(false),
            })
        }

        fn reset_node(&self, node: usize) {
            lock(&self.nodes)[node] = Node::Waiting(VecDeque::new());
        }

        fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
            Arc::new(ArchiveNetLinks {
                me,
                net: Arc::clone(self),
            })
        }
    }

    struct ArchiveNetLinks {
        me: u16,
        net: Arc<ArchiveNet>,
    }

    impl PeerLinks for ArchiveNetLinks {
        fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
            let waiting = {
                let mut nodes = lock(&self.net.nodes);
                let node = &mut nodes[usize::from(self.me)];
                let Node::Waiting(waiting) =
                    std::mem::replace(node, Node::Running(inbound.clone()))
                else {
                    return Err(io::Error::other("started twice"));
                };
                waiting
            };
            for (v, msg) in waiting {
                inbound.deliver(v, msg);
            }
            Ok(())
        }

        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }

        fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
            if self.net.drop_archive.load(Ordering::Acquire)
                && matches!(
                    message.first().copied(),
                    Some(Body::ARCHIVE_SEG_REQUEST_TAG | Body::ARCHIVE_SEG_REPLY_TAG)
                )
            {
                return false;
            }
            let inbound = {
                let mut nodes = lock(&self.net.nodes);
                match nodes.get_mut(usize::from(to)) {
                    Some(Node::Running(inbound)) => inbound.clone(),
                    Some(Node::Waiting(waiting)) if waiting.len() < 4096 => {
                        waiting.push_back((version, message));
                        return true;
                    }
                    _ => return false,
                }
            };
            inbound.deliver(version, message);
            true
        }

        fn version(&self, _node: u16) -> u16 {
            zr_cluster::Versions::RELEASED.highest()
        }

        fn stop(&self) {
            lock(&self.net.nodes)[usize::from(self.me)] = Node::Stopped;
        }
    }

    fn tune(c: &mut ReplicaConfig) {
        c.heartbeat = 25 * MS;
        c.election_timeout = 1_500 * MS;
        c.request_timeout = 15 * MS;
    }

    fn send_command(nodes: &[Runtime<Ledger>], key: &str) {
        let deadline = Instant::now() + PATIENCE;
        let mut at = 0usize;
        loop {
            assert!(Instant::now() < deadline, "timed out committing {key}");
            match nodes[at].handle().command(key, Command::Deposit(1)).wait() {
                Outcome::Accepted { .. } => return,
                Outcome::Refused(r) if r.code == RefusalCode::NotLeader => {
                    at = r.leader.map_or((at + 1) % nodes.len(), usize::from);
                }
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown
                    ) =>
                {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
                other => panic!("unexpected outcome for {key}: {other:?}"),
            }
        }
    }

    let cut = CutPolicy {
        max_segment_bytes: 120,
        max_segment_age_ns: 0,
    };
    let arch_cfg = ArchiveConfig::new(PARTITION, 0, cut, 10 << 20);
    let fcfg = ArchiveFollowerConfig::new(arch_cfg, ArchiveRole::Backup);

    // 1. Failing SecondCopy rejects every put -> Stalled("archive", ...), then recovers cleanly.
    let sc_disk = sim_disk(3010);
    let sc_dir = sc_disk.dir("arch");
    let remote = Arc::new(FaultySecondCopy::new());
    remote.fail_put.store(true, Ordering::Release);
    let sc_group = GroupConfig::new(3010, 0, 1, SEED)
        .with_archive_dirs(fcfg.clone(), {
            let d = sc_dir.clone();
            move |_| Ok(d.clone() as Arc<dyn Dir>)
        })
        .with_archive_second_copy(Arc::clone(&remote) as Arc<dyn SecondCopy>);
    let mut sc_group = sc_group;
    sc_group.new_group = true;
    sc_group.tune = tune;
    let sc_net = ArchiveNet::new(1);
    let sc_rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(zero_rs_runtime::DirStorage::new(sc_disk.dir("node")))
        .group(sc_group, sc_net.links(0))
        .start()
        .unwrap();

    for i in 0..8 {
        send_command(std::slice::from_ref(&sc_rt), &format!("sc-{i}"));
    }
    wait_until("failing second copy to surface Stalled health", || {
        let ah = sc_rt.archive_health(0);
        let h = sc_rt.health();
        matches!(
            ah,
            Some(ArchiveFollowerHealth::Stalled { cause, ref reason })
                if cause == ARCHIVE_CAUSE && reason.contains("injected put failure")
        ) && h.followers.iter().any(|(p, c, msg)| {
            *p == 0 && c == ARCHIVE_CAUSE && msg.contains("injected put failure")
        })
    });
    assert!(sc_rt.archive_stats(0).unwrap().second_copy_errors >= 1);

    remote.fail_put.store(false, Ordering::Release);
    wait_until("recovered second copy to return to Healthy", || {
        sc_rt.archive_health(0) == Some(ArchiveFollowerHealth::Healthy)
            && sc_rt.health().followers.is_empty()
    });
    sc_rt.shutdown();

    // 2. Trailing unknown-digest gap while new commits arrive -> Stalled("archive", ...),
    //    then returns to Healthy once peer repair fills the gap.
    let net = ArchiveNet::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|i| sim_disk(3011 + i)).collect();
    let arch_dirs: Vec<Arc<dyn Dir>> = (0..3).map(|i| disks[i].dir("arch")).collect();
    let start_node = |me: usize, new_group: bool, adir: Arc<dyn Dir>| {
        let mut g = GroupConfig::new(3011, me as u16, 3, SEED).with_archive_dirs(fcfg.clone(), {
            let d = adir.clone();
            move |_| Ok(d.clone())
        });
        g.new_group = new_group;
        g.tune = tune;
        Runtime::builder(Ledger)
            .partitions(1)
            .storage(zero_rs_runtime::DirStorage::new(disks[me].dir("node")))
            .group(g, net.links(me as u16))
            .start()
            .unwrap()
    };

    let mut nodes: Vec<Runtime<Ledger>> = (0..3)
        .map(|i| start_node(i, true, arch_dirs[i].clone()))
        .collect();
    for i in 0..8 {
        send_command(&nodes, &format!("gap-seed-{i}"));
    }
    wait_until("all nodes to close at least one archive segment", || {
        nodes
            .iter()
            .all(|rt| rt.archive_stats(0).is_some_and(|s| s.segments_closed >= 1))
    });
    let closed_lsn = nodes[1]
        .archive_log_floor(0)
        .expect("peer 1 has a closed segment");

    // Shut down node 0 and replace its archive directory with a trailing unknown-digest gap
    // covering `1..=closed_lsn`, while dropping archive peer messages so repair cannot finish yet.
    let node0 = nodes.remove(0);
    node0.shutdown();
    net.drop_archive.store(true, Ordering::Release);
    net.reset_node(0);

    let gapped_dir: Arc<dyn Dir> = disks[0].dir("arch-gap");
    {
        let mut pa = PartitionArchive::open(gapped_dir.clone(), fcfg.clone()).unwrap();
        pa.record_installed_gap(Lsn(1), closed_lsn, None).unwrap();
    }
    let node0 = start_node(0, false, gapped_dir);
    nodes.insert(0, node0);

    // Commit more records so durable_commit advances past `closed_lsn`.
    for i in 0..4 {
        send_command(&nodes, &format!("gap-more-{i}"));
    }
    wait_until(
        "trailing unknown-digest gap to surface Stalled health",
        || {
            let ah = nodes[0].archive_health(0);
            let h = nodes[0].health();
            matches!(
                ah,
                Some(ArchiveFollowerHealth::Stalled { cause, ref reason })
                    if cause == ARCHIVE_CAUSE && reason.contains("trailing gap")
            ) && h
                .followers
                .iter()
                .any(|(p, c, msg)| *p == 0 && c == ARCHIVE_CAUSE && msg.contains("trailing gap"))
        },
    );
    assert!(nodes[0].archive_stats(0).unwrap().commit_lag > 0);

    net.drop_archive.store(false, Ordering::Release);
    wait_until(
        "peer repair to clear trailing unknown-digest gap stall",
        || {
            nodes[0].archive_health(0) == Some(ArchiveFollowerHealth::Healthy)
                && nodes[0].health().followers.is_empty()
        },
    );

    for rt in nodes {
        rt.shutdown();
    }
}

#[test]
fn alternating_two_requesters_read_each_served_segment_once() {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use zr_io::{File, Pending};

    struct CountingArchiveDir {
        inner: Arc<dyn Dir>,
        zra_opens: Arc<AtomicUsize>,
    }

    impl Dir for CountingArchiveDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            if name.ends_with(".zra") {
                self.zra_opens.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.open(name)
        }
        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }
        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(Arc::new(CountingArchiveDir {
                inner: self.inner.subdir(name)?,
                zra_opens: Arc::clone(&self.zra_opens),
            }))
        }
        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            Ok(self.inner.open_subdir(name)?.map(|inner| {
                Arc::new(CountingArchiveDir {
                    inner,
                    zra_opens: Arc::clone(&self.zra_opens),
                }) as Arc<dyn Dir>
            }))
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            self.inner.begin_prepare(name, len)
        }
        fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
            self.inner.lock(name)
        }
        fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    let disk = sim_disk(4590);
    let zra_opens = Arc::new(AtomicUsize::new(0));
    let server_dir: Arc<dyn Dir> = Arc::new(CountingArchiveDir {
        inner: disk.dir("srv"),
        zra_opens: Arc::clone(&zra_opens),
    });

    let cut = CutPolicy {
        max_segment_bytes: 2_200,
        max_segment_age_ns: 0,
    };
    let arch_cfg = ArchiveConfig::new(PARTITION, INCARNATION, cut, 10 << 20);
    let fcfg =
        ArchiveFollowerConfig::new(arch_cfg, ArchiveRole::Primary).with_peer_chunk_bytes(512);
    let mut server = PartitionArchive::open(server_dir, fcfg.clone()).expect("open server");

    let mut lsn = 1u64;
    let mut payloads = Vec::new();
    while server.archive().manifest().segments.len() < 2 {
        server.advance_durable_commit(Lsn(lsn));
        let payload = encode_record(Timestamp(1_000 + lsn), lsn, 600);
        assert!(
            server
                .append_if_durable(Lsn(lsn), Timestamp(1_000 + lsn), &payload)
                .unwrap()
        );
        payloads.push((lsn, Timestamp(1_000 + lsn), payload));
        lsn += 1;
    }
    let seg0 = server.archive().manifest().segments[0];
    let seg1 = server.archive().manifest().segments[1];
    assert!(seg0.byte_len >= 2_048, "seg0 byte_len={}", seg0.byte_len);
    assert!(seg1.byte_len >= 2_048, "seg1 byte_len={}", seg1.byte_len);

    let mut req_a = PartitionArchive::open(disk.dir("req-a"), fcfg.clone()).expect("open req_a");
    let mut req_b = PartitionArchive::open(disk.dir("req-b"), fcfg).expect("open req_b");
    req_a
        .record_installed_gap(seg0.first_lsn, seg0.last_lsn, Some(seg0.digest))
        .unwrap();
    // Seed req_b with seg0 so seg1 is immediately next at req_b's repair queue head.
    req_b.advance_durable_commit(seg0.last_lsn);
    for (rec_lsn, ts, payload) in &payloads {
        if *rec_lsn <= seg0.last_lsn.0 {
            assert!(
                req_b
                    .append_if_durable(Lsn(*rec_lsn), *ts, payload)
                    .unwrap()
            );
        }
    }
    req_b
        .record_installed_gap(seg1.first_lsn, seg1.last_lsn, Some(seg1.digest))
        .unwrap();

    zra_opens.store(0, Ordering::SeqCst);
    let peers = [1u16];
    let mut done_a = false;
    let mut done_b = false;
    let mut total_chunks = 0usize;
    while !done_a || !done_b {
        if !done_a {
            let (_, req) = req_a.next_peer_request(&peers, peer_ctx(0)).unwrap();
            let rep = server.handle_peer_request(&req, peer_ctx(1)).unwrap();
            total_chunks += 1;
            if matches!(
                req_a.handle_peer_reply(&rep).unwrap(),
                PeerFetchOutcome::Installed { .. }
            ) {
                done_a = true;
            }
        }
        if !done_b {
            let (_, req) = req_b.next_peer_request(&peers, peer_ctx(2)).unwrap();
            let rep = server.handle_peer_request(&req, peer_ctx(1)).unwrap();
            total_chunks += 1;
            if matches!(
                req_b.handle_peer_reply(&rep).unwrap(),
                PeerFetchOutcome::Installed { .. }
            ) {
                done_b = true;
            }
        }
    }
    assert!(
        total_chunks >= 8,
        "expected >= 8 alternating chunk requests, got {total_chunks}"
    );
    assert_eq!(
        zra_opens.load(Ordering::SeqCst),
        2,
        "expected exactly 1 .zra open per segment across {total_chunks} alternating requests"
    );
}

#[test]
fn oversized_second_copy_is_rejected_by_peer_serve_and_repair() {
    use std::sync::atomic::AtomicU64;

    struct OversizedSecondCopy {
        inner: MemSecondCopy,
        max_seen: AtomicU64,
        reject_with_oversized: bool,
    }

    impl SecondCopy for OversizedSecondCopy {
        fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
            self.inner.put(key, bytes)
        }
        fn get(&self, _key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
            panic!("runtime must call get_bounded, not unbounded get");
        }
        fn get_bounded(
            &self,
            key: &SecondCopyKey,
            max_bytes: u64,
        ) -> Result<Vec<u8>, ArchiveError> {
            self.max_seen.store(max_bytes, Ordering::SeqCst);
            if self.reject_with_oversized {
                return Err(ArchiveError::Corrupt(format!(
                    "simulated oversized object {} > {max_bytes}",
                    key.object_name()
                )));
            }
            self.inner.get_bounded(key, max_bytes)
        }
        fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
            self.inner.exists(key)
        }
        fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
            self.inner.list(partition)
        }
    }

    let mut log = MemLog::new();
    for seq in 1..=6u64 {
        append_to_mem_log(&mut log, &encode_record(Timestamp(seq * 10), seq, 32));
    }
    let disk = sim_disk(4721);
    let arch_cfg = ArchiveConfig::new(
        PARTITION,
        INCARNATION,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut fcfg = ArchiveFollowerConfig::new(arch_cfg, ArchiveRole::Backup);
    fcfg.max_repair_segment_bytes = 512;
    let mut pa = PartitionArchive::open(disk.dir("p0"), fcfg.clone()).unwrap();
    let mut reader = log.reader().unwrap();
    pa.poll_from_log(&mut *reader, Lsn(6), 1_024).unwrap();
    pa.flush_segment().unwrap();
    let meta = pa.archive().manifest().segments[0];

    let inner = MemSecondCopy::new();
    let key = SecondCopyKey {
        partition: PARTITION,
        first_lsn: meta.first_lsn,
        digest: meta.digest,
    };
    pa.sync_second_copy(&inner).unwrap();
    assert!(pa.evict_oldest_verified().unwrap().is_some());

    let oversize = OversizedSecondCopy {
        inner,
        max_seen: AtomicU64::new(0),
        reject_with_oversized: true,
    };

    // 1. Peer fetch fallback must use exact meta.byte_len and return absent on oversized object.
    let req = Message::in_epoch(
        CLUSTER_ID,
        PARTITION,
        2,
        1,
        12,
        5,
        zr_cluster::Body::ArchiveSegRequest {
            first_lsn: meta.first_lsn.0,
            incarnation: INCARNATION,
            offset: 0,
            max_bytes: 64,
            digest: meta.digest,
        },
    );
    let reply = pa
        .handle_peer_request_with_remote(&req, peer_ctx(1), Some(&oversize))
        .expect("peer reply");
    assert_eq!(oversize.max_seen.load(Ordering::SeqCst), meta.byte_len);
    assert!(matches!(
        reply.body,
        zr_cluster::Body::ArchiveSegReply { found: false, .. }
    ));

    // 2. Repair for a known non-gap segment passes exact meta.byte_len.
    let ng_disk = sim_disk(4722);
    let ng_dir = ng_disk.dir("ng0");
    let mut non_gap_pa = PartitionArchive::open(ng_dir.clone(), fcfg.clone()).unwrap();
    let mut reader2 = log.reader().unwrap();
    non_gap_pa
        .poll_from_log(&mut *reader2, Lsn(6), 1_024)
        .unwrap();
    non_gap_pa.flush_segment().unwrap();
    flip_file_bit(
        ng_dir.as_ref(),
        &segment_file_name(Lsn(1)),
        SEGMENT_HEADER_LEN + 12,
        0x04,
    );
    let _ = non_gap_pa.run_scrub_now::<OversizedSecondCopy>(100, None);
    oversize.max_seen.store(0, Ordering::SeqCst);
    let repaired_ng = non_gap_pa
        .repair_pending_from_second_copy(&oversize)
        .unwrap();
    assert_eq!(repaired_ng, 0);
    assert_eq!(oversize.max_seen.load(Ordering::SeqCst), meta.byte_len);

    // 3. Repair for a gap target passes config.max_repair_segment_bytes.
    let r_disk = sim_disk(4723);
    let repair_dir = r_disk.dir("r0");
    let mut repair_pa = PartitionArchive::open(repair_dir.clone(), fcfg.clone()).unwrap();
    repair_pa
        .record_installed_gap(Lsn(1), meta.last_lsn, Some(meta.digest))
        .unwrap();
    drop(repair_pa);
    let mut repair_pa = PartitionArchive::open(repair_dir, fcfg.clone()).unwrap();
    oversize.max_seen.store(0, Ordering::SeqCst);
    let repaired = repair_pa
        .repair_pending_from_second_copy(&oversize)
        .unwrap();
    assert_eq!(repaired, 0);
    assert_eq!(
        oversize.max_seen.load(Ordering::SeqCst),
        fcfg.max_repair_segment_bytes
    );
    assert!(oversize.exists(&key).unwrap());
}
