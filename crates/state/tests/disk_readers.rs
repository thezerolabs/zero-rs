//! Integration tests for disk-backed reader snapshots, device-wide view pool
//! retention and fair-share eviction, hard-linked exports under per-partition
//! `export_bytes` budgets, and index-only `splits` and `estimate`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ops::Bound;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use zero_rs_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zero_rs_state::format::{FileId, Parity, Settings};
use zero_rs_state::levels::LevelSlot;
use zero_rs_state::merge::{default_merge_write_rate, default_view_pool_bytes};
use zero_rs_state::reader::{
    DEFAULT_EXPORT_HOLD, DEFAULT_SCAN_HOLD, DEFAULT_VIEW_HOLD, DiskSnapshot, EXPORT_SUBDIR,
    Estimate, ExpiredReason, ExportAwareDir, Page, ReadError, ReaderSettings, Readers, Snapshot,
    View, ViewPool, cleanup_export_dir, default_export_bytes,
};

use zr_core::{KeyRange, Lsn, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Clock, Dir, SimClock, SimDisk};

const MB: u64 = 1_000_000;
const GB: u64 = 1_000_000_000;
const SEC_NS: u64 = 1_000_000_000;

/// Byte-accurate simulated snapshot backed by real tiny placeholder `.run` files
/// on `SimDisk`, exercising real `Dir::link_into`, `Dir::remove`, and
/// `ExportAwareDir` reads at multi-tens-of-GB scale without allocating gigabytes
/// of RAM in unit tests.
struct SimRunSnapshot {
    position: Lsn,
    files: Vec<(FileId, u64)>,
    view_dir: Arc<ExportAwareDir>,
    tag: Vec<u8>,
}

impl SimRunSnapshot {
    fn shared(
        position: Lsn,
        files: Vec<(FileId, u64)>,
        view_dir: Arc<ExportAwareDir>,
        tag: impl Into<Vec<u8>>,
    ) -> Arc<dyn Snapshot> {
        Arc::new(SimRunSnapshot {
            position,
            files,
            view_dir,
            tag: tag.into(),
        })
    }
}

impl Snapshot for SimRunSnapshot {
    fn position(&self) -> Lsn {
        self.position
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn run_files(&self) -> &[(FileId, u64)] {
        &self.files
    }

    fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        // Verify every referenced file is still readable via `ExportAwareDir`
        // (either from the partition root or from `exports/` after unlink).
        for &(id, _) in &self.files {
            let name = id.file_name();
            let file = self
                .view_dir
                .open(&name)
                .map_err(|err| ReadError::Failed(format!("open {name}: {err}")))?;
            let mut probe = [0u8; 4];
            let n = file
                .read_at(0, &mut probe)
                .map_err(|err| ReadError::Failed(format!("read {name}: {err}")))?;
            if n == 0 {
                return Err(ReadError::Failed(format!("empty file {name}")));
            }
        }
        out.clear();
        out.extend_from_slice(&self.tag);
        Ok(true)
    }

    fn count(&self, _table: TableId, _key: &[u8], values: &mut [i128]) -> Result<bool, ReadError> {
        values.fill(i128::from(self.position.0));
        Ok(true)
    }

    fn scan(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        let mut buf = Vec::new();
        let _ = self.get(TableId(1), b"k", &mut buf)?;
        let _ = page.push(b"k", &buf);
        Ok(true)
    }

    fn splits(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        out.clear();
        Ok(())
    }

    fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        Ok(Estimate {
            rows: self.files.len() as u64,
            bytes: self.files.iter().map(|(_, len)| *len).sum(),
        })
    }
}

fn create_placeholder(dir: &dyn Dir, id: FileId) {
    let name = id.file_name();
    let mut f = dir.create(&name).expect("create placeholder run");
    f.write_at(0, &id.get().to_le_bytes())
        .expect("write placeholder payload");
    f.sync().expect("sync placeholder run");
}

fn fid(boundary: u64, job: u32, index: u32) -> FileId {
    FileId::new(boundary, job, index).expect("valid FileId")
}

fn reader_settings_defaults() -> ReaderSettings {
    let mut settings = ReaderSettings::default();
    settings.view_hold = DEFAULT_VIEW_HOLD;
    settings.scan_hold = DEFAULT_SCAN_HOLD;
    settings.export_hold = DEFAULT_EXPORT_HOLD;
    settings.view_bytes = u64::MAX;
    settings.view_check = Duration::from_millis(10);
    settings.slots = 128;
    settings
}

fn make_store_config(
    tables: &[TableSpec],
    table_bytes: u64,
    snapshot_every: u64,
    tier_ratio: u8,
    piece_bytes: u64,
) -> DiskStoreConfig {
    let settings = settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio,
            piece_bytes,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(6 * GB),
        cache_account_bytes: 2 << 30,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn drain_all_steps(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().expect("store step") {
        guard += 1;
        assert!(guard < 4_000, "unexpected infinite step loop");
    }
}

type KeyValue = (Vec<u8>, Vec<u8>);

fn scan_all_pages(
    view: &View,
    table: TableId,
    range: KeyRange<'_>,
    max_records: usize,
    max_bytes: usize,
) -> Result<Vec<KeyValue>, ReadError> {
    let mut page = Page::new(max_records, max_bytes);
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let done = view.scan(table, range, after.as_deref(), &mut page)?;
        for (k, v) in page.iter() {
            out.push((k.to_vec(), v.to_vec()));
        }
        if done {
            break;
        }
        after = page.last_key().map(<[u8]>::to_vec);
        assert!(after.is_some(), "incomplete scan returned empty page");
    }
    Ok(out)
}

fn collect_exact(ver: &dyn StateVersion, table: TableId, range: KeyRange<'_>) -> (u64, u64) {
    let mut rows = 0u64;
    let mut bytes = 0u64;
    let done = ver
        .range(table, range, usize::MAX, &mut |k, v| {
            rows += 1;
            bytes += (k.len() + v.len()) as u64;
        })
        .expect("exact range walk");
    assert!(done);
    (rows, bytes)
}

fn assert_within_factor_of_two(label: &str, est: u64, exact: u64) {
    assert!(
        exact > 0,
        "{label}: expected positive exact value for factor-of-two check"
    );
    assert!(
        est * 2 >= exact && est <= exact * 2,
        "{label}: estimate {est} is outside factor of 2 of exact {exact}"
    );
}

fn list_exports(dir: &dyn Dir) -> Vec<String> {
    match dir.open_subdir(EXPORT_SUBDIR).expect("open exports subdir") {
        Some(exp) => exp.list().expect("list exports"),
        None => Vec::new(),
    }
}

#[test]
fn a_fresh_view_lasts_thirty_seconds_at_full_load() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(101, (*clock).clone());
    let dir = disk.dir("p0");
    let device_rate = 6 * GB;
    let write_pace = default_merge_write_rate(device_rate);
    assert_eq!(write_pace, 3 * GB);
    let pool = ViewPool::for_device_rate(device_rate, None);
    assert_eq!(pool.limit_bytes(), default_view_pool_bytes(device_rate));
    assert_eq!(pool.limit_bytes(), 90 * GB);

    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir =
        pool.register_partition(0, dir.clone(), default_export_bytes(600 * GB), &readers);
    let reader = readers.reader();

    // Seed 30 live files of 3 GB each (90 GB total) held by t=0 fresh & checkpoint views.
    let mut initial_files = Vec::new();
    let mut live = BTreeSet::new();
    for i in 0..30u32 {
        let id = fid(1, 0, i);
        create_placeholder(&*dir, id);
        initial_files.push((id, 3 * GB));
        live.insert(id);
    }
    pool.update_live_files(0, live.clone());

    let snap0 = SimRunSnapshot::shared(Lsn(10), initial_files.clone(), view_dir.clone(), b"v0");
    readers.publish(snap0.clone(), clock.now()).ok().unwrap();
    readers.publish_checkpoint(snap0, clock.now()).ok().unwrap();

    let t0 = clock.now();
    let v_fresh = reader.view().expect("open fresh view");
    let v_cp = reader.checkpoint_view(false).expect("open checkpoint view");
    assert_eq!(v_fresh.deadline(), t0 + 30 * SEC_NS);
    assert_eq!(v_cp.deadline(), t0 + 600 * SEC_NS);

    // Every second for 30 s, retire 3 GB (full merge write pace on a 6 GB/s device)
    // and publish a replacement version while keeping overlapping fresh views.
    let mut rolling_views = Vec::new();
    let mut buf = Vec::new();
    for sec in 1..=30u64 {
        let step_ns = if sec < 30 {
            SEC_NS
        } else {
            SEC_NS - 1_000_000 // t = 29.999 s: still inside 30 s window
        };
        clock.advance(step_ns);
        let retired = initial_files[(sec - 1) as usize].0;
        live.remove(&retired);
        let replacement = fid(sec + 1, 1, 0);
        create_placeholder(&*dir, replacement);
        live.insert(replacement);
        pool.update_live_files(0, live.clone());

        let cur_files: Vec<(FileId, u64)> = live.iter().map(|&id| (id, 3 * GB)).collect();
        let snap = SimRunSnapshot::shared(
            Lsn(10 + sec),
            cur_files,
            view_dir.clone(),
            format!("v{sec}").into_bytes(),
        );
        readers.publish(snap, clock.now()).ok().unwrap();
        let rv = reader.view().expect("open rolling fresh view");
        rolling_views.push(rv);

        let outcome = pool.enforce(clock.now());
        assert_eq!(
            outcome.views_made_exports, 0,
            "unexpected export at sec {sec}"
        );
        assert_eq!(
            outcome.views_revoked_for_budget, 0,
            "unexpected budget revoke at sec {sec}"
        );
        assert!(v_fresh.get(TableId(1), b"a", &mut buf).expect("fresh read"));
        assert_eq!(buf, b"v0");
        assert!(v_cp.get(TableId(1), b"a", &mut buf).expect("cp read"));
        assert_eq!(buf, b"v0");
        assert!(!v_fresh.is_exported());
        assert!(!v_cp.is_exported());
    }

    let stats = pool.stats();
    assert_eq!(stats.used_bytes, 90 * GB);
    assert_eq!(stats.peak_used_bytes, 90 * GB);
    assert!(stats.peak_used_bytes <= stats.limit_bytes);
    assert_eq!(stats.views_made_exports, 0);
    assert_eq!(stats.views_revoked_for_budget, 0);

    // Crossing 30 s retires `v_fresh` for time while `v_cp` stays live up to 600 s.
    clock.advance(1_000_000);
    let _ = pool.enforce(clock.now());
    let err = v_fresh.get(TableId(1), b"a", &mut buf).unwrap_err();
    assert!(
        matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Time),
        "expected time expiry at 30 s, got {err:?}"
    );
    assert!(
        v_cp.get(TableId(1), b"a", &mut buf)
            .expect("cp still readable")
    );
    drop(rolling_views);
}

#[test]
fn eight_partitions_hold_thirty_second_views_on_one_device() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(102, (*clock).clone());
    let pool = ViewPool::for_device_rate(6 * GB, None);
    assert_eq!(pool.limit_bytes(), 90 * GB);

    struct Part {
        dir: Arc<dyn Dir>,
        view_dir: Arc<ExportAwareDir>,
        readers: Readers,
        live: BTreeSet<FileId>,
        initial: Vec<(FileId, u64)>,
    }

    let mut parts = Vec::new();
    for p in 0..8u64 {
        let dir = disk.dir(&format!("p{p}"));
        let readers = Readers::new(reader_settings_defaults(), clock.clone());
        let view_dir = pool.register_partition(p, dir.clone(), 40 * GB, &readers);
        let mut live = BTreeSet::new();
        let mut initial = Vec::new();
        // 30 files of 375 MB each per partition = 11.25 GB/partition; 8 * 11.25 GB = 90 GB.
        for i in 0..30u32 {
            let id = fid(1, p as u32, i);
            create_placeholder(&*dir, id);
            live.insert(id);
            initial.push((id, 375 * MB));
        }
        pool.update_live_files(p, live.clone());
        let snap =
            SimRunSnapshot::shared(Lsn(1), initial.clone(), view_dir.clone(), format!("p{p}-0"));
        readers.publish(snap.clone(), clock.now()).ok().unwrap();
        readers.publish_checkpoint(snap, clock.now()).ok().unwrap();
        parts.push(Part {
            dir,
            view_dir,
            readers,
            live,
            initial,
        });
    }

    // Sub-scenario A: all 8 partitions hold fresh + checkpoint views for 30 s at full device pace.
    let fresh_views: Vec<View> = parts
        .iter()
        .map(|p| p.readers.reader().view().expect("fresh"))
        .collect();
    let cp_views: Vec<View> = parts
        .iter()
        .map(|p| p.readers.reader().checkpoint_view(false).expect("cp"))
        .collect();

    let mut buf = Vec::new();
    for sec in 1..=30u64 {
        clock.advance(if sec < 30 { SEC_NS } else { SEC_NS - 1_000 });
        for (p_idx, part) in parts.iter_mut().enumerate() {
            let old = part.initial[(sec - 1) as usize].0;
            part.live.remove(&old);
            let new_id = fid(sec + 1, p_idx as u32, 0);
            create_placeholder(&*part.dir, new_id);
            part.live.insert(new_id);
            pool.update_live_files(p_idx as u64, part.live.clone());
        }
        let outcome = pool.enforce(clock.now());
        assert_eq!(outcome.views_made_exports, 0);
        assert_eq!(outcome.views_revoked_for_budget, 0);
    }
    for (i, (vf, vc)) in fresh_views.iter().zip(&cp_views).enumerate() {
        assert!(vf.get(TableId(1), b"k", &mut buf).expect("fresh read"));
        assert_eq!(buf, format!("p{i}-0").as_bytes());
        assert!(vc.get(TableId(1), b"k", &mut buf).expect("cp read"));
    }
    assert_eq!(pool.stats().used_bytes, 90 * GB);
    assert!(pool.stats().peak_used_bytes <= pool.limit_bytes());

    // Sub-scenario B: partition 0 keeps its checkpoint view past 30 s while
    // partitions 1..8 drop old checkpoint views and hold young views pushing total > 90 GB.
    drop(fresh_views);
    let mut cp_iter = cp_views.into_iter();
    let p0_old_cp = cp_iter.next().unwrap();
    drop(cp_iter);

    clock.advance(5 * SEC_NS + 1_000); // t = 35 s: p0_old_cp age is 35 s (> 30 s view_hold)
    let mut young_views = Vec::new();
    for (p_idx, part) in parts.iter_mut().enumerate().skip(1) {
        let f_id = fid(100, p_idx as u32, 0);
        create_placeholder(&*part.dir, f_id);
        let snap = SimRunSnapshot::shared(
            Lsn(50),
            vec![(f_id, 12 * GB)],
            part.view_dir.clone(),
            format!("young-{p_idx}"),
        );
        part.readers.publish(snap, clock.now()).ok().unwrap();
        let v = part.readers.reader().view().expect("young view");
        young_views.push(v);
        // Retire immediately so 7 * 12 GB = 84 GB + p0's 11.25 GB = 95.25 GB > 90 GB.
        part.live.clear();
        pool.update_live_files(p_idx as u64, part.live.clone());
    }
    let outcome = pool.enforce(clock.now());
    assert_eq!(outcome.views_made_exports, 1);
    assert_eq!(outcome.views_revoked_for_budget, 0);
    assert!(p0_old_cp.is_exported());
    assert!(!list_exports(&*parts[0].dir).is_empty());
    assert!(
        p0_old_cp
            .get(TableId(1), b"k", &mut buf)
            .expect("promoted read")
    );
    for (idx, yv) in young_views.iter().enumerate() {
        assert!(
            !yv.is_exported(),
            "young view {} should stay pooled",
            idx + 1
        );
        assert!(yv.get(TableId(1), b"k", &mut buf).expect("young read"));
    }
    assert_eq!(parts[0].readers.stats().views_made_exports, 1);
    drop(p0_old_cp);
    drop(young_views);
    let _ = pool.enforce(clock.now());
    assert!(list_exports(&*parts[0].dir).is_empty());

    // Sub-scenario C (skewed load): quiet partitions' 5-minute checkpoint views
    // (well within fair share) give way BEFORE hot partition 0's 25 s young view
    // (far past fair share), ordered among old views by signed excess.
    let t_base = clock.now();
    let p1_file = fid(200, 1, 0);
    let p2_file = fid(200, 2, 0);
    create_placeholder(&*parts[1].dir, p1_file);
    create_placeholder(&*parts[2].dir, p2_file);
    parts[1]
        .readers
        .publish_checkpoint(
            SimRunSnapshot::shared(
                Lsn(100),
                vec![(p1_file, 10 * GB)],
                parts[1].view_dir.clone(),
                b"q1",
            ),
            t_base,
        )
        .ok()
        .unwrap();
    parts[2]
        .readers
        .publish_checkpoint(
            SimRunSnapshot::shared(
                Lsn(100),
                vec![(p2_file, 8 * GB)],
                parts[2].view_dir.clone(),
                b"q2",
            ),
            t_base,
        )
        .ok()
        .unwrap();
    let q1_old = parts[1].readers.reader().checkpoint_view(false).unwrap();
    let q2_old = parts[2].readers.reader().checkpoint_view(false).unwrap();
    pool.update_live_files(1, BTreeSet::new());
    pool.update_live_files(2, BTreeSet::new());

    // Advance 275 s, then open hot partition 0's young view (60 GB) + partitions 3..8 (20 GB).
    clock.advance(275 * SEC_NS);
    let hot_file = fid(201, 0, 0);
    create_placeholder(&*parts[0].dir, hot_file);
    parts[0]
        .readers
        .publish(
            SimRunSnapshot::shared(
                Lsn(200),
                vec![(hot_file, 60 * GB)],
                parts[0].view_dir.clone(),
                b"hot",
            ),
            clock.now(),
        )
        .ok()
        .unwrap();
    let hot_young = parts[0].readers.reader().view().unwrap();
    pool.update_live_files(0, BTreeSet::new());

    let mut other_young = Vec::new();
    for (p_idx, part) in parts.iter().enumerate().skip(3) {
        let oid = fid(201, p_idx as u32, 0);
        create_placeholder(&*part.dir, oid);
        part.readers
            .publish(
                SimRunSnapshot::shared(
                    Lsn(200),
                    vec![(oid, 4 * GB)],
                    part.view_dir.clone(),
                    b"oth",
                ),
                clock.now(),
            )
            .ok()
            .unwrap();
        other_young.push(part.readers.reader().view().unwrap());
        pool.update_live_files(p_idx as u64, BTreeSet::new());
    }

    // Advance 25 s: q1 & q2 are 300 s old (5 min), hot_young is 25 s old (< 30 s).
    // Total = 60 + 10 + 8 + 5*4 = 98 GB > 90 GB; fair_share = 90/8 = 11.25 GB.
    // q1 (10 GB, excess -1.25 GB) beats q2 (8 GB, excess -3.25 GB) and hot (young!).
    clock.advance(25 * SEC_NS);
    let outcome = pool.enforce(clock.now());
    assert_eq!(outcome.views_made_exports, 1);
    assert!(
        q1_old.is_exported(),
        "quiet p1 (larger signed excess) must give way first"
    );
    assert!(
        !q2_old.is_exported(),
        "quiet p2 stays pooled once total drops to 88 GB"
    );
    assert!(
        !hot_young.is_exported(),
        "hot 25 s young view must stay un-exported"
    );
    assert!(
        hot_young
            .get(TableId(1), b"k", &mut buf)
            .expect("hot reads on")
    );
    assert!(
        q1_old
            .get(TableId(1), b"k", &mut buf)
            .expect("q1 reads on as export")
    );

    // Sub-scenario D: young-only fair share eviction when export_bytes = 0 revokes.
    drop(q1_old);
    drop(q2_old);
    // Add a second young file on partition 0 (oldest first) so total = 60 + 20 + 20 = 100 GB > 90 GB.
    let hot_file2 = fid(202, 0, 0);
    create_placeholder(&*parts[0].dir, hot_file2);
    clock.advance(SEC_NS);
    parts[0]
        .readers
        .publish(
            SimRunSnapshot::shared(
                Lsn(201),
                vec![(hot_file2, 20 * GB)],
                parts[0].view_dir.clone(),
                b"hot2",
            ),
            clock.now(),
        )
        .ok()
        .unwrap();
    let hot_young_newer = parts[0].readers.reader().view().unwrap();
    pool.set_partition_export_bytes(0, 0);
    let outcome = pool.enforce(clock.now());
    assert_eq!(outcome.views_made_exports, 0);
    assert_eq!(outcome.views_revoked_for_budget, 1);
    let err = hot_young.get(TableId(1), b"k", &mut buf).unwrap_err();
    assert!(matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Budget));
    assert!(hot_young_newer.get(TableId(1), b"k", &mut buf).is_ok());
    assert_eq!(parts[0].readers.stats().views_revoked_for_budget, 1);
    assert_eq!(pool.partition_stats(0).unwrap().views_revoked_for_budget, 1);
    drop(other_young);
}

#[test]
fn provisional_b_with_pace_binding_and_pool_lowers_with_l() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(103, (*clock).clone());
    let dir = disk.dir("prov");

    // Provisional B = 1 GB/s on a faster underlying device: merge write pace binds at 500 MB/s,
    // default view_pool_bytes = 30 s * 500 MB/s = 15 GB (~14.0 GiB).
    let provisional_b = GB;
    let pool = ViewPool::for_device_rate(provisional_b, None);
    assert_eq!(pool.limit_bytes(), 15 * GB);
    assert_eq!(default_merge_write_rate(provisional_b), 500 * MB);

    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(0, dir.clone(), 10 * GB, &readers);
    let reader = readers.reader();

    let mut files = Vec::new();
    let mut live = BTreeSet::new();
    for i in 0..30u32 {
        let id = fid(1, 0, i);
        create_placeholder(&*dir, id);
        files.push((id, 500 * MB));
        live.insert(id);
    }
    pool.update_live_files(0, live.clone());
    readers
        .publish(
            SimRunSnapshot::shared(Lsn(1), files.clone(), view_dir.clone(), b"prov0"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let v0 = reader.view().unwrap();

    let mut buf = Vec::new();
    for sec in 1..=30u64 {
        clock.advance(if sec < 30 { SEC_NS } else { SEC_NS - 1_000 });
        live.remove(&files[(sec - 1) as usize].0);
        pool.update_live_files(0, live.clone());
        let outcome = pool.enforce(clock.now());
        assert_eq!(outcome.views_made_exports, 0);
        assert_eq!(outcome.views_revoked_for_budget, 0);
        assert!(v0.get(TableId(1), b"k", &mut buf).is_ok());
    }
    assert_eq!(pool.stats().peak_used_bytes, 15 * GB);
    assert!(pool.stats().peak_used_bytes <= pool.limit_bytes());
    drop(v0);

    // Dynamic lowering when sustained rate L drops from 6 GB/s to 3 GB/s:
    // pool shrinks from 90 GB to 45 GB and moves excess views into exports.
    let new_limit = pool.update_device_rate(6 * GB);
    assert_eq!(new_limit, 90 * GB);
    pool.set_partition_export_bytes(0, 60 * GB);

    let f_a = fid(50, 0, 0);
    let f_b = fid(51, 0, 0);
    create_placeholder(&*dir, f_a);
    create_placeholder(&*dir, f_b);
    readers
        .publish(
            SimRunSnapshot::shared(Lsn(50), vec![(f_a, 30 * GB)], view_dir.clone(), b"a"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let va = reader.view().unwrap();
    clock.advance(SEC_NS);
    readers
        .publish(
            SimRunSnapshot::shared(Lsn(51), vec![(f_b, 30 * GB)], view_dir, b"b"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let vb = reader.view().unwrap();
    pool.update_live_files(0, BTreeSet::new());

    // At 6 GB/s (90 GB limit), 60 GB fits comfortably with 0 exports.
    let o1 = pool.enforce(clock.now());
    assert_eq!(o1.views_made_exports, 0);
    assert_eq!(o1.used_bytes_after, 60 * GB);

    // Sustained L drops to 3 GB/s -> pool shrinks to 45 GB -> oldest view `va` becomes an export.
    let lowered = pool.update_device_rate(3 * GB);
    assert_eq!(lowered, 45 * GB);
    let o2 = pool.enforce(clock.now());
    assert_eq!(o2.views_made_exports, 1);
    assert_eq!(o2.used_bytes_after, 30 * GB);
    assert!(va.is_exported());
    assert!(!vb.is_exported());
    assert!(va.get(TableId(1), b"k", &mut buf).is_ok());
    assert!(vb.get(TableId(1), b"k", &mut buf).is_ok());
}

#[test]
fn promoted_view_keeps_original_deadline_and_frees_export_bytes() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(104, (*clock).clone());
    let dir = disk.dir("dl");

    let pool = ViewPool::new(10 * GB);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(0, dir.clone(), 50 * GB, &readers);
    let reader = readers.reader();

    // Case 1: fresh view promoted at t = 15 s keeps view_hold (30 s), NOT export_hold (3600 s).
    let f1 = fid(1, 0, 0);
    create_placeholder(&*dir, f1);
    readers
        .publish(
            SimRunSnapshot::shared(Lsn(1), vec![(f1, 20 * GB)], view_dir.clone(), b"fresh"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let v_fresh = reader.view().unwrap();
    let orig_fresh_deadline = v_fresh.deadline();
    assert_eq!(orig_fresh_deadline, 30 * SEC_NS);
    assert_ne!(orig_fresh_deadline, 3_600 * SEC_NS);

    clock.advance(15 * SEC_NS);
    pool.update_live_files(0, BTreeSet::new());
    let out = pool.enforce(clock.now());
    assert_eq!(out.views_made_exports, 1);
    assert!(v_fresh.is_exported());
    assert_eq!(v_fresh.deadline(), orig_fresh_deadline);
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 20 * GB);
    assert_eq!(list_exports(&*dir).len(), 1);

    let mut buf = Vec::new();
    clock.advance(14 * SEC_NS); // t = 29 s
    let _ = pool.enforce(clock.now());
    assert!(v_fresh.get(TableId(1), b"k", &mut buf).is_ok());
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 20 * GB);

    clock.advance(SEC_NS); // t = 30 s: original deadline reached
    let _ = pool.enforce(clock.now());
    let err = v_fresh.get(TableId(1), b"k", &mut buf).unwrap_err();
    assert!(matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Time));
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 0);
    assert!(list_exports(&*dir).is_empty());

    // Case 2: checkpoint scan view promoted at t = 65 s keeps scan_hold (600 s), NOT export_hold.
    let f2 = fid(2, 0, 0);
    create_placeholder(&*dir, f2);
    let t_open = clock.now();
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(Lsn(2), vec![(f2, 20 * GB)], view_dir, b"cp"),
            t_open,
        )
        .ok()
        .unwrap();
    let v_cp = reader.checkpoint_view(false).unwrap();
    let orig_cp_deadline = v_cp.deadline();
    assert_eq!(orig_cp_deadline, t_open + 600 * SEC_NS);

    clock.advance(35 * SEC_NS);
    pool.update_live_files(0, BTreeSet::new());
    let out = pool.enforce(clock.now());
    assert_eq!(out.views_made_exports, 1);
    assert!(v_cp.is_exported());
    assert_eq!(v_cp.deadline(), orig_cp_deadline);
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 20 * GB);

    clock.advance(564 * SEC_NS); // t_open + 599 s
    let _ = pool.enforce(clock.now());
    assert!(v_cp.get(TableId(1), b"k", &mut buf).is_ok());

    clock.advance(SEC_NS); // t_open + 600 s
    let _ = pool.enforce(clock.now());
    let err = v_cp.get(TableId(1), b"k", &mut buf).unwrap_err();
    assert!(matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Time));
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 0);
    assert!(list_exports(&*dir).is_empty());
}

#[test]
fn export_bytes_ordering_refuses_explicit_and_never_displaces_export() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(105, (*clock).clone());
    let dir = disk.dir("ord");

    let pool = ViewPool::new(5 * GB);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(0, dir.clone(), 20 * GB, &readers);
    let reader = readers.reader();
    let mut buf = Vec::new();

    // (a) An explicit export of LIVE files larger than export_bytes succeeds when room exists,
    // because export_bytes accounts for distinct retired bytes.
    let live_files: Vec<(FileId, u64)> = (0..10u32)
        .map(|i| {
            let id = fid(1, 0, i);
            create_placeholder(&*dir, id);
            (id, 4 * GB)
        })
        .collect();
    let live_set: BTreeSet<FileId> = live_files.iter().map(|&(id, _)| id).collect();
    pool.update_live_files(0, live_set.clone());
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(Lsn(1), live_files, view_dir.clone(), b"live40g"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let live_exp = reader
        .checkpoint_view(true)
        .expect("live store explicit export fits with 0 retired bytes");
    assert!(live_exp.is_exported());
    drop(live_exp);
    assert!(list_exports(&*dir).is_empty());

    // (b) Fill export_bytes with a promoted view that gave way from the pool (20 GB / 20 GB).
    let promo_id = fid(2, 0, 0);
    create_placeholder(&*dir, promo_id);
    readers
        .publish(
            SimRunSnapshot::shared(
                Lsn(2),
                vec![(promo_id, 20 * GB)],
                view_dir.clone(),
                b"promo",
            ),
            clock.now(),
        )
        .ok()
        .unwrap();
    let promoted = reader.view().unwrap();
    let live_cp_id = fid(3, 0, 0);
    create_placeholder(&*dir, live_cp_id);
    let mut only_cp_live = BTreeSet::new();
    only_cp_live.insert(live_cp_id);
    pool.update_live_files(0, only_cp_live);
    let o = pool.enforce(clock.now());
    assert_eq!(o.views_made_exports, 1);
    assert!(promoted.is_exported());
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 20 * GB);

    // Explicit export must be refused with ExportFull while promoted view remains untouched.
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(Lsn(3), vec![(live_cp_id, 4 * GB)], view_dir.clone(), b"cp3"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let err = reader.checkpoint_view(true).unwrap_err();
    assert_eq!(err, ReadError::ExportFull);
    assert_eq!(pool.partition_stats(0).unwrap().explicit_exports_refused, 1);
    assert!(promoted.get(TableId(1), b"k", &mut buf).is_ok());

    // Even with tiny slack (< smallest unlinked file: 2 GB left vs 4 GB file), explicit export is refused.
    pool.set_partition_export_bytes(0, 22 * GB);
    assert_eq!(
        reader.checkpoint_view(true).unwrap_err(),
        ReadError::ExportFull
    );
    assert_eq!(pool.partition_stats(0).unwrap().explicit_exports_refused, 2);

    drop(promoted);
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 0);
    pool.set_partition_export_bytes(0, 20 * GB);

    // (c) Fill export_bytes with an EXPLICIT export whose file then retires.
    // A pooled view forced to give way must NEVER displace the explicit export; it is revoked instead.
    let exp_id = fid(4, 0, 0);
    create_placeholder(&*dir, exp_id);
    let mut s = BTreeSet::new();
    s.insert(exp_id);
    pool.update_live_files(0, s);
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(
                Lsn(4),
                vec![(exp_id, 20 * GB)],
                view_dir.clone(),
                b"explicit",
            ),
            clock.now(),
        )
        .ok()
        .unwrap();
    let explicit = reader
        .checkpoint_view(true)
        .expect("explicit export starts");
    assert!(explicit.is_exported());

    let victim_id = fid(5, 0, 0);
    create_placeholder(&*dir, victim_id);
    readers
        .publish(
            SimRunSnapshot::shared(Lsn(5), vec![(victim_id, 10 * GB)], view_dir, b"victim"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let victim = reader.view().unwrap();
    pool.update_live_files(0, BTreeSet::new()); // both exp_id (20 GB) and victim_id (10 GB) retired

    let o = pool.enforce(clock.now());
    assert_eq!(o.views_made_exports, 0);
    assert_eq!(o.views_revoked_for_budget, 1);
    let err = victim.get(TableId(1), b"k", &mut buf).unwrap_err();
    assert!(matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Budget));
    assert!(
        explicit
            .get(TableId(1), b"k", &mut buf)
            .expect("explicit survives")
    );
    assert_eq!(buf, b"explicit");
    assert_eq!(readers.stats().views_revoked_for_budget, 1);

    drop(explicit);
    assert_eq!(pool.partition_stats(0).unwrap().export_bytes_used, 0);
    assert!(list_exports(&*dir).is_empty());
}

#[test]
fn export_outlives_held_bytes_and_primary_unlinks() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(106, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![
        TableSpec::records(TableId(1), "records").filter_bits(12),
        TableSpec::counters(TableId(2), "counters", 2).filter_bits(12),
    ];
    let cfg = make_store_config(&tables, 4096, 100, 2, 16 * 4096);
    let mut store = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock.clone(), 1_000)
        .expect("open disk store");

    let pool = ViewPool::new(1); // tiny pool limit so any retired byte forces promotion
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(1, dir.clone(), 64 << 20, &readers);
    let reader = readers.reader();

    let mut lsn = 1u64;
    let mut expected_at_cp1 = BTreeMap::new();
    for i in 0..40u64 {
        let k = format!("key-{i:04}");
        let v = format!("orig-{i:04}-{}", "a".repeat(96));
        let w = store.record(Lsn(lsn)).unwrap();
        w.put(TableId(1), k.as_bytes(), v.as_bytes());
        w.add(TableId(2), k.as_bytes(), &[i as i128 + 10, -3]);
        expected_at_cp1.insert(k.into_bytes(), v.into_bytes());
        lsn += 1;
    }
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);

    let cp1_ver = store.checkpoint_version();
    let cp1_files: Vec<FileId> = cp1_ver.file_sizes().iter().map(|&(id, _)| id).collect();
    assert!(
        !cp1_files.is_empty(),
        "checkpoint 1 must have flushed run files"
    );
    pool.update_live_files(1, store.levels().installed().file_ids());

    let cp1_snap: Arc<dyn Snapshot> =
        Arc::new(DiskSnapshot::with_export_dir(&cp1_ver, view_dir.clone()));
    readers
        .publish_checkpoint(cp1_snap, clock.now())
        .ok()
        .unwrap();

    // Open TWO explicit exports on checkpoint 1 so we verify refcounted shared hard links.
    let exp1 = reader.checkpoint_view(true).expect("explicit export 1");
    let exp2 = reader.checkpoint_view(true).expect("explicit export 2");
    assert!(exp1.is_exported());
    assert!(exp2.is_exported());

    // Create checkpoint 2 with distinct files and open a POOLED checkpoint scan view on it.
    clock.advance(SEC_NS);
    let mut expected_at_cp2 = BTreeMap::new();
    for i in 0..40u64 {
        let k = format!("key-{i:04}");
        let v = format!("cp2-{i:04}-{}", "m".repeat(96));
        let w = store.record(Lsn(lsn)).unwrap();
        w.put(TableId(1), k.as_bytes(), v.as_bytes());
        expected_at_cp2.insert(k.into_bytes(), v.into_bytes());
        lsn += 1;
    }
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);
    let cp2_ver = store.checkpoint_version();
    let cp2_files: Vec<FileId> = cp2_ver.file_sizes().iter().map(|&(id, _)| id).collect();
    pool.update_live_files(1, store.levels().installed().file_ids());
    readers
        .publish_checkpoint(
            Arc::new(DiskSnapshot::with_export_dir(&cp2_ver, view_dir)),
            clock.now(),
        )
        .ok()
        .unwrap();
    let scan_view = reader
        .checkpoint_view(false)
        .expect("pooled checkpoint view");
    assert!(!scan_view.is_exported());

    // Keep pooled files pinned until `scan_view` is promoted into an export by the tight pool
    // limit, then let subsequent compaction and checkpoint seals unlink primary `.run` files.
    for round in 0..8u64 {
        clock.advance(SEC_NS);
        for i in 0..40u64 {
            let k = format!("key-{i:04}");
            let v = format!("round-{round}-{i:04}-{}", "b".repeat(96));
            let w = store.record(Lsn(lsn)).unwrap();
            w.put(TableId(1), k.as_bytes(), v.as_bytes());
            w.add(TableId(2), k.as_bytes(), &[100, 1]);
            lsn += 1;
        }
        store.set_reader_pins(pool.pinned_files(1));
        store.freeze_boundary(true, Vec::new());
        drain_all_steps(&mut store);
        pool.update_live_files(1, store.levels().installed().file_ids());
        let _ = pool.enforce(clock.now());
    }
    assert!(
        scan_view.is_exported(),
        "expected pooled checkpoint view on cp2 to be promoted once its files retired"
    );
    assert!(pool.pinned_files(1).is_empty());

    // Seal once more with zero pooled reader pins to drive reclamation of primary files.
    store.set_reader_pins(pool.pinned_files(1));
    for i in 0..40u64 {
        let k = format!("key-{i:04}");
        let v = format!("final-{i:04}-{}", "c".repeat(96));
        let w = store.record(Lsn(lsn)).unwrap();
        w.put(TableId(1), k.as_bytes(), v.as_bytes());
        lsn += 1;
    }
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);
    pool.update_live_files(1, store.levels().installed().file_ids());

    let any_cp1_unlinked = cp1_files
        .iter()
        .any(|id| !dir.exists(&id.file_name()).unwrap_or(true));
    assert!(
        any_cp1_unlinked,
        "expected at least one primary run file from checkpoint 1 to be unlinked"
    );
    let any_cp2_unlinked = cp2_files
        .iter()
        .any(|id| !dir.exists(&id.file_name()).unwrap_or(true));
    assert!(
        any_cp2_unlinked,
        "expected at least one primary run file from checkpoint 2 to be unlinked"
    );

    // Explicit exports and promoted view all read exact historical state via `exports/`.
    let mut got_exp1 = BTreeMap::new();
    for (k, v) in scan_all_pages(&exp1, TableId(1), KeyRange::all(), 7, 1024).unwrap() {
        got_exp1.insert(k, v);
    }
    assert_eq!(got_exp1, expected_at_cp1);

    let mut counters = [0i128; 2];
    assert!(exp1.count(TableId(2), b"key-0005", &mut counters).unwrap());
    assert_eq!(counters, [15, -3]);

    // Dropping `exp1` leaves refcounted hard links intact for `exp2`.
    drop(exp1);
    let mut val = Vec::new();
    for (k, expected_v) in &expected_at_cp1 {
        assert!(exp2.get(TableId(1), k, &mut val).unwrap());
        assert_eq!(&val, expected_v);
    }
    drop(exp2);

    // Promoted `scan_view` still reads exact checkpoint 2 records via `exports/`.
    for (k, expected_v) in &expected_at_cp2 {
        assert!(scan_view.get(TableId(1), k, &mut val).unwrap());
        assert_eq!(&val, expected_v);
    }

    drop(scan_view);
    let _ = pool.enforce(clock.now());
    assert_eq!(pool.partition_stats(1).unwrap().export_bytes_used, 0);
    assert!(
        list_exports(&*dir).is_empty(),
        "exports/ must be empty after last export drops"
    );

    // Startup crash-orphan cleanup: stray file in `exports/` is removed by `cleanup_export_dir`.
    let stray = fid(999, 0, 0);
    create_placeholder(&*dir, stray);
    let _ = dir.subdir(EXPORT_SUBDIR).unwrap();
    dir.link_into(&stray.file_name(), EXPORT_SUBDIR, &stray.file_name())
        .unwrap();
    assert_eq!(list_exports(&*dir).len(), 1);
    let removed = cleanup_export_dir(&*dir).unwrap();
    assert_eq!(removed, 1);
    assert!(list_exports(&*dir).is_empty());
}

#[test]
fn pooled_view_pins_files_against_checkpoint_reclamation() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(107, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "records").filter_bits(12)];
    let cfg = make_store_config(&tables, 4096, 100, 2, 16 * 4096);
    let mut store = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock.clone(), 1_000)
        .expect("open disk store");

    let pool = ViewPool::for_device_rate(6 * GB, None);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(1, dir.clone(), 64 << 20, &readers);
    let reader = readers.reader();

    let mut lsn = 1u64;
    for i in 0..35u64 {
        let k = format!("pin-{i:04}");
        let v = format!("initial-{i:04}-{}", "p".repeat(100));
        store
            .record(Lsn(lsn))
            .unwrap()
            .put(TableId(1), k.as_bytes(), v.as_bytes());
        lsn += 1;
    }
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);

    let snap1 = DiskSnapshot::with_export_dir(&store.disk_version(), view_dir);
    let pinned_expected: Vec<FileId> = snap1.run_files().iter().map(|&(id, _)| id).collect();
    assert!(!pinned_expected.is_empty());
    readers.publish(Arc::new(snap1), clock.now()).ok().unwrap();
    let view = reader.view().unwrap();
    assert!(!view.is_exported());

    // Advance through 6 overwriting checkpoints while feeding `pool.pinned_files(1)` to store.
    for round in 0..6u64 {
        clock.advance(SEC_NS);
        store.set_reader_pins(pool.pinned_files(1));
        for i in 0..35u64 {
            let k = format!("pin-{i:04}");
            let v = format!("over-{round}-{i:04}-{}", "q".repeat(100));
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), k.as_bytes(), v.as_bytes());
            lsn += 1;
        }
        store.freeze_boundary(true, Vec::new());
        drain_all_steps(&mut store);
        pool.update_live_files(1, store.levels().installed().file_ids());
        let _ = pool.enforce(clock.now());
    }

    // Every file of the held pooled view must still exist in the partition root.
    for id in &pinned_expected {
        assert!(
            dir.exists(&id.file_name()).unwrap(),
            "pinned file {} was unlinked while pooled view remained open",
            id.file_name()
        );
    }
    let mut out = Vec::new();
    assert!(view.get(TableId(1), b"pin-0007", &mut out).unwrap());
    assert!(out.starts_with(b"initial-0007-"));

    // Health mirror carries view pool counters into `DiskStoreHealth`.
    let pstats = pool.partition_stats(1).unwrap();
    store.set_reader_health_counts(pstats.views_made_exports, pstats.views_revoked_for_budget);
    let health = store.health();
    assert_eq!(health.views_made_exports, 0);
    assert_eq!(health.views_revoked_for_budget, 0);

    // Drop the view, clear pins, and flush one more checkpoint: obsolete files are reclaimed.
    drop(view);
    let _ = pool.enforce(clock.now());
    let pins_after = pool.pinned_files(1);
    assert!(pins_after.is_empty());
    store.set_reader_pins(pins_after);
    store
        .record(Lsn(lsn))
        .unwrap()
        .put(TableId(1), b"pin-0000", b"trigger-reclaim");
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);
    let any_removed = pinned_expected
        .iter()
        .any(|id| !dir.exists(&id.file_name()).unwrap_or(true));
    assert!(
        any_removed,
        "expected obsolete files to unlink after view dropped"
    );
}

#[test]
fn index_splits_and_estimate_read_no_data_blocks() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(108, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![
        TableSpec::records(TableId(1), "filtered").filter_bits(12),
        TableSpec::records(TableId(2), "unfiltered").filter_bits(0),
        TableSpec::counters(TableId(3), "counters", 2).filter_bits(12),
        TableSpec::records(TableId(4), "mem_only").filter_bits(12),
    ];
    let cfg = make_store_config(&tables, 24 * 1024, 1_000, 2, 256 * 1024);
    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .expect("open store");

    let mut lsn = 1u64;
    let payload = "v".repeat(180);
    for batch in 0..5u64 {
        let base = batch * 80;
        for i in base..(base + 80) {
            let k = format!("k-{i:04}");
            let w = store.record(Lsn(lsn)).unwrap();
            w.put(TableId(1), k.as_bytes(), payload.as_bytes());
            w.put(TableId(2), k.as_bytes(), payload.as_bytes());
            if i.is_multiple_of(20) {
                w.add(TableId(3), k.as_bytes(), &[i as i128, 1]);
            }
            lsn += 1;
        }
        store.freeze_boundary(batch == 4, Vec::new());
        drain_all_steps(&mut store);
    }

    // Recompute exact counts before reopening with a cold cache.
    let ver_warm = store.disk_version();
    let (exact_t1_rows, exact_t1_bytes) = collect_exact(&*ver_warm, TableId(1), KeyRange::all());
    assert_eq!(exact_t1_rows, 400);
    let sub = KeyRange::new(
        Bound::Included(b"k-0100".as_slice()),
        Bound::Excluded(b"k-0300".as_slice()),
    );
    let (exact_sub_rows, exact_sub_bytes) = collect_exact(&*ver_warm, TableId(1), sub);
    assert_eq!(exact_sub_rows, 200);
    let (exact_t2_sub_rows, exact_t2_sub_bytes) = collect_exact(&*ver_warm, TableId(2), sub);
    assert_eq!(exact_t2_sub_rows, 200);
    let full_rows: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut rows = Vec::new();
        ver_warm
            .range(TableId(1), KeyRange::all(), usize::MAX, &mut |k, v| {
                rows.push((k.to_vec(), v.to_vec()));
            })
            .unwrap();
        rows
    };
    drop(ver_warm);
    drop(store);

    // Reopen with a completely cold `BlockCache` and poison EVERY data block offset.
    let mut cold = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock.clone(), 1_000)
        .expect("reopen cold store");
    let cold_ver = cold.disk_version();
    let bs = u64::from(cold.settings().block_size);
    let mut poisoned_blocks = 0u64;
    for (id, _) in cold_ver.file_sizes() {
        let run = cold
            .meta_cache()
            .get(id)
            .expect("recovered footer in meta_cache");
        for slot in 0..run.footer().data_blocks {
            disk.fail_read_range_of("part", &id.file_name(), u64::from(slot) * bs, 0);
            poisoned_blocks += 1;
        }
    }
    assert!(
        poisoned_blocks > 0,
        "expected flushed data blocks to poison"
    );

    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    readers
        .publish(Arc::new(DiskSnapshot::new(cold_ver)), clock.now())
        .ok()
        .unwrap();
    let view = readers.reader().view().unwrap();
    let failed_before = disk.stats_in("part").failed_reads;

    // 1. Cold-index `splits` and `estimate` must NOT touch any poisoned data block.
    let mut splits = Vec::new();
    view.splits(TableId(1), KeyRange::all(), 8, &mut splits)
        .expect("splits must avoid data blocks");
    assert!(!splits.is_empty() && splits.len() < 8);
    assert_ne!(
        splits[0].as_slice(),
        b"k-0000",
        "split must never be first key"
    );
    for w in splits.windows(2) {
        assert!(w[0] < w[1], "splits must be strictly ascending");
    }

    let mut sub_splits = Vec::new();
    view.splits(TableId(1), sub, 4, &mut sub_splits)
        .expect("subrange splits");
    assert!(!sub_splits.is_empty() && sub_splits.len() < 4);
    for k in &sub_splits {
        assert!(k.as_slice() > b"k-0100".as_slice() && k.as_slice() < b"k-0300".as_slice());
    }
    for w in sub_splits.windows(2) {
        assert!(w[0] < w[1]);
    }

    let mut nf_splits = Vec::new();
    view.splits(TableId(2), KeyRange::all(), 6, &mut nf_splits)
        .expect("unfiltered table splits");
    assert!(!nf_splits.is_empty() && nf_splits.len() < 6);

    let est_all = view.estimate(TableId(1), KeyRange::all()).unwrap();
    assert_within_factor_of_two("t1 all rows", est_all.rows, exact_t1_rows);
    assert_within_factor_of_two("t1 all bytes", est_all.bytes, exact_t1_bytes);

    let est_sub = view.estimate(TableId(1), sub).unwrap();
    assert_within_factor_of_two("t1 sub rows", est_sub.rows, exact_sub_rows);
    assert_within_factor_of_two("t1 sub bytes", est_sub.bytes, exact_sub_bytes);

    let est_rev = view.estimate(TableId(1), sub.rev()).unwrap();
    assert_eq!(
        est_rev, est_sub,
        "reverse estimate must match forward estimate"
    );

    let est_t2 = view.estimate(TableId(2), sub).unwrap();
    assert_within_factor_of_two("t2 sub rows", est_t2.rows, exact_t2_sub_rows);
    assert_within_factor_of_two("t2 sub bytes", est_t2.bytes, exact_t2_sub_bytes);

    let empty = KeyRange::new(
        Bound::Included(b"k-0300".as_slice()),
        Bound::Excluded(b"k-0100".as_slice()),
    );
    assert_eq!(
        view.estimate(TableId(1), empty).unwrap(),
        Estimate::default()
    );

    assert_eq!(
        disk.stats_in("part").failed_reads,
        failed_before,
        "splits/estimate touched a poisoned data block"
    );

    // 2. With index blocks cached, poisoning ALL reads yields 0 direct reads and 0 failures.
    let direct_before = disk.stats_in("part").direct_reads;
    let failed_mid = disk.stats_in("part").failed_reads;
    disk.fail_next_reads_in("part", 10_000);
    let mut cached_splits = Vec::new();
    view.splits(TableId(1), KeyRange::all(), 8, &mut cached_splits)
        .expect("warm cached splits");
    assert_eq!(cached_splits, splits);
    assert_eq!(view.estimate(TableId(1), sub).unwrap(), est_sub);
    assert_eq!(disk.stats_in("part").direct_reads, direct_before);
    assert_eq!(disk.stats_in("part").failed_reads, failed_mid);

    // Clear the fail_next_reads counter so a real scan can execute (and confirm data poisons work).
    disk.fail_next_reads_in("part", 0);
    let mut probe_page = Page::new(10, 4096);
    let _ = view.scan(TableId(1), KeyRange::all(), None, &mut probe_page);
    assert!(
        disk.stats_in("part").failed_reads > failed_mid,
        "expected data block poison hooks to fire on real scan"
    );

    // 3. Memtable-only table with point delete and range deletion excludes erased keys.
    for i in 0..20u64 {
        let k = format!("m-{i:02}");
        cold.record(Lsn(lsn))
            .unwrap()
            .put(TableId(4), k.as_bytes(), b"val12345");
        lsn += 1;
    }
    let w = cold.record(Lsn(lsn)).unwrap();
    w.delete(TableId(4), b"m-01");
    w.delete_range(TableId(4), b"m-10", b"m-15");
    let _ = cold.publish();
    readers
        .publish(
            Arc::new(DiskSnapshot::new(cold.disk_version())),
            clock.now(),
        )
        .ok()
        .unwrap();
    let mem_view = readers.reader().view().unwrap();
    let mem_est = mem_view.estimate(TableId(4), KeyRange::all()).unwrap();
    assert_eq!(mem_est.rows, 14); // 20 - 1 (m-01) - 5 (m-10..m-15)
    assert_eq!(mem_est.bytes, 14 * (4 + 8));
    let mut mem_splits = Vec::new();
    mem_view
        .splits(TableId(4), KeyRange::all(), 4, &mut mem_splits)
        .unwrap();
    assert_eq!(mem_splits.len(), 3);
    assert_ne!(mem_splits[0].as_slice(), b"m-00");

    // 4. `splits_cover_the_range_once`: scanning every split on separate View clones yields
    // the exact table once with no gaps and no duplicates.
    // Run one warm scan pass first to consume any single-shot poison hooks from step 1.
    let _ = scan_all_pages(&view, TableId(1), KeyRange::all(), 512, 256 * 1024);
    let mut combined = Vec::new();
    let total_parts = splits.len() + 1;
    for part_idx in 0..total_parts {
        let start = if part_idx == 0 {
            Bound::Unbounded
        } else {
            Bound::Included(splits[part_idx - 1].as_slice())
        };
        let end = if part_idx + 1 == total_parts {
            Bound::Unbounded
        } else {
            Bound::Excluded(splits[part_idx].as_slice())
        };
        let clone = view.clone();
        let part_rows = scan_all_pages(&clone, TableId(1), KeyRange::new(start, end), 11, 2048)
            .expect("scan split slice");
        combined.extend(part_rows);
    }
    assert_eq!(combined, full_rows);
}

#[test]
fn view_is_one_position_and_streams_resume_after_budget_revoke() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(109, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "records").filter_bits(12)];
    let cfg = make_store_config(&tables, 4096, 200, 2, 16 * 4096);
    let mut store = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock.clone(), 1_000)
        .expect("open store");

    let pool = ViewPool::for_device_rate(6 * GB, None);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(1, dir.clone(), 0, &readers); // export_bytes = 0 => revoke
    let reader = readers.reader();

    let mut lsn = 1u64;
    for i in 0..80u64 {
        let k = format!("s-{i:04}");
        let v = format!("p1-{i:04}-{}", "x".repeat(64));
        store
            .record(Lsn(lsn))
            .unwrap()
            .put(TableId(1), k.as_bytes(), v.as_bytes());
        lsn += 1;
    }
    store.freeze_boundary(true, Vec::new());
    drain_all_steps(&mut store);
    let p1 = store.disk_version().position();
    pool.update_live_files(1, store.levels().installed().file_ids());
    readers
        .publish(
            Arc::new(DiskSnapshot::with_export_dir(
                &store.disk_version(),
                view_dir.clone(),
            )),
            clock.now(),
        )
        .ok()
        .unwrap();

    let view1 = reader.view().unwrap();
    assert_eq!(view1.position(), p1);

    // Overwrite all keys at P2 while 4 cloned streams read the first page of P1 concurrently.
    let mut streams = Vec::new();
    for t in 0..4usize {
        let vc = view1.clone();
        let lo = format!("s-{:04}", t * 20).into_bytes();
        let hi = format!("s-{:04}", (t + 1) * 20).into_bytes();
        streams.push(thread::spawn(move || {
            let mut page = Page::new(5, 4096);
            let done = vc
                .scan(
                    TableId(1),
                    KeyRange::new(
                        Bound::Included(lo.as_slice()),
                        Bound::Excluded(hi.as_slice()),
                    ),
                    None,
                    &mut page,
                )
                .expect("first page at P1");
            assert!(!done);
            for (_, v) in page.iter() {
                assert!(v.starts_with(b"p1-"), "stream observed post-P1 value");
            }
            (vc, lo, hi, page.last_key().unwrap().to_vec())
        }));
    }

    for round in 0..3u64 {
        for i in 0..80u64 {
            let k = format!("s-{i:04}");
            let v = format!("p2-{round}-{i:04}-{}", "y".repeat(64));
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), k.as_bytes(), v.as_bytes());
            lsn += 1;
        }
        store.set_reader_pins(pool.pinned_files(1));
        store.freeze_boundary(true, Vec::new());
        drain_all_steps(&mut store);
    }
    let p2 = store.disk_version().position();
    pool.update_live_files(1, store.levels().installed().file_ids());
    readers
        .publish(
            Arc::new(DiskSnapshot::with_export_dir(
                &store.disk_version(),
                view_dir,
            )),
            clock.now(),
        )
        .ok()
        .unwrap();

    let paused: Vec<_> = streams.into_iter().map(|h| h.join().unwrap()).collect();

    // Shrink pool limit to 0 with export_bytes = 0 -> view1 is revoked for budget.
    pool.set_limit_bytes(0);
    let outcome = pool.enforce(clock.now());
    assert_eq!(outcome.views_revoked_for_budget, 1);

    let view2 = reader.view().unwrap();
    assert_eq!(view2.position(), p2);
    for (old_view, lo, hi, last_key) in paused {
        let mut page = Page::new(5, 4096);
        let range = KeyRange::new(
            Bound::Included(lo.as_slice()),
            Bound::Excluded(hi.as_slice()),
        );
        let err = old_view
            .scan(TableId(1), range, Some(&last_key), &mut page)
            .unwrap_err();
        match err {
            ReadError::Expired(exp) => {
                assert_eq!(exp.position, p1);
                assert_eq!(exp.reason, ExpiredReason::Budget);
                assert_eq!(exp.last_key.as_deref(), Some(last_key.as_slice()));
                // Resume smoothly on `view2` after `exp.last_key`.
                let mut resumed = Vec::new();
                let mut cursor = exp.last_key;
                loop {
                    let done = view2
                        .scan(TableId(1), range, cursor.as_deref(), &mut page)
                        .unwrap();
                    for (k, v) in page.iter() {
                        assert!(k > last_key.as_slice());
                        assert!(v.starts_with(b"p2-2-"));
                        resumed.push(k.to_vec());
                    }
                    if done {
                        break;
                    }
                    cursor = page.last_key().map(<[u8]>::to_vec);
                }
                assert_eq!(resumed.len(), 15);
            }
            other => panic!("expected Expired(Budget), got {other:?}"),
        }
    }
}

#[test]
fn active_merge_cursor_clips_estimate_and_splits_without_double_counting() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(110, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "records").filter_bits(12)];
    // Small `piece_bytes` (2 blocks = 8 KiB) splits a multi-block compaction into multiple pieces.
    let cfg = make_store_config(&tables, 16 * 1024, 10_000, 2, 2 * 4096);
    let mut store =
        DiskStore::open(dir, dev_dir, &tables, cfg, clock.clone(), 1_000).expect("open store");

    let mut lsn = 1u64;
    let val = "m".repeat(180);
    for batch in 0..5u64 {
        for i in 0..80u64 {
            let k = format!("k-{:04}", batch * 80 + i);
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), k.as_bytes(), val.as_bytes());
            lsn += 1;
        }
        store.freeze_boundary(false, Vec::new());
        while store.flush_next().unwrap().is_some() {}
    }

    // Install merge pieces one at a time until a `LevelSlot::Merging` has a mid-range cursor.
    let mut saw_mid_merge = false;
    while store.pending_piece_count() > 0 {
        let _ = store.run_next_piece().unwrap();
        let ver = store.disk_version();
        let has_merging = ver.runs().levels.iter().any(|lvl| {
            lvl.iter().any(|slot| match slot {
                LevelSlot::Merging(m) => !m.outputs.is_empty() && m.cursor.is_some(),
                LevelSlot::Run(_) => false,
            })
        });
        if has_merging {
            saw_mid_merge = true;
            let (exact_rows, exact_bytes) = collect_exact(&*ver, TableId(1), KeyRange::all());
            assert_eq!(exact_rows, 400);

            let readers = Readers::new(reader_settings_defaults(), clock.clone());
            readers
                .publish(Arc::new(DiskSnapshot::new(ver)), clock.now())
                .ok()
                .unwrap();
            let view = readers.reader().view().unwrap();

            let est = view.estimate(TableId(1), KeyRange::all()).unwrap();
            assert_within_factor_of_two("mid-merge rows", est.rows, exact_rows);
            assert_within_factor_of_two("mid-merge bytes", est.bytes, exact_bytes);

            let mut splits = Vec::new();
            view.splits(TableId(1), KeyRange::all(), 6, &mut splits)
                .unwrap();
            for w in splits.windows(2) {
                assert!(w[0] < w[1], "mid-merge splits must be strictly ascending");
            }
            break;
        }
    }
    assert!(
        saw_mid_merge,
        "expected small piece_bytes compaction to expose an active LevelSlot::Merging"
    );
}

#[test]
fn revoked_pooled_hold_keeps_files_pinned_until_inflight_call_exits() {
    struct BlockingSnapshot {
        file: (FileId, u64),
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }

    impl Snapshot for BlockingSnapshot {
        fn position(&self) -> Lsn {
            Lsn(1)
        }
        fn kept(&self, _older: Lsn) -> u64 {
            0
        }
        fn run_files(&self) -> &[(FileId, u64)] {
            std::slice::from_ref(&self.file)
        }
        fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
            self.entered.wait();
            self.release.wait();
            out.clear();
            out.extend_from_slice(b"whole");
            Ok(true)
        }
        fn count(
            &self,
            _table: TableId,
            _key: &[u8],
            values: &mut [i128],
        ) -> Result<bool, ReadError> {
            values.fill(0);
            Ok(false)
        }
        fn scan(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _after: Option<&[u8]>,
            _page: &mut Page,
        ) -> Result<bool, ReadError> {
            Ok(true)
        }
        fn splits(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _parts: usize,
            out: &mut Vec<Vec<u8>>,
        ) -> Result<(), ReadError> {
            out.clear();
            Ok(())
        }
        fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
            Ok(Estimate::default())
        }
    }

    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(111, (*clock).clone());
    let dir = disk.dir("inflight");
    let pool = ViewPool::new(10 * GB);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let _view_dir = pool.register_partition(1, dir.clone(), 0, &readers);

    let file_id = fid(1, 0, 1);
    create_placeholder(&*dir, file_id);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let snap: Arc<dyn Snapshot> = Arc::new(BlockingSnapshot {
        file: (file_id, 4 * GB),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    readers.publish(snap, clock.now()).ok().unwrap();
    let view = readers.reader().view().unwrap();

    let vc = view.clone();
    let handle = thread::spawn(move || {
        let mut out = Vec::new();
        let found = vc
            .get(TableId(1), b"k", &mut out)
            .expect("in-flight read finishes whole");
        assert!(found);
        assert_eq!(out, b"whole");
    });

    // Wait until the reader call is parked inside `Snapshot::get`.
    entered.wait();

    // Mark the file retired and revoke the hold for budget while the call is still active.
    pool.update_live_files(1, BTreeSet::new());
    pool.set_limit_bytes(0);
    let outcome = pool.enforce(clock.now());
    assert_eq!(outcome.views_revoked_for_budget, 1);

    // Even though `MARK` is set, the file MUST remain pinned until the in-flight call exits.
    assert!(
        pool.pinned_files(1).contains(&file_id),
        "file unpinned while revoked hold still had an in-flight call"
    );
    assert_eq!(readers.stats().stalls, 0);

    // Let the in-flight call exit; `hand_back` clears the pin and marks `GONE`.
    release.wait();
    handle.join().unwrap();

    assert!(
        !pool.pinned_files(1).contains(&file_id),
        "file remained pinned after last in-flight call exited"
    );
    assert_eq!(readers.stats().stalls, 0);
    let mut out = Vec::new();
    let err = view.get(TableId(1), b"k", &mut out).unwrap_err();
    assert!(matches!(err, ReadError::Expired(ref e) if e.reason == ExpiredReason::Budget));
}

#[test]
fn export_aware_dir_batches_primary_first_and_falls_back_on_not_found() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(112, (*clock).clone());
    let dir = disk.dir("batch");
    let pool = ViewPool::new(10 * GB);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(1, dir.clone(), 10 * GB, &readers);

    let f_primary = fid(1, 0, 0);
    let f_exported = fid(1, 0, 1);
    let f_missing = fid(1, 0, 2);

    let write_bytes = |d: &dyn Dir, name: &str, data: &[u8]| {
        let mut f = d.create(name).unwrap();
        f.write_at(0, data).unwrap();
        f.sync().unwrap();
    };
    write_bytes(&*dir, &f_primary.file_name(), b"PRIM");
    write_bytes(&*dir, &f_exported.file_name(), b"EXPO");

    // Open an explicit export of `f_exported` so `exports/` is initialized and linked.
    let mut live = BTreeSet::new();
    live.insert(f_primary);
    live.insert(f_exported);
    pool.update_live_files(1, live);
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(Lsn(1), vec![(f_exported, 4096)], view_dir.clone(), b"exp"),
            clock.now(),
        )
        .ok()
        .unwrap();
    let _exp = readers.reader().checkpoint_view(true).unwrap();

    // Unlink `f_exported` from primary only; place a distinct file under `f_primary`'s name
    // inside `exports/` to prove primary is consulted first.
    dir.remove(&f_exported.file_name()).unwrap();
    let exp_subdir = dir.open_subdir(EXPORT_SUBDIR).unwrap().unwrap();
    write_bytes(&*exp_subdir, &f_primary.file_name(), b"OLDX");

    assert!(view_dir.exists(&f_primary.file_name()).unwrap());
    assert!(view_dir.exists(&f_exported.file_name()).unwrap());
    assert!(!view_dir.exists(&f_missing.file_name()).unwrap());

    let p_name = f_primary.file_name();
    let e_name = f_exported.file_name();
    let m_name = f_missing.file_name();

    // Verify `read_ranges`: primary hit, `exports/` fallback hit, and genuine `NotFound`.
    let mut b_p = [0u8; 4];
    let mut b_e = [0u8; 4];
    let mut b_m = [0u8; 4];
    let mut reqs: Vec<(&str, u64, &mut [u8])> = vec![
        (&p_name, 0, &mut b_p),
        (&e_name, 0, &mut b_e),
        (&m_name, 0, &mut b_m),
    ];
    let res = view_dir.read_ranges(&mut reqs).unwrap();
    assert_eq!(res.len(), 3);
    assert_eq!(res[0].as_ref().copied().unwrap(), 4);
    assert_eq!(res[1].as_ref().copied().unwrap(), 4);
    assert_eq!(res[2].as_ref().unwrap_err().kind(), io::ErrorKind::NotFound);
    assert_eq!(&b_p, b"PRIM");
    assert_eq!(&b_e, b"EXPO");

    // Verify `read_direct_ranges` follows the same primary-first + batched fallback contract.
    let mut d_p = [0u8; 4];
    let mut d_e = [0u8; 4];
    let mut d_m = [0u8; 4];
    let mut d_reqs: Vec<(&str, u64, &mut [u8])> = vec![
        (&p_name, 0, &mut d_p),
        (&e_name, 0, &mut d_e),
        (&m_name, 0, &mut d_m),
    ];
    let d_res = view_dir.read_direct_ranges(&mut d_reqs).unwrap();
    assert_eq!(d_res.len(), 3);
    assert_eq!(d_res[0].as_ref().copied().unwrap(), 4);
    assert_eq!(d_res[1].as_ref().copied().unwrap(), 4);
    assert_eq!(
        d_res[2].as_ref().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(&d_p, b"PRIM");
    assert_eq!(&d_e, b"EXPO");

    // Verify `open` consults primary first and falls back to `exports/` on `NotFound`.
    let mut ob = [0u8; 4];
    view_dir.open(&p_name).unwrap().read_at(0, &mut ob).unwrap();
    assert_eq!(&ob, b"PRIM");
    view_dir.open(&e_name).unwrap().read_at(0, &mut ob).unwrap();
    assert_eq!(&ob, b"EXPO");
    assert_eq!(
        view_dir.open(&m_name).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn export_replaces_stale_orphan_inode_on_already_exists() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(113, (*clock).clone());
    let dir = disk.dir("orphan");
    let pool = ViewPool::new(10 * GB);
    let readers = Readers::new(reader_settings_defaults(), clock.clone());
    let view_dir = pool.register_partition(1, dir.clone(), 10 * GB, &readers);

    let file_id = fid(7, 0, 0);
    let name = file_id.file_name();

    // Seed a stale orphan inode in `exports/` with the same filename (e.g. skipped startup cleanup).
    let exp_dir = dir.subdir(EXPORT_SUBDIR).unwrap();
    let mut stale = exp_dir.create(&name).unwrap();
    stale.write_at(0, b"STALE!!!").unwrap();
    stale.sync().unwrap();
    exp_dir.sync().unwrap();

    // Write the current primary inode with distinct bytes.
    let mut cur = dir.create(&name).unwrap();
    cur.write_at(0, b"CURRENT!").unwrap();
    cur.sync().unwrap();
    dir.sync().unwrap();

    let mut live = BTreeSet::new();
    live.insert(file_id);
    pool.update_live_files(1, live);
    readers
        .publish_checkpoint(
            SimRunSnapshot::shared(Lsn(7), vec![(file_id, 4096)], view_dir.clone(), b"cur"),
            clock.now(),
        )
        .ok()
        .unwrap();

    let exp_view = readers.reader().checkpoint_view(true).unwrap();
    assert!(exp_view.is_exported());

    // Remove the primary name so reads MUST come from `exports/{name}`.
    dir.remove(&name).unwrap();
    let mut got = [0u8; 8];
    view_dir.open(&name).unwrap().read_at(0, &mut got).unwrap();
    assert_eq!(
        &got, b"CURRENT!",
        "stale orphan inode in exports/ was not replaced on AlreadyExists"
    );

    drop(exp_view);
    assert!(list_exports(&*dir).is_empty());
}
