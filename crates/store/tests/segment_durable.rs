//! Integration and crash-matrix tests for durable segment writes:
//! written-through pre-sized segment reuse, aligned data-only durable writes,
//! bounded append grouping with shared completion marks, exact counters,
//! failure isolation without retries, backward compatibility, and write-unit
//! portability.
//!
//! `ZR_SIM_SEEDS` overrides the default seed count for randomized crash loops.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_store::segments::{
    SegmentConfig, SegmentStore, Shape, pool_file, pool_of, segment_file, segment_of,
    verify_segments,
};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{LogError, LogReader, Lsn, Records};
use zr_io::{
    Dir, DirLock, Faults, File, IoBuf, Pending as IoPending, ReadOnlyDir, SimClock, SimDisk,
};
use zr_wal::batch::{BatchHeader, check_batch};
use zr_wal::{LogSecret, SuperblockState, encode_batch};

const LOG: &str = "log";
const META: &str = "meta";
const CLUSTER: u64 = 17;
const SECRET: LogSecret = LogSecret::new(0x5ec2_e722_0022_0017);
const DEFAULT_SEEDS: u64 = 16;

fn seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_SEEDS)
}

fn shape_for(dir: &dyn Dir, segment_units: u32) -> Shape {
    let unit = Shape::unit_for(dir.write_unit());
    Shape::new(unit, segment_units, SECRET, CLUSTER).expect("valid segment shape")
}

fn zero_latency_faults() -> Faults {
    Faults {
        latency: (0, 0),
        flush_latency: (0, 0),
        ..Faults::default()
    }
}

fn formatted_disk(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_faults(zero_latency_faults());
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, 0).unwrap();
    (disk, clock)
}

fn make_frames(from: u64, mut parent: u64, count: u64, payload_len: usize) -> Vec<(u64, Bytes)> {
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let first = from + i;
        let mut records = Records::new();
        let fill = ((first.wrapping_mul(31)) & 0xff) as u8;
        records.push(&vec![fill; payload_len]);
        let mut raw = Vec::new();
        parent = encode_batch(&mut raw, Lsn(first), 1, parent, &records);
        out.push((first, Bytes::from(raw)));
    }
    out
}

fn multi_record_frame(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
    let mut records = Records::new();
    for payload in payloads {
        records.push(payload);
    }
    let mut raw = Vec::new();
    let hash = encode_batch(&mut raw, Lsn(first), 1, parent, &records);
    (Bytes::from(raw), hash)
}

fn header_of(frame: &[u8]) -> BatchHeader {
    check_batch(frame).expect("valid encoded test batch")
}

fn superblock_at(header: &BatchHeader, released: bool) -> SuperblockState {
    let (base, base_hash) = if released {
        (header.last(), header.hash())
    } else {
        (Lsn(0), 0)
    };
    SuperblockState {
        cluster_id: CLUSTER,
        view: 1,
        voted_view: 1,
        commit_lsn: header.last(),
        commit_chain_hash: header.hash(),
        base,
        base_chain_hash: base_hash,
        ..SuperblockState::default()
    }
}

fn release_through(store: &mut SegmentStore, frame: &[u8]) {
    let h = header_of(frame);
    assert_eq!(
        store.run(DiskOp::Superblock(superblock_at(&h, true))),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Release { upto: h.last().0 }),
        DiskDone::Done
    );
}

fn read_all_via_reader(store: &SegmentStore, from: u64) -> Result<Vec<(u64, Vec<u8>)>, LogError> {
    let mut reader = store.reader();
    let mut rows = Vec::new();
    let _ = reader.read(Lsn(from), usize::MAX, &mut |lsn, rec| {
        rows.push((lsn.0, rec.to_vec()));
        Ok(())
    })?;
    Ok(rows)
}

fn assert_acked_prefix_intact(
    boot: &Boot,
    store: &mut SegmentStore,
    all: &[(u64, Bytes)],
    acked: usize,
    context: &str,
) {
    let by_first: BTreeMap<u64, &Bytes> = all.iter().map(|(f, b)| (*f, b)).collect();
    assert!(
        boot.batches.len() >= acked,
        "{context}: lost acknowledged batch (boot len {}, acked {acked})",
        boot.batches.len()
    );
    for (idx, (first, frame)) in all.iter().take(acked).enumerate() {
        let found = &boot.batches[idx];
        assert_eq!(found.first, *first, "{context}: acked index {idx}");
        assert!(found.intact, "{context}: acked batch {first} not intact");
        assert_eq!(
            found.header,
            Some(header_of(frame)),
            "{context}: acked batch {first} header mismatch"
        );
        assert_eq!(
            store.run(DiskOp::Read { first: *first }),
            DiskDone::Read(Some(frame.clone())),
            "{context}: acked batch {first} read mismatch"
        );
    }
    // Every extra batch above `acked` is either an intact chaining continuation
    // from `all` or a single trailing headerless open entry left by an
    // out-of-order sector tear inside an unacknowledged multi-frame write.
    let mut saw_unintact = false;
    for found in boot.batches.iter().skip(acked) {
        assert!(
            !saw_unintact,
            "{context}: batch {} appeared after unintact tail",
            found.first
        );
        if found.intact {
            let expected = by_first
                .get(&found.first)
                .unwrap_or_else(|| panic!("{context}: unexpected intact batch {}", found.first));
            assert_eq!(found.header, Some(header_of(expected)), "{context}");
            assert_eq!(
                store.run(DiskOp::Read { first: found.first }),
                DiskDone::Read(Some((*expected).clone())),
                "{context}"
            );
        } else {
            assert!(
                found.first > acked as u64,
                "{context}: unintact batch {} at or below acked {acked}",
                found.first
            );
            saw_unintact = true;
        }
    }
}

type ReadHook = Box<dyn FnOnce() + Send>;

/// Recorded observations from [`SpyDir`] and [`SpyFile`].
#[derive(Default)]
struct SpyState {
    creates: AtomicU64,
    prepares: AtomicU64,
    begin_renames: AtomicU64,
    sync_writes: AtomicU64,
    async_writes: AtomicU64,
    set_len_zeros: Mutex<Vec<String>>,
    file_syncs: Mutex<Vec<String>>,
    async_calls: Mutex<Vec<AsyncCall>>,
    buf_addrs: Mutex<Vec<usize>>,
    before_read: Mutex<Option<(String, ReadHook)>>,
    after_read: Mutex<Option<(String, ReadHook)>>,
}

#[derive(Clone, Copy, Debug)]
struct AsyncCall {
    offset: u64,
    len: usize,
    from: usize,
    data_addr: usize,
}

/// Directory wrapper recording prepares, renames, creates, truncations, and
/// advertising synthetic `direct_align` / `direct_mem_align` on opened files.
struct SpyDir {
    inner: Arc<dyn Dir>,
    direct_align: usize,
    direct_mem_align: usize,
    slow_prepare_polls: usize,
    state: Arc<SpyState>,
}

impl SpyDir {
    fn new(inner: Arc<dyn Dir>, direct_align: usize, direct_mem_align: usize) -> Arc<SpyDir> {
        Arc::new(SpyDir {
            inner,
            direct_align,
            direct_mem_align,
            slow_prepare_polls: 0,
            state: Arc::new(SpyState::default()),
        })
    }

    fn with_slow_prepare(
        inner: Arc<dyn Dir>,
        direct_align: usize,
        direct_mem_align: usize,
        slow_prepare_polls: usize,
    ) -> Arc<SpyDir> {
        Arc::new(SpyDir {
            inner,
            direct_align,
            direct_mem_align,
            slow_prepare_polls,
            state: Arc::new(SpyState::default()),
        })
    }

    fn wrap_file(&self, name: &str, file: Box<dyn File>) -> Box<dyn File> {
        Box::new(SpyFile {
            name: name.to_string(),
            inner: file,
            direct_align: self.direct_align,
            direct_mem_align: self.direct_mem_align,
            state: self.state.clone(),
        })
    }
}

struct DelayedPending {
    polls_left: usize,
    inner: Box<dyn IoPending>,
}

impl IoPending for DelayedPending {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.polls_left > 0 {
            self.polls_left -= 1;
            return None;
        }
        self.inner.poll()
    }

    fn wait(&mut self, _timeout: Duration) {}
}

impl Dir for SpyDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name).map(|f| self.wrap_file(name, f))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.state.creates.fetch_add(1, Ordering::Relaxed);
        self.inner.create(name).map(|f| self.wrap_file(name, f))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn begin_sync(&self) -> Box<dyn IoPending> {
        self.inner.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.inner.open_subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn IoPending> {
        self.state.prepares.fetch_add(1, Ordering::Relaxed);
        let inner = self.inner.begin_prepare(name, len);
        if self.slow_prepare_polls > 0 {
            Box::new(DelayedPending {
                polls_left: self.slow_prepare_polls,
                inner,
            })
        } else {
            inner
        }
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn IoPending> {
        self.state.begin_renames.fetch_add(1, Ordering::Relaxed);
        let inner = self.inner.begin_rename(from, to);
        if self.slow_prepare_polls > 0 {
            Box::new(DelayedPending {
                polls_left: self.slow_prepare_polls,
                inner,
            })
        } else {
            inner
        }
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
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

struct SpyFile {
    name: String,
    inner: Box<dyn File>,
    direct_align: usize,
    direct_mem_align: usize,
    state: Arc<SpyState>,
}

impl File for SpyFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let before = {
            let mut slot = self.state.before_read.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|(target, _)| target == &self.name)
            {
                slot.take().map(|(_, hook)| hook)
            } else {
                None
            }
        };
        if let Some(hook) = before {
            hook();
        }
        let res = self.inner.read_at(offset, buf);
        let after = {
            let mut slot = self.state.after_read.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|(target, _)| target == &self.name)
            {
                slot.take().map(|(_, hook)| hook)
            } else {
                None
            }
        };
        if let Some(hook) = after {
            hook();
        }
        res
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_direct(offset, buf)
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align()
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.state.sync_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.state
            .file_syncs
            .lock()
            .unwrap()
            .push(self.name.clone());
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        if len == 0 {
            self.state
                .set_len_zeros
                .lock()
                .unwrap()
                .push(self.name.clone());
        }
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.begin_write_sync_from(offset, buf, 0, 0)
    }

    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        mut buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        let len = buf.len() - from;
        let data_addr = buf.as_ptr().addr() + from;
        let base_addr = buf.as_ptr().addr();
        self.state.async_writes.fetch_add(1, Ordering::Relaxed);
        self.state.async_calls.lock().unwrap().push(AsyncCall {
            offset,
            len,
            from,
            data_addr,
        });
        self.state.buf_addrs.lock().unwrap().push(base_addr);
        let _ = pad;
        // Pass only payload bytes to `SimFile` without shrinking allocation.
        buf.drain(..from);
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout);
    }

    fn writes_in_flight(&self) -> usize {
        self.inner.writes_in_flight()
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.inner.wait_ends_on_bell()
    }

    fn direct_align(&self) -> usize {
        self.direct_align
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn direct_mem_align(&self) -> usize {
        self.direct_mem_align
    }
}

#[test]
fn steady_state_lone_and_grouped_appends_require_at_most_two_durable_writes_and_zero_dir_syncs() {
    let (disk, _) = formatted_disk(101);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 32);
    let cfg = SegmentConfig {
        reuse_segments: 2,
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 16,
        max_in_flight_bytes: 4 << 20,
    };
    let (mut store, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert!(boot.batches.is_empty());

    // Pre-warm segment 1 off the append path so even the first batch pays zero
    // directory syncs on the append path.
    store.warm_spare();
    assert!(store.poll_spare());
    assert!(store.spare_ready());
    assert_eq!(store.counters().segments_zeroed, 1);
    assert_eq!(store.counters().write_through_bytes, shape.segment_bytes());

    let frames = make_frames(1, 0, 12, 128);

    // First lone batch activates segment 1 (spawning background prepare of seg 2).
    let before_c = store.counters().clone();
    let res = store.run_append_group(vec![frames[0].clone()]).unwrap();
    assert_eq!(res, vec![(1, DiskDone::Done)]);
    let after_c = store.counters().clone();
    assert_eq!(after_c.durable_writes - before_c.durable_writes, 2);
    assert_eq!(after_c.append_syncs - before_c.append_syncs, 2);
    assert_eq!(after_c.append_dir_syncs - before_c.append_dir_syncs, 0);
    assert_eq!(after_c.waited_for_segment - before_c.waited_for_segment, 0);
    assert_eq!(after_c.frame_writes - before_c.frame_writes, 1);
    assert_eq!(after_c.marks_alone - before_c.marks_alone, 1);

    // Steady-state lone batch inside segment 1: strictly 2 durable writes, 0 dir syncs.
    let before_d = disk.stats_in(LOG);
    let before_c = store.counters().clone();
    let res = store.run_append_group(vec![frames[1].clone()]).unwrap();
    assert_eq!(res, vec![(2, DiskDone::Done)]);
    let after_d = disk.stats_in(LOG);
    let after_c = store.counters().clone();
    assert_eq!(after_d.writes - before_d.writes, 2);
    assert_eq!(after_d.dir_syncs - before_d.dir_syncs, 0);
    assert_eq!(after_d.rewritten_sectors, 0);
    assert_eq!(after_c.durable_writes - before_c.durable_writes, 2);
    assert_eq!(after_c.data_syncs - before_c.data_syncs, 2);
    assert_eq!(after_c.dir_syncs - before_c.dir_syncs, 0);
    assert_eq!(after_c.append_dir_syncs - before_c.append_dir_syncs, 0);

    // k = 8 queued batches in one segment coalesce into 1 frame write + 1 mark = 2 durable writes.
    let before_d = disk.stats_in(LOG);
    let before_c = store.counters().clone();
    let batch_eight = frames[2..10].to_vec();
    let res = store.run_append_group(batch_eight).unwrap();
    let want: Vec<(u64, DiskDone)> = (3..=10).map(|n| (n, DiskDone::Done)).collect();
    assert_eq!(res, want);
    let after_d = disk.stats_in(LOG);
    let after_c = store.counters().clone();
    assert_eq!(after_d.writes - before_d.writes, 2);
    assert_eq!(after_d.dir_syncs - before_d.dir_syncs, 0);
    assert_eq!(after_d.rewritten_sectors, 0);
    assert_eq!(after_c.durable_writes - before_c.durable_writes, 2);
    assert_eq!(after_c.frame_writes - before_c.frame_writes, 1);
    assert_eq!(after_c.frames - before_c.frames, 8);
    assert_eq!(after_c.groups_submitted - before_c.groups_submitted, 1);
    assert_eq!(after_c.grouped_batches - before_c.grouped_batches, 8);
    assert_eq!(after_c.marks_alone - before_c.marks_alone, 1);
    assert_eq!(after_c.max_group_size, 8);
    assert_eq!(after_c.dir_syncs - before_c.dir_syncs, 0);
    assert_eq!(after_c.append_dir_syncs - before_c.append_dir_syncs, 0);

    // Plain read-only verification passes cleanly.
    let report = verify_segments(&*ReadOnlyDir::wrap(log), None).unwrap();
    assert!(report.is_clean(), "{:?}", report.findings);
    assert_eq!(report.batches_checked, 10);
}

#[test]
fn back_to_back_waves_share_completion_marks_and_acknowledge_in_order() {
    let (disk, _) = formatted_disk(102);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 64);
    let cfg = SegmentConfig {
        reuse_segments: 0,
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 2,
        max_in_flight_bytes: 4 << 20,
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    store.track_held();
    store.warm_spare();
    assert!(store.poll_spare());

    // 8 batches split by max_group_batches=2 -> 4 waves: W + 1 = 5 durable writes,
    // 3 shared head marks, 1 trailing standalone mark, 0 dir syncs.
    let frames = make_frames(1, 0, 8, 96);
    for (first, frame) in &frames {
        store.enqueue_append(*first, frame.clone()).unwrap();
    }
    assert_eq!(store.pending_append_count(), 8);
    assert_eq!(store.pending_append_bytes(), 8 * shape.unit());

    // Step 1: issues wave 1 (batches 1, 2). Nothing answered yet.
    let s1 = store.step_appends();
    assert!(s1.done.is_empty() && s1.active && !s1.waiting);
    // Step 2: settles wave 1, issues wave 2 (mark covering 1,2 + frames 3,4).
    let s2 = store.step_appends();
    assert!(s2.done.is_empty() && s2.active && !s2.waiting);
    // Step 3: settles wave 2 -> acknowledges 1,2! Issues wave 3 (mark 3,4 + frames 5,6).
    let s3 = store.step_appends();
    assert_eq!(s3.done, vec![(1, DiskDone::Done), (2, DiskDone::Done)]);
    assert_eq!(store.pending_append_count(), 6);
    // Step 4: settles wave 3 -> acknowledges 3,4! Issues wave 4 (mark 5,6 + frames 7,8).
    let s4 = store.step_appends();
    assert_eq!(s4.done, vec![(3, DiskDone::Done), (4, DiskDone::Done)]);
    assert_eq!(store.pending_append_count(), 4);
    // Step 5: settles wave 4 -> acknowledges 5,6! Issues standalone mark covering 7,8.
    let s5 = store.step_appends();
    assert_eq!(s5.done, vec![(5, DiskDone::Done), (6, DiskDone::Done)]);
    assert_eq!(store.pending_append_count(), 2);
    // Step 6: settles standalone mark -> acknowledges 7,8! Pipeline now idle.
    let s6 = store.step_appends();
    assert_eq!(s6.done, vec![(7, DiskDone::Done), (8, DiskDone::Done)]);
    assert!(!s6.active && !s6.waiting);
    assert!(!store.has_pending_appends());
    assert_eq!(store.pending_append_count(), 0);
    assert_eq!(store.pending_append_bytes(), 0);

    let c = store.counters();
    assert_eq!(c.durable_writes, 5);
    assert_eq!(c.append_syncs, 5);
    assert_eq!(c.frame_writes, 4);
    assert_eq!(c.frames, 8);
    assert_eq!(c.groups_submitted, 4);
    assert_eq!(c.grouped_batches, 8);
    assert_eq!(c.shared_marks, 3);
    assert_eq!(c.marks_alone, 1);
    assert_eq!(c.max_group_size, 2);
    assert_eq!(c.append_dir_syncs, 0);

    // Dynamic arrival while wave 1 is already in flight shares wave 1's mark too.
    let tail_h = header_of(&frames[7].1);
    let more = make_frames(9, tail_h.hash(), 3, 96);
    let before_dw = store.counters().durable_writes;
    let before_sm = store.counters().shared_marks;
    store.enqueue_append(more[0].0, more[0].1.clone()).unwrap();
    let d1 = store.step_appends();
    assert!(d1.done.is_empty() && d1.active);
    // Batches 10 and 11 arrive while batch 9 is in flight.
    store.enqueue_append(more[1].0, more[1].1.clone()).unwrap();
    store.enqueue_append(more[2].0, more[2].1.clone()).unwrap();
    let flushed = store.flush_appends();
    assert_eq!(
        flushed,
        vec![
            (9, DiskDone::Done),
            (10, DiskDone::Done),
            (11, DiskDone::Done),
        ]
    );
    assert_eq!(store.counters().durable_writes - before_dw, 3);
    assert_eq!(store.counters().shared_marks - before_sm, 1);

    drop(store);
    disk.crash();
    let (mut reopened, boot, stats) = SegmentStore::boot(log, disk.dir(META), shape).unwrap();
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.faulty, 0);
    assert_eq!(reopened.counters().start_steps, 0);
    let mut all = frames;
    all.extend(more);
    assert_acked_prefix_intact(&boot, &mut reopened, &all, all.len(), "shared marks");
}

#[test]
fn direct_aligned_writes_and_in_place_segment_reuse_avoid_staging_and_truncation() {
    for unit in [4096usize, 16384usize] {
        let (disk, _) = formatted_disk(200 + unit as u64);
        disk.set_write_unit(unit);
        disk.set_direct_align(unit);
        let spy = SpyDir::new(disk.dir(LOG), unit, unit);
        let shape = shape_for(&*spy, 12);
        assert_eq!(shape.unit(), unit);
        let cfg = SegmentConfig {
            reuse_segments: 2,
            data_sync_writes: true,
            max_in_flight: 16,
            max_group_batches: 4,
            max_in_flight_bytes: 32 * unit,
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();

        let frames = make_frames(1, 0, 20, 200);
        let res = store.run_append_group(frames[..12].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        assert_eq!(res.len(), 12);

        // Verify every async write satisfied direct offset, length, and memory alignment.
        let calls = spy.state.async_calls.lock().unwrap().clone();
        assert!(!calls.is_empty());
        for call in &calls {
            assert!(
                call.offset.is_multiple_of(unit as u64),
                "unit {unit}: unaligned offset {}",
                call.offset
            );
            assert!(
                call.len.is_multiple_of(unit),
                "unit {unit}: unaligned len {}",
                call.len
            );
            assert!(
                call.data_addr.is_multiple_of(unit),
                "unit {unit}: unaligned memory {:#x} (from {})",
                call.data_addr,
                call.from
            );
            assert!(
                call.offset + call.len as u64 <= shape.segment_bytes(),
                "unit {unit}: write ran past pre-sized segment"
            );
        }
        assert_eq!(
            store.counters().direct_writes,
            store.counters().durable_writes,
            "unit {unit}: every write must count as direct"
        );
        assert_eq!(
            spy.state.async_writes.load(Ordering::Relaxed),
            store.counters().durable_writes,
            "unit {unit}: async write count must match durable_writes"
        );
        assert_eq!(
            spy.state.creates.load(Ordering::Relaxed),
            0,
            "unit {unit}: segment files must come from prepare or pool rename"
        );
        assert_eq!(
            spy.state.sync_writes.load(Ordering::Relaxed),
            0,
            "unit {unit}: appends must not use synchronous write_at"
        );
        assert_eq!(disk.stats_in(LOG).rewritten_sectors, 0);

        // Release early segments: up to 2 are renamed to `.rpool` and zeroed in place
        // without calling `set_len(0)` on the pooled files.
        let mut reader = store.reader();
        assert_eq!(read_all_via_reader(&store, 1).unwrap().len(), 12);
        let first_read = reader.read(Lsn(1), 1, &mut |_, _| Ok(())).unwrap();
        assert_eq!(first_read, Lsn(2));

        release_through(&mut store, &frames[7].1);
        let pooled_before = store.pooled_segments();
        assert!(
            (1..=2).contains(&pooled_before),
            "unit {unit}: expected 1..=2 pooled segments, got {pooled_before}"
        );
        let zeros = spy.state.set_len_zeros.lock().unwrap().clone();
        let pool_names: Vec<String> = disk
            .dir(LOG)
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| pool_of(n).is_some())
            .collect();
        assert_eq!(pool_names.len(), pooled_before);
        for pname in &pool_names {
            let seq = pool_of(pname).unwrap();
            assert!(
                !zeros.contains(&segment_file(seq)) && !zeros.contains(pname),
                "unit {unit}: pooled segment {seq} must be zeroed in place without set_len(0)"
            );
            let raw = disk.read_file(LOG, pname).unwrap();
            assert_eq!(raw.len() as u64, shape.segment_bytes());
            assert!(raw.iter().all(|&b| b == 0));
        }

        // The reader that held an earlier segment must get OutOfRange once released.
        assert!(matches!(
            reader.read(Lsn(1), 1, &mut |_, _| Ok(())),
            Err(LogError::OutOfRange(Lsn(1)))
        ));

        // Append more batches to roll across segments and reuse the pooled file(s).
        let prepares_before = spy.state.prepares.load(Ordering::Relaxed);
        let renames_before = spy.state.begin_renames.load(Ordering::Relaxed);
        let res = store.run_append_group(frames[12..].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        let _ = store.poll_spare();
        assert!(
            store.counters().segments_reused >= 1,
            "unit {unit}: expected at least one reused segment"
        );
        assert!(
            spy.state.begin_renames.load(Ordering::Relaxed) > renames_before,
            "unit {unit}: expected begin_rename from pool"
        );
        // At least one roll was served by rename instead of begin_prepare.
        assert!(
            spy.state.prepares.load(Ordering::Relaxed) - prepares_before
                < store.counters().prepared,
            "unit {unit}"
        );
        assert_eq!(disk.stats_in(LOG).rewritten_sectors, 0);

        // Verify reused buffer kept same allocation on equal/smaller steady-state writes.
        let addrs = spy.state.buf_addrs.lock().unwrap();
        let unique: std::collections::BTreeSet<usize> = addrs.iter().copied().collect();
        assert!(
            unique.len() < addrs.len(),
            "unit {unit}: expected write_buf reuse across {} async writes",
            addrs.len()
        );

        let report = verify_segments(
            &*ReadOnlyDir::wrap(disk.dir(LOG)),
            Some(store.superblock_state()),
        )
        .unwrap();
        assert!(report.is_clean(), "unit {unit}: {:?}", report.findings);

        // Reboot with the same config and confirm surviving tail matches exactly.
        drop(store);
        disk.crash();
        let (mut reopened, boot, _) =
            SegmentStore::boot_with_config(disk.dir(LOG), disk.dir(META), shape, cfg).unwrap();
        assert_eq!(boot.batches.len(), 12);
        for (i, (first, frame)) in frames[8..].iter().enumerate() {
            assert_eq!(boot.batches[i].first, *first);
            assert!(boot.batches[i].intact);
            assert_eq!(
                reopened.run(DiskOp::Read { first: *first }),
                DiskDone::Read(Some(frame.clone()))
            );
        }
    }
}

#[test]
fn async_latency_and_slow_prepare_record_step_waits_without_early_ack() {
    let (disk, clock) = formatted_disk(303);
    let spy = SpyDir::with_slow_prepare(disk.dir(LOG), 1, 1, 2);
    let shape = shape_for(&*spy, 16);
    let cfg = SegmentConfig {
        reuse_segments: 0,
        data_sync_writes: true,
        max_in_flight: 8,
        max_group_batches: 4,
        max_in_flight_bytes: 1 << 20,
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(spy, disk.dir(META), shape, cfg).unwrap();
    disk.set_faults(Faults {
        latency: (500, 500),
        ..Faults::default()
    });

    let frames = make_frames(1, 0, 3, 64);
    for (first, frame) in &frames {
        store.enqueue_append(*first, frame.clone()).unwrap();
    }
    let mut acked = Vec::new();
    let mut saw_wait = false;
    for _ in 0..64 {
        let step = store.step_appends();
        acked.extend(step.done);
        if !step.active {
            break;
        }
        if step.waiting {
            saw_wait = true;
            assert!(acked.is_empty(), "must not ack while write/prepare waits");
            clock.advance(250);
        }
    }
    assert!(saw_wait);
    assert!(store.counters().step_waits >= 3);
    assert_eq!(store.counters().waited_for_segment, 1);
    assert_eq!(store.counters().append_dir_syncs, 1);
    assert_eq!(
        acked,
        vec![
            (1, DiskDone::Done),
            (2, DiskDone::Done),
            (3, DiskDone::Done),
        ]
    );
}

#[test]
fn crash_matrix_across_grouped_writes_marks_and_rolls_never_loses_acknowledged_batches() {
    let all = make_frames(1, 0, 14, 160);
    let modes = [
        ("clean", Faults::default()),
        (
            "torn_sectors",
            Faults {
                crash_keep: (1, 3),
                crash_tear: (1, 2),
                crash_scramble: (1, 2),
                ..Faults::default()
            },
        ),
        (
            "torn_blocks",
            Faults {
                crash_keep: (1, 4),
                crash_tear: (1, 1),
                crash_tear_block: (1, 2),
                ..Faults::default()
            },
        ),
    ];

    for (mode_name, faults) in modes {
        for seed in 0..seeds().min(12) {
            for stop in 0..24usize {
                let (disk, _) = formatted_disk(4_000 + seed * 100 + stop as u64);
                let log = disk.dir(LOG);
                let shape = shape_for(&*log, 12);
                let cfg = SegmentConfig {
                    reuse_segments: 2,
                    data_sync_writes: true,
                    max_in_flight: 16,
                    max_group_batches: 3,
                    max_in_flight_bytes: 1 << 20,
                };
                let (mut store, _, _) =
                    SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg)
                        .unwrap();

                // Seed two acknowledged batches and a trusted superblock commit point.
                let init = store.run_append_group(all[..2].to_vec()).unwrap();
                assert_eq!(init, vec![(1, DiskDone::Done), (2, DiskDone::Done)]);
                let h2 = header_of(&all[1].1);
                assert_eq!(
                    store.run(DiskOp::Superblock(superblock_at(&h2, false))),
                    DiskDone::Done
                );

                for (first, frame) in &all[2..] {
                    store.enqueue_append(*first, frame.clone()).unwrap();
                }
                let mut acked = 2usize;
                let mut finished = false;
                for _ in 0..stop {
                    let step = store.step_appends();
                    for (first, done) in step.done {
                        assert_eq!(done, DiskDone::Done);
                        assert_eq!(first, (acked + 1) as u64, "out-of-order ack");
                        acked += 1;
                    }
                    if !step.active {
                        finished = true;
                        break;
                    }
                }
                drop(store);
                disk.set_faults(faults.clone());
                disk.crash();
                disk.set_faults(zero_latency_faults());

                let ctx = format!("{mode_name} seed={seed} stop={stop} acked={acked}");
                let (mut recovered, boot, _) =
                    SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg)
                        .unwrap_or_else(|e| panic!("{ctx}: boot failed: {e}"));
                assert_acked_prefix_intact(&boot, &mut recovered, &all, acked, &ctx);

                // Even if an out-of-order tear left an open unacknowledged tail,
                // truncating to the acknowledged prefix restores a clean log.
                if boot.batches.last().is_some_and(|b| !b.intact) {
                    assert_eq!(
                        recovered.run(DiskOp::Truncate {
                            after: acked as u64,
                        }),
                        DiskDone::Done,
                        "{ctx}"
                    );
                    let report = verify_segments(&*ReadOnlyDir::wrap(log), None).unwrap();
                    assert!(report.is_clean(), "{ctx}: {:?}", report.findings);
                }
                if finished {
                    break;
                }
            }
        }
    }

    // Process crash (cache kept) followed by boot and then power loss keeps every
    // acknowledged batch durable on the medium.
    let (disk, _) = formatted_disk(4_999);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 16);
    let cfg = SegmentConfig {
        data_sync_writes: true,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    store.warm_spare();
    assert!(store.poll_spare());
    for (first, frame) in &all[..6] {
        store.enqueue_append(*first, frame.clone()).unwrap();
    }
    let _ = store.step_appends(); // issue frame write (in cache, unsynced)
    drop(store);
    disk.crash_process();
    let (_, boot_after_proc, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    disk.crash();
    let (mut after_power, boot_after_power, _) =
        SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
    assert_eq!(boot_after_power.batches, boot_after_proc.batches);
    for b in &boot_after_power.batches {
        assert!(b.intact);
        assert_eq!(
            after_power.run(DiskOp::Read { first: b.first }),
            DiskDone::Read(Some(all[(b.first - 1) as usize].1.clone()))
        );
    }
}

#[test]
fn crash_matrix_across_segment_release_pooling_zero_fill_and_pool_hygiene() {
    let all = make_frames(1, 0, 16, 140);
    for seed in 0..seeds().min(12) {
        for stop in 0..16usize {
            let (disk, _) = formatted_disk(6_000 + seed * 100 + stop as u64);
            let log = disk.dir(LOG);
            let shape = shape_for(&*log, 10);
            let cfg = SegmentConfig {
                reuse_segments: 2,
                data_sync_writes: true,
                max_in_flight: 16,
                max_group_batches: 2,
                max_in_flight_bytes: 1 << 20,
            };
            let (mut store, _, _) =
                SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
            let res = store.run_append_group(all[..12].to_vec()).unwrap();
            assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
            let h9 = header_of(&all[8].1);
            assert_eq!(
                store.run(DiskOp::Superblock(superblock_at(&h9, true))),
                DiskDone::Done
            );

            let mut pending = store.begin(DiskOp::Release { upto: 9 });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done);
                    finished = true;
                    break;
                }
            }
            drop(store);
            disk.set_faults(Faults {
                crash_keep: (1, 3),
                crash_tear: (1, 2),
                crash_tear_block: (1, 3),
                ..Faults::default()
            });
            disk.crash();
            disk.set_faults(zero_latency_faults());

            let (mut reopened, boot, _) =
                SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg)
                    .unwrap_or_else(|e| panic!("seed {seed} stop {stop}: {e}"));
            assert_eq!(boot.batches.len(), 3, "seed {seed} stop {stop}");
            for (i, (first, frame)) in all[9..12].iter().enumerate() {
                assert_eq!(boot.batches[i].first, *first);
                assert!(boot.batches[i].intact);
                assert_eq!(
                    reopened.run(DiskOp::Read { first: *first }),
                    DiskDone::Read(Some(frame.clone()))
                );
            }
            // Any `.rpool` file kept after reboot must be full-length and all-zero.
            for name in log.list().unwrap() {
                if pool_of(&name).is_some() {
                    let bytes = disk.read_file(LOG, &name).unwrap();
                    assert_eq!(bytes.len() as u64, shape.segment_bytes());
                    assert!(
                        bytes.iter().all(|&b| b == 0),
                        "dirty pool file kept: {name}"
                    );
                }
            }
            // Appending more continues cleanly through any reused or fresh segments.
            let more = reopened.run_append_group(all[12..].to_vec()).unwrap();
            assert!(more.iter().all(|(_, d)| *d == DiskDone::Done));
            let report = verify_segments(
                &*ReadOnlyDir::wrap(log.clone()),
                Some(reopened.superblock_state()),
            )
            .unwrap();
            assert!(report.is_clean(), "{:?}", report.findings);
            if finished {
                break;
            }
        }
    }

    // Dirty, short, duplicate-seq, and excess `.rpool` files are scrubbed on boot;
    // clean zeroed `.rpool` files up to `reuse_segments` are adopted.
    let (disk, _) = formatted_disk(6_999);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 8);
    let seg_bytes = shape.segment_bytes() as usize;
    let (mut store, _, _) = SegmentStore::boot(log.clone(), disk.dir(META), shape).unwrap();
    assert_eq!(
        store.run(DiskOp::Append {
            first: 1,
            frame: all[0].1.clone(),
        }),
        DiskDone::Done
    );
    drop(store);

    let write_pool = |seq: u64, data: &[u8]| {
        let mut f = log.create(&pool_file(seq)).unwrap();
        f.write_at(0, data).unwrap();
        f.sync().unwrap();
    };
    write_pool(1, &vec![0u8; seg_bytes]); // duplicate of live segment 1
    let mut dirty = vec![0u8; seg_bytes];
    dirty[shape.unit() + 17] = 0x5a;
    write_pool(5, &dirty); // non-zero (mid-zero-fill crash)
    write_pool(6, &vec![0u8; shape.unit()]); // wrong length
    write_pool(7, &vec![0u8; seg_bytes]); // clean #1 -> kept
    write_pool(8, &vec![0u8; seg_bytes]); // clean #2 -> excess when reuse=1
    log.sync().unwrap();

    let cfg = SegmentConfig {
        reuse_segments: 1,
        ..SegmentConfig::default()
    };
    let (store, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert_eq!(boot.batches.len(), 1);
    assert_eq!(store.pooled_segments(), 1);
    let left_pools: Vec<u64> = log
        .list()
        .unwrap()
        .iter()
        .filter_map(|n| pool_of(n))
        .collect();
    assert_eq!(left_pools, vec![7]);
    drop(store);

    // Reopening with default `boot()` (`reuse_segments == 0`) reclaims all `.rpool` files.
    let (store, boot, _) = SegmentStore::boot(log.clone(), disk.dir(META), shape).unwrap();
    assert_eq!(boot.batches.len(), 1);
    assert_eq!(store.pooled_segments(), 0);
    assert!(log.list().unwrap().iter().all(|n| pool_of(n).is_none()));
}

#[test]
fn flipped_bits_and_mid_group_truncation_recover_and_repair_cleanly() {
    let (disk, _) = formatted_disk(701);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 16);
    let unit = shape.unit() as u64;
    let cfg = SegmentConfig {
        data_sync_writes: true,
        max_in_flight: 8,
        max_group_batches: 4,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    let frames = make_frames(1, 0, 4, 200);
    let res = store.run_append_group(frames.clone()).unwrap();
    assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
    drop(store);

    // Segment 1 layout: unit 0 header, unit 1 head mark, units 2..6 frames 1..4, unit 6 cover mark.
    let seg1 = segment_file(1);

    // 1. Flip a body bit in frame 2 (unit 3): frames 1, 3, 4 remain intact; frame 2 keeps header.
    assert!(disk.corrupt(LOG, &seg1, 3 * unit + 64, 0x04));
    let (mut store, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert_eq!(
        boot.batches
            .iter()
            .map(|b| (b.first, b.header.is_some(), b.intact))
            .collect::<Vec<_>>(),
        vec![
            (1, true, true),
            (2, true, false),
            (3, true, true),
            (4, true, true),
        ]
    );
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 2,
            frame: frames[1].1.clone(),
        }),
        DiskDone::Done
    );
    drop(store);

    // 2. Flip a header byte in frame 3 (unit 4): header is recovered from cover mark's copy.
    assert!(disk.corrupt(LOG, &seg1, 4 * unit + 2, 0x80));
    let (mut store, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert_eq!(boot.batches[2].first, 3);
    assert_eq!(boot.batches[2].header, Some(header_of(&frames[2].1)));
    assert!(!boot.batches[2].intact);
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 3,
            frame: frames[2].1.clone(),
        }),
        DiskDone::Done
    );
    drop(store);

    // 3. Corrupt the covering mark (unit 6): tail rule (`U != 0`) keeps all 4 acknowledged batches.
    assert!(disk.corrupt(LOG, &seg1, 6 * unit + 12, 0x01));
    let (mut store, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert_acked_prefix_intact(&boot, &mut store, &frames, 4, "corrupt cover mark");

    // 4. Truncate strictly inside the grouped write (keep 1..=2, drop 3..=4) and append replacement.
    assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Done);
    let h2 = header_of(&frames[1].1);
    let (alt3, _) = multi_record_frame(3, h2.hash(), &[b"alt-three-a", b"alt-three-b"]);
    let res = store.run_append_group(vec![(3, alt3.clone())]).unwrap();
    assert_eq!(res, vec![(3, DiskDone::Done)]);
    drop(store);
    disk.crash();

    let (mut reopened, boot, _) = SegmentStore::boot(log.clone(), disk.dir(META), shape).unwrap();
    assert_eq!(
        boot.batches
            .iter()
            .map(|b| (b.first, b.intact))
            .collect::<Vec<_>>(),
        vec![(1, true), (2, true), (3, true)]
    );
    assert_eq!(
        reopened.run(DiskOp::Read { first: 3 }),
        DiskDone::Read(Some(alt3))
    );
    let report = verify_segments(&*ReadOnlyDir::wrap(log), None).unwrap();
    assert!(report.is_clean(), "{:?}", report.findings);
}

#[test]
fn backward_compatible_round_trip_between_default_and_configured_store() {
    let (disk, _) = formatted_disk(801);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 12);
    let frames = make_frames(1, 0, 14, 100);

    // Create initial directory with plain `SegmentStore::boot` and single `DiskOp::Append`.
    let (mut legacy, _, _) = SegmentStore::boot(log.clone(), disk.dir(META), shape).unwrap();
    for (first, frame) in &frames[..4] {
        assert_eq!(
            legacy.run(DiskOp::Append {
                first: *first,
                frame: frame.clone(),
            }),
            DiskDone::Done
        );
    }
    drop(legacy);

    // Reopen with pooling, data-sync writes, and grouping enabled.
    let cfg = SegmentConfig {
        reuse_segments: 2,
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 4,
        max_in_flight_bytes: 1 << 20,
    };
    let (mut fast, boot, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    assert_eq!(boot.batches.len(), 4);
    let res = fast.run_append_group(frames[4..10].to_vec()).unwrap();
    assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
    release_through(&mut fast, &frames[2].1);
    assert_eq!(fast.pooled_segments(), 1);
    let res = fast.run_append_group(frames[10..].to_vec()).unwrap();
    assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
    drop(fast);

    // Reopen again with plain `SegmentStore::boot` (default config).
    let (mut plain, boot, _) = SegmentStore::boot(log.clone(), disk.dir(META), shape).unwrap();
    assert_eq!(boot.batches.len(), 11);
    for (i, (first, frame)) in frames[3..].iter().enumerate() {
        assert_eq!(boot.batches[i].first, *first);
        assert!(boot.batches[i].intact);
        assert_eq!(
            plain.run(DiskOp::Read { first: *first }),
            DiskDone::Read(Some(frame.clone()))
        );
    }
    assert!(log.list().unwrap().iter().all(|n| pool_of(n).is_none()));
    let report = verify_segments(&*ReadOnlyDir::wrap(log), Some(plain.superblock_state())).unwrap();
    assert!(report.is_clean(), "{:?}", report.findings);
}

#[test]
fn failed_write_sync_mark_and_pool_steps_poison_store_without_retry() {
    let frames = make_frames(1, 0, 14, 128);

    // Case 1: write failure on frame write.
    // Case 2: sync failure on frame write.
    // Case 3: sync failure on standalone cover mark.
    // Case 4: sync failure on shared head mark covering wave 1 and carrying wave 2.
    for case in 0..4u32 {
        let (disk, _) = formatted_disk(900 + u64::from(case));
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 32);
        let cfg = SegmentConfig {
            data_sync_writes: true,
            max_in_flight: 16,
            max_group_batches: if case == 3 { 2 } else { 4 },
            ..SegmentConfig::default()
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        assert_eq!(
            store.run_append_group(frames[..1].to_vec()).unwrap(),
            vec![(1, DiskDone::Done)]
        );

        let batch = if case == 3 {
            &frames[1..5]
        } else {
            &frames[1..4]
        };
        for (first, frame) in batch {
            store.enqueue_append(*first, frame.clone()).unwrap();
        }
        let outcomes = match case {
            0 => {
                disk.fail_next_writes_in(LOG, 1);
                store.flush_appends()
            }
            1 => {
                disk.fail_next_syncs_in(LOG, 1);
                store.flush_appends()
            }
            2 | 3 => {
                // Step 1 issues wave 1; `SimDisk` draws sync failure during
                // `begin_write_sync`, so arming now fails write 2 (cover or shared mark).
                let s1 = store.step_appends();
                assert!(s1.done.is_empty() && s1.active);
                disk.fail_next_syncs_in(LOG, 1);
                store.flush_appends()
            }
            _ => Vec::new(),
        };
        assert!(store.stopped(), "case {case}: store must stop");
        assert_eq!(store.stats().failed, 1, "case {case}");
        let expected_fail: Vec<(u64, DiskDone)> =
            batch.iter().map(|(f, _)| (*f, DiskDone::Failed)).collect();
        assert_eq!(
            outcomes, expected_fail,
            "case {case}: all unacked batches must fail in FIFO order without early ack"
        );

        // Zero retries and zero further disk calls once stopped.
        let frozen = disk.stats_in(LOG);
        assert!(
            store
                .enqueue_append(frames[5].0, frames[5].1.clone())
                .is_err()
        );
        assert!(store.step_appends().done.is_empty());
        assert_eq!(
            store.run_append_group(vec![frames[5].clone()]).unwrap(),
            vec![(frames[5].0, DiskDone::Failed)]
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: frames[5].0,
                frame: frames[5].1.clone(),
            }),
            DiskDone::Failed
        );
        assert_eq!(disk.stats_in(LOG), frozen, "case {case}: must not retry");
        assert_eq!(store.stats().failed, 1, "case {case}");

        // Reboot never loses batch 1 (and in cases 2/3 wave 1's durable frames are intact).
        drop(store);
        disk.crash();
        let (mut reopened, boot, _) = SegmentStore::boot(log, disk.dir(META), shape).unwrap();
        let min_intact = match case {
            2 => 4,
            3 => 3,
            _ => 1,
        };
        assert_acked_prefix_intact(
            &boot,
            &mut reopened,
            &frames,
            min_intact,
            &format!("case {case}"),
        );
    }

    // Pool failure cases during `Release`: rename, dir_sync, zero-fill write, zero-fill sync.
    for pool_case in 0..4u32 {
        let (disk, _) = formatted_disk(950 + u64::from(pool_case));
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 10);
        let cfg = SegmentConfig {
            reuse_segments: 2,
            data_sync_writes: true,
            max_group_batches: 2,
            ..SegmentConfig::default()
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        let res = store.run_append_group(frames[..8].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        let h4 = header_of(&frames[3].1);
        assert_eq!(
            store.run(DiskOp::Superblock(superblock_at(&h4, true))),
            DiskDone::Done
        );
        match pool_case {
            0 => disk.fail_next_renames_in(LOG, 1),
            1 => disk.fail_next_dir_syncs_in(LOG, 1),
            2 => disk.fail_next_writes_in(LOG, 1),
            _ => disk.fail_next_syncs_in(LOG, 1),
        }
        assert_eq!(
            store.run(DiskOp::Release { upto: 4 }),
            DiskDone::Failed,
            "pool_case {pool_case}"
        );
        assert!(store.stopped(), "pool_case {pool_case}");
        assert_eq!(
            store.pooled_segments(),
            0,
            "pool_case {pool_case}: failed pool step must not admit segment to pool"
        );
        let frozen = disk.stats_in(LOG);
        assert_eq!(store.run(DiskOp::Release { upto: 4 }), DiskDone::Failed);
        assert_eq!(disk.stats_in(LOG), frozen, "pool_case {pool_case}");
        drop(store);
        disk.crash();
        let (_, boot, _) = SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
        assert_eq!(boot.batches.len(), 4, "pool_case {pool_case}");
        assert!(boot.batches.iter().all(|b| b.intact));
    }

    // Failed `dir_sync` during background pool `begin_rename` halts on roll without retry.
    let (disk, _) = formatted_disk(980);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 10);
    let cfg = SegmentConfig {
        reuse_segments: 2,
        data_sync_writes: true,
        max_group_batches: 2,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    let res = store.run_append_group(frames[..6].to_vec()).unwrap();
    assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
    // Segment 1 holds batches 1..=4 (10-unit segments, max_group_batches = 2).
    release_through(&mut store, &frames[3].1);
    assert!(store.pooled_segments() >= 1);
    // Rolling onto segment 3 triggers `begin_rename` for segment 4; fail its dir sync,
    // and append through batch 14 so batch 13 must roll onto segment 4 and halt.
    disk.fail_next_dir_syncs_in(LOG, 1);
    let res = store.run_append_group(frames[6..14].to_vec()).unwrap();
    assert!(store.stopped());
    assert!(res.iter().any(|(_, d)| *d == DiskDone::Failed));
    let acked_count = 6 + res.iter().take_while(|(_, d)| *d == DiskDone::Done).count();
    let frozen = disk.stats_in(LOG);
    assert!(store.step_appends().done.is_empty());
    assert_eq!(disk.stats_in(LOG), frozen);
    drop(store);
    disk.crash();
    let (mut reopened, boot, _) = SegmentStore::boot(log, disk.dir(META), shape).unwrap();
    let kept = &frames[4..acked_count];
    assert!(boot.batches.len() >= kept.len());
    for (i, (first, frame)) in kept.iter().enumerate() {
        assert_eq!(boot.batches[i].first, *first);
        assert!(boot.batches[i].intact);
        assert_eq!(
            reopened.run(DiskOp::Read { first: *first }),
            DiskDone::Read(Some(frame.clone()))
        );
    }

    // Hung async write holds pipeline in `waiting == true` without acknowledging.
    let (disk, _) = formatted_disk(990);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 16);
    let cfg = SegmentConfig {
        data_sync_writes: true,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
    store.warm_spare();
    assert!(store.poll_spare());
    disk.hang_next_write_syncs_in(LOG, 1);
    store
        .enqueue_append(frames[0].0, frames[0].1.clone())
        .unwrap();
    let s1 = store.step_appends();
    assert!(s1.active && s1.done.is_empty());
    let s2 = store.step_appends();
    assert!(s2.active && s2.waiting && s2.done.is_empty());
    assert_eq!(store.counters().step_waits, 1);
    assert!(!store.stopped());
}

#[test]
fn bounded_queue_memory_budget_and_validation_never_poison_store() {
    let (disk, _) = formatted_disk(1001);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 16);
    let unit = shape.unit();

    // Config validation rejects zero or sub-unit bounds.
    for bad in [
        SegmentConfig {
            max_in_flight: 0,
            ..SegmentConfig::default()
        },
        SegmentConfig {
            max_group_batches: 0,
            ..SegmentConfig::default()
        },
        SegmentConfig {
            max_in_flight_bytes: unit - 1,
            ..SegmentConfig::default()
        },
    ] {
        let err = match SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, bad) {
            Ok(_) => panic!("expected config rejection for {bad:?}"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    let cfg = SegmentConfig {
        data_sync_writes: true,
        max_in_flight: 3,
        max_group_batches: 2,
        max_in_flight_bytes: 2 * unit,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
    let frames = make_frames(1, 0, 12, 128);

    // Invalid frames are rejected without stopping the store.
    assert_eq!(
        store
            .enqueue_append(2, frames[1].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        store
            .enqueue_append(1, frames[0].1.slice(..20))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let oversized = make_frames(1, 0, 1, 3 * unit);
    assert_eq!(
        store
            .enqueue_append(1, oversized[0].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(!store.stopped());

    // Memory cap (2 * unit) triggers WouldBlock on 3rd 1-unit frame without poisoning.
    store.enqueue_append(1, frames[0].1.clone()).unwrap();
    store.enqueue_append(2, frames[1].1.clone()).unwrap();
    assert_eq!(store.pending_append_bytes(), 2 * unit);
    assert_eq!(
        store
            .enqueue_append(3, frames[2].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!store.stopped());
    assert_eq!(
        store.flush_appends(),
        vec![(1, DiskDone::Done), (2, DiskDone::Done)]
    );

    // Broken parent hash rejected without poisoning.
    let bad_chain = make_frames(3, 0xdead_beef, 1, 64);
    assert_eq!(
        store
            .enqueue_append(3, bad_chain[0].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(!store.stopped());

    // `run_append_group` streams 10 remaining batches cleanly within the tight caps.
    let res = store.run_append_group(frames[2..].to_vec()).unwrap();
    let want: Vec<(u64, DiskDone)> = (3..=12).map(|n| (n, DiskDone::Done)).collect();
    assert_eq!(res, want);
    assert!(!store.has_pending_appends());
    assert!(store.counters().max_group_size <= 2);

    // Verify `max_in_flight` slot cap too when byte budget has room.
    let cfg_slots = SegmentConfig {
        data_sync_writes: true,
        max_in_flight: 2,
        max_group_batches: 2,
        max_in_flight_bytes: 16 * unit,
        ..SegmentConfig::default()
    };
    drop(store);
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg_slots).unwrap();
    let tail_h = header_of(&frames[11].1);
    let extra = make_frames(13, tail_h.hash(), 3, 64);
    store.enqueue_append(13, extra[0].1.clone()).unwrap();
    store.enqueue_append(14, extra[1].1.clone()).unwrap();
    assert_eq!(
        store
            .enqueue_append(15, extra[2].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        store.flush_appends(),
        vec![(13, DiskDone::Done), (14, DiskDone::Done)]
    );
}

#[test]
fn write_unit_portability_across_page_sizes() {
    for unit in [4096usize, 8192usize, 16384usize, 65536usize] {
        let (disk, _) = formatted_disk(1100 + unit as u64);
        disk.set_write_unit(unit);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 12);
        assert_eq!(shape.unit(), unit);
        let cfg = SegmentConfig {
            reuse_segments: 1,
            data_sync_writes: true,
            max_in_flight: 16,
            max_group_batches: 3,
            max_in_flight_bytes: 32 * unit,
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 16, 256);
        let res = store.run_append_group(frames[..7].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        assert!(
            log.list()
                .unwrap()
                .iter()
                .filter(|n| segment_of(n).is_some())
                .count()
                >= 2
        );
        // Segment 1 holds batches 1..=6 (two waves of 3 units in a 12-unit segment).
        release_through(&mut store, &frames[5].1);
        assert_eq!(store.pooled_segments(), 1, "unit {unit}");
        let res = store.run_append_group(frames[7..].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        let _ = store.poll_spare();
        assert!(store.counters().segments_reused >= 1, "unit {unit}");
        assert_eq!(disk.stats_in(LOG).rewritten_sectors, 0);
        drop(store);
        disk.crash();
        let (mut reopened, boot, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        assert_eq!(boot.batches.len(), 10, "unit {unit}");
        for (i, (first, frame)) in frames[6..].iter().enumerate() {
            assert_eq!(boot.batches[i].first, *first, "unit {unit}");
            assert!(boot.batches[i].intact, "unit {unit}");
            assert_eq!(
                reopened.run(DiskOp::Read { first: *first }),
                DiskDone::Read(Some(frame.clone())),
                "unit {unit}"
            );
        }
        let report =
            verify_segments(&*ReadOnlyDir::wrap(log), Some(reopened.superblock_state())).unwrap();
        assert!(report.is_clean(), "unit {unit}: {:?}", report.findings);
    }
}

#[test]
fn segment_reader_mid_batch_release_and_pool_zero_returns_out_of_range_or_none_never_corrupt() {
    let cfg = SegmentConfig {
        reuse_segments: 2,
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 4,
        max_in_flight_bytes: 2 * 1024 * 1024,
    };

    // Case 1: reader resolves `1.rseg` (holding 1..=3) while probing LSN 4;
    // before `read_at` runs, `Release { upto: 3 }` moves `1.rseg` into `.rpool`
    // and zeroes it in place (`start = 4`). Must return `Ok(Lsn(4))`, never `Corrupt`.
    {
        let (disk, _) = formatted_disk(1201);
        let spy = SpyDir::new(disk.dir(LOG), 4096, 4096);
        let shape = shape_for(&*spy, 12);
        let (mut store, _, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 3, 64);
        assert_eq!(
            store.run_append_group(frames.clone()).unwrap(),
            vec![
                (1, DiskDone::Done),
                (2, DiskDone::Done),
                (3, DiskDone::Done)
            ]
        );
        let enter = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let enter_r = enter.clone();
        let done_r = done.clone();
        *spy.state.before_read.lock().unwrap() = Some((
            segment_file(1),
            Box::new(move || {
                enter_r.wait();
                done_r.wait();
            }),
        ));
        let mut reader = store.reader();
        let res = std::thread::scope(|s| {
            let handle = s.spawn(move || {
                let mut rows = Vec::new();
                let next = reader.read(Lsn(4), 10, &mut |lsn, rec| {
                    rows.push((lsn.0, rec.to_vec()));
                    Ok(())
                })?;
                Ok::<_, LogError>((next, rows))
            });
            enter.wait();
            release_through(&mut store, &frames[2].1);
            assert_eq!(store.pooled_segments(), 1);
            done.wait();
            handle.join().unwrap()
        });
        assert_eq!(res.unwrap(), (Lsn(4), Vec::new()));
    }

    // Cases 2 and 3: reader passes `read()`'s loop-top `start` check for LSN 1;
    // release + in-place pool zero runs either before `read_at` (`Bad`) or
    // after `read_at` (`Hit`). Both must report `OutOfRange(Lsn(1))`.
    for after in [false, true] {
        let (disk, _) = formatted_disk(if after { 1203 } else { 1202 });
        let spy = SpyDir::new(disk.dir(LOG), 4096, 4096);
        let shape = shape_for(&*spy, 12);
        let (mut store, _, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 3, 64);
        let out = store.run_append_group(frames.clone()).unwrap();
        assert!(out.iter().all(|(_, d)| *d == DiskDone::Done));

        let enter = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let enter_r = enter.clone();
        let done_r = done.clone();
        let hook: ReadHook = Box::new(move || {
            enter_r.wait();
            done_r.wait();
        });
        if after {
            *spy.state.after_read.lock().unwrap() = Some((segment_file(1), hook));
        } else {
            *spy.state.before_read.lock().unwrap() = Some((segment_file(1), hook));
        }
        let mut reader = store.reader();
        let err = std::thread::scope(|s| {
            let handle = s.spawn(move || reader.read(Lsn(1), 10, &mut |_, _| Ok(())));
            enter.wait();
            release_through(&mut store, &frames[2].1);
            assert_eq!(store.pooled_segments(), 1);
            done.wait();
            handle.join().unwrap()
        })
        .unwrap_err();
        assert!(
            matches!(err, LogError::OutOfRange(Lsn(1))),
            "after={after}: got {err:?}"
        );
    }

    // Case 4: reader probes LSN 2 when only batch 1 exists (`Got::Nothing`),
    // while `Release { upto: 3 }` advances `start` to 4 mid-`batch()`.
    {
        let (disk, _) = formatted_disk(1204);
        let spy = SpyDir::new(disk.dir(LOG), 4096, 4096);
        let shape = shape_for(&*spy, 12);
        let (mut store, _, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 1, 64);
        assert_eq!(
            store.run_append_group(frames).unwrap(),
            vec![(1, DiskDone::Done)]
        );
        let enter = Arc::new(Barrier::new(2));
        let done = Arc::new(Barrier::new(2));
        let enter_r = enter.clone();
        let done_r = done.clone();
        *spy.state.after_read.lock().unwrap() = Some((
            segment_file(1),
            Box::new(move || {
                enter_r.wait();
                done_r.wait();
            }),
        ));
        let mut reader = store.reader();
        let err = std::thread::scope(|s| {
            let handle = s.spawn(move || reader.read(Lsn(2), 10, &mut |_, _| Ok(())));
            enter.wait();
            assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Done);
            done.wait();
            handle.join().unwrap()
        })
        .unwrap_err();
        assert!(matches!(err, LogError::OutOfRange(Lsn(2))), "got {err:?}");
    }

    // Case 5: cached reader holds `cur = seg 1` across release, in-place zero,
    // and pool reuse into a later segment.
    {
        let (disk, _) = formatted_disk(1205);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 8);
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 12, 64);
        let res = store.run_append_group(frames[..4].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        let mut cached = store.reader();
        let mut cached_across_reuse = store.reader();
        let mut got = Vec::new();
        assert_eq!(
            cached
                .read(Lsn(1), 1, &mut |lsn, _| {
                    got.push(lsn.0);
                    Ok(())
                })
                .unwrap(),
            Lsn(2)
        );
        assert_eq!(got, vec![1]);
        assert_eq!(
            cached_across_reuse
                .read(Lsn(1), 1, &mut |_, _| Ok(()))
                .unwrap(),
            Lsn(2)
        );

        // `frame_fits(1, units, 8)` holds 3 single-unit frames per segment, so
        // 1..=4 spans segments 1 and 2 and releasing through 4 pools both.
        release_through(&mut store, &frames[3].1);
        assert_eq!(store.pooled_segments(), 2);
        assert_eq!(cached.read(Lsn(5), 4, &mut |_, _| Ok(())).unwrap(), Lsn(5));
        let res = store.run_append_group(frames[4..].to_vec()).unwrap();
        assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
        assert!(store.counters().segments_reused >= 1);
        for reader in [&mut cached, &mut cached_across_reuse] {
            assert!(matches!(
                reader.read(Lsn(1), 1, &mut |_, _| Ok(())),
                Err(LogError::OutOfRange(Lsn(1)))
            ));
            let mut tail = Vec::new();
            let next = reader
                .read(Lsn(5), 20, &mut |lsn, _| {
                    tail.push(lsn.0);
                    Ok(())
                })
                .unwrap();
            assert_eq!(next, Lsn(13));
            assert_eq!(tail, (5..=12).collect::<Vec<_>>());
        }
    }
}

#[test]
fn sync_mode_issue_write_error_fails_all_pending_and_mid_sync_enable_does_not_livelock() {
    // Part A: wave-1 synchronous `issue_write` error fails carried + queued batches in FIFO order.
    {
        let (disk, _) = formatted_disk(1210);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 16);
        let cfg = SegmentConfig {
            reuse_segments: 0,
            data_sync_writes: false,
            max_in_flight: 8,
            max_group_batches: 2,
            max_in_flight_bytes: 1024 * 1024,
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        store.warm_spare();
        assert!(store.poll_spare());
        let frames = make_frames(1, 0, 3, 64);
        for (first, frame) in &frames {
            store.enqueue_append(*first, frame.clone()).unwrap();
        }
        disk.fail_next_writes_in(LOG, 1);
        let step = store.step_appends();
        assert!(store.stopped());
        assert!(!step.active && !step.waiting);
        assert_eq!(
            step.done,
            vec![
                (1, DiskDone::Failed),
                (2, DiskDone::Failed),
                (3, DiskDone::Failed),
            ]
        );
        let frozen = disk.stats_in(LOG);
        assert!(store.step_appends().done.is_empty());
        assert_eq!(disk.stats_in(LOG), frozen);
        drop(store);
        disk.crash();
        let (_, boot, _) = SegmentStore::boot(log, disk.dir(META), shape).unwrap();
        assert!(boot.batches.is_empty());
    }

    // Part B: wave-2 shared-mark synchronous `issue_write` error fails covered + carried + queued.
    {
        let (disk, _) = formatted_disk(1211);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 20);
        let cfg = SegmentConfig {
            reuse_segments: 0,
            data_sync_writes: false,
            max_in_flight: 16,
            max_group_batches: 2,
            max_in_flight_bytes: 1024 * 1024,
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 6, 64);
        assert_eq!(
            store.run_append_group(vec![frames[0].clone()]).unwrap(),
            vec![(1, DiskDone::Done)]
        );
        for (first, frame) in &frames[1..] {
            store.enqueue_append(*first, frame.clone()).unwrap();
        }
        // Step 1 writes wave 1 ([2, 3]) synchronously (`write_at`).
        let s1 = store.step_appends();
        assert!(s1.done.is_empty() && s1.active && !s1.waiting);
        // Step 2 syncs wave 1 (`awaiting_mark = [2, 3]`) and immediately calls
        // synchronous `write_at` for wave 2 (covering [2, 3], carrying [4, 5], leaving [6] queued).
        disk.fail_next_writes_in(LOG, 1);
        let s2 = store.step_appends();
        assert!(store.stopped());
        assert!(!s2.active && !s2.waiting);
        assert_eq!(
            s2.done,
            vec![
                (2, DiskDone::Failed),
                (3, DiskDone::Failed),
                (4, DiskDone::Failed),
                (5, DiskDone::Failed),
                (6, DiskDone::Failed),
            ]
        );
        let frozen = disk.stats_in(LOG);
        assert!(store.step_appends().done.is_empty());
        assert_eq!(disk.stats_in(LOG), frozen);
        drop(store);
        disk.crash();
        let (mut reopened, boot, _) = SegmentStore::boot(log, disk.dir(META), shape).unwrap();
        assert_acked_prefix_intact(&boot, &mut reopened, &frames, 1, "sync wave2 write fail");
    }

    // Part C: calling `enable_data_sync_writes()` while a synchronous write is
    // unsettled settles via `sync()` without livelock and switches later writes to async.
    {
        let (disk, _) = formatted_disk(1212);
        let spy = SpyDir::new(disk.dir(LOG), 4096, 4096);
        let shape = shape_for(&*spy, 16);
        let cfg = SegmentConfig {
            data_sync_writes: false,
            ..SegmentConfig::default()
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();
        store.warm_spare();
        assert!(store.poll_spare());
        let frames = make_frames(1, 0, 2, 64);
        let mut pending = store.begin(DiskOp::Append {
            first: 1,
            frame: frames[0].1.clone(),
        });
        // `begin()` may first settle the pre-warmed `Io::Prepare` before issuing
        // the synchronous `write_at`; step once so the frame write is unsettled.
        if spy.state.sync_writes.load(Ordering::Relaxed) == 0 {
            assert!(store.step(&mut pending).is_none());
        }
        assert!(spy.state.sync_writes.load(Ordering::Relaxed) >= 1);
        assert_eq!(spy.state.async_writes.load(Ordering::Relaxed), 0);

        store.enable_data_sync_writes();
        let mut finished = None;
        for _ in 0..32 {
            if let Some(done) = store.step(&mut pending) {
                finished = Some(done);
                break;
            }
            assert!(
                !pending.waiting() || spy.state.async_writes.load(Ordering::Relaxed) >= 1,
                "synchronous first write must settle via sync() instead of polling an absent async write"
            );
        }
        assert_eq!(finished, Some(DiskDone::Done));
        assert!(spy.state.async_writes.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].1.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 1 }),
            DiskDone::Read(Some(frames[0].1.clone()))
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(frames[1].1.clone()))
        );
    }
}

#[test]
fn post_full_release_empty_log_enforces_base_and_parent_hash() {
    let (disk, _) = formatted_disk(1220);
    let log = disk.dir(LOG);
    let shape = shape_for(&*log, 12);
    let cfg = SegmentConfig {
        reuse_segments: 1,
        data_sync_writes: true,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
    let frames = make_frames(1, 0, 5, 64);
    let h4 = header_of(&frames[3].1);
    let bad_parent = make_frames(5, h4.hash() ^ 1, 1, 64).pop().unwrap();
    let gap = make_frames(6, h4.hash(), 1, 64).pop().unwrap();

    // Brand-new empty log also rejects starting at 2 or wrong parent hash.
    assert_eq!(
        store
            .enqueue_append(2, frames[1].1.clone())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let bad_genesis = make_frames(1, 99, 1, 64).pop().unwrap();
    assert_eq!(
        store
            .run_append_group(vec![bad_genesis])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(!store.stopped());

    // Append 1..=4, then release all four so the segment list is empty (`base = 4`).
    let res = store.run_append_group(frames[..4].to_vec()).unwrap();
    assert!(res.iter().all(|(_, d)| *d == DiskDone::Done));
    release_through(&mut store, &frames[3].1);

    for (label, candidate) in [
        ("below base (1)", frames[0].clone()),
        ("at base (4)", frames[3].clone()),
        ("gap above base (6)", gap),
        ("wrong parent at base+1 (5)", bad_parent),
    ] {
        assert_eq!(
            store
                .enqueue_append(candidate.0, candidate.1.clone())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
            "enqueue_append: {label}"
        );
        assert_eq!(
            store.run_append_group(vec![candidate]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "run_append_group: {label}"
        );
        assert!(!store.stopped(), "{label}");
        assert!(!store.has_pending_appends(), "{label}");
    }

    // Valid continuation at `base + 1 = 5` chaining onto `h4.hash()` succeeds.
    assert_eq!(
        store.run_append_group(vec![frames[4].clone()]).unwrap(),
        vec![(5, DiskDone::Done)]
    );
    assert_eq!(
        store.run(DiskOp::Read { first: 5 }),
        DiskDone::Read(Some(frames[4].1.clone()))
    );
}

#[test]
fn standalone_and_grouped_operations_reject_interleaving_both_ways() {
    // Direction 1: active standalone `Read` and synchronous `Append` (both with
    // `disk.in_flight == None`) reject grouped appends without stopping the store
    // and suppress `warm_spare()` until `step()` finishes the standalone op.
    {
        let (disk, _) = formatted_disk(1230);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 16);
        let cfg = SegmentConfig {
            data_sync_writes: false,
            ..SegmentConfig::default()
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 4, 64);

        let mut read_pending = store.begin(DiskOp::Read { first: 1 });
        assert_eq!(
            store
                .enqueue_append(1, frames[0].1.clone())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store
                .run_append_group(vec![frames[0].clone()])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        store.warm_spare();
        assert!(!store.poll_spare());
        assert!(!store.stopped());
        assert_eq!(store.step(&mut read_pending), Some(DiskDone::Read(None)));

        // Re-enabled after `Read` completes; now hold an unsettled synchronous `Append`.
        store.warm_spare();
        assert!(store.poll_spare());
        let mut append_pending = store.begin(DiskOp::Append {
            first: 1,
            frame: frames[0].1.clone(),
        });
        assert_eq!(
            store
                .enqueue_append(2, frames[1].1.clone())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store
                .run_append_group(vec![frames[1].clone()])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!store.stopped());
        loop {
            if let Some(done) = store.step(&mut append_pending) {
                assert_eq!(done, DiskDone::Done);
                break;
            }
        }
        assert_eq!(
            store.run_append_group(frames[1..3].to_vec()).unwrap(),
            vec![(2, DiskDone::Done), (3, DiskDone::Done)]
        );
    }

    // Direction 2: pending grouped appends reject `begin_tidy()` and fail a
    // standalone `begin()`/`step()`, and `run_append_group()` on the stopped
    // store drains the earlier queued batch before the newly supplied ones.
    {
        let (disk, _) = formatted_disk(1231);
        let log = disk.dir(LOG);
        let shape = shape_for(&*log, 16);
        let cfg = SegmentConfig {
            data_sync_writes: true,
            ..SegmentConfig::default()
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log, disk.dir(META), shape, cfg).unwrap();
        let frames = make_frames(1, 0, 3, 64);
        store.enqueue_append(1, frames[0].1.clone()).unwrap();
        assert!(store.begin_tidy().is_none());

        let mut bad = store.begin(DiskOp::Read { first: 1 });
        assert_eq!(store.step(&mut bad), Some(DiskDone::Failed));
        assert!(store.stopped());
        assert!(store.has_pending_appends());

        let outcomes = store.run_append_group(frames[1..3].to_vec()).unwrap();
        assert_eq!(
            outcomes,
            vec![
                (1, DiskDone::Failed),
                (2, DiskDone::Failed),
                (3, DiskDone::Failed),
            ]
        );
        assert!(!store.has_pending_appends());
    }

    // Duplicate `.rpool` alongside a live `.rseg` with the same sequence number
    // is unlinked on boot without calling `set_len(0)` or `sync()`, while an
    // unrelated non-empty excess `.rpool` is still emptied before unlinking.
    {
        let (disk, _) = formatted_disk(1232);
        let raw_log = disk.dir(LOG);
        let shape = shape_for(&*raw_log, 8);
        let frames = make_frames(1, 0, 1, 64);
        let (mut store, _, _) = SegmentStore::boot(raw_log.clone(), disk.dir(META), shape).unwrap();
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: frames[0].1.clone(),
            }),
            DiskDone::Done
        );
        drop(store);

        let mut dup = raw_log.create(&pool_file(1)).unwrap();
        dup.write_at(0, &vec![0x5a; shape.segment_bytes() as usize])
            .unwrap();
        dup.sync().unwrap();
        drop(dup);

        let mut excess = raw_log.create(&pool_file(99)).unwrap();
        excess
            .write_at(0, &vec![0x3c; shape.segment_bytes() as usize])
            .unwrap();
        excess.sync().unwrap();
        drop(excess);
        raw_log.sync().unwrap();

        let spy = SpyDir::new(raw_log.clone(), 4096, 4096);
        let cfg = SegmentConfig {
            reuse_segments: 1,
            ..SegmentConfig::default()
        };
        let (mut reopened, boot, _) =
            SegmentStore::boot_with_config(spy.clone(), disk.dir(META), shape, cfg).unwrap();
        assert_eq!(boot.batches.len(), 1);
        assert_eq!(
            reopened.run(DiskOp::Read { first: 1 }),
            DiskDone::Read(Some(frames[0].1.clone()))
        );
        assert!(!raw_log.exists(&pool_file(1)).unwrap());
        assert!(!raw_log.exists(&pool_file(99)).unwrap());
        let zeros = spy.state.set_len_zeros.lock().unwrap();
        assert!(
            !zeros.contains(&pool_file(1)),
            "duplicate .rpool must never be truncated to zero: {zeros:?}"
        );
        assert!(
            zeros.contains(&pool_file(99)),
            "non-duplicate non-empty excess .rpool should still be emptied: {zeros:?}"
        );
        let syncs = spy.state.file_syncs.lock().unwrap();
        assert!(
            !syncs.contains(&pool_file(1)),
            "duplicate .rpool must not be synced during boot eligibility scan: {syncs:?}"
        );
    }
}

#[test]
fn incomplete_grouped_wave_with_zero_or_torn_head_mark_or_torn_first_frame_recovers_cleanly() {
    let run_case = |seed: u64, mode: &str| {
        let (disk, _clock) = formatted_disk(seed);
        let log = disk.dir(LOG);
        let meta = disk.dir(META);
        let shape = shape_for(&*log, 32);
        let u = shape.unit();
        let cfg = SegmentConfig {
            reuse_segments: 2,
            data_sync_writes: true,
            max_in_flight: 16,
            max_group_batches: 8,
            max_in_flight_bytes: 16 * u,
        };
        let (mut store, _, _) =
            SegmentStore::boot_with_config(log.clone(), meta.clone(), shape, cfg).unwrap();
        let all = make_frames(1, 0, 4, 64);
        // Wave 1 (batch 1): durable and marked.
        let r1 = store.run_append_group(vec![all[0].clone()]).unwrap();
        assert_eq!(r1, vec![(1, DiskDone::Done)]);
        // Wave 2 (batches 2 and 3 coalesced): flush writes [M_next, F_2, F_3] then M_after.
        let r2 = store
            .run_append_group(vec![all[1].clone(), all[2].clone()])
            .unwrap();
        assert_eq!(r2, vec![(2, DiskDone::Done), (3, DiskDone::Done)]);
        drop(store);

        // Layout of segment 1 (each frame fits in 1 unit):
        // unit 0: header
        // unit 1: head mark M_0 (empty)
        // unit 2: F_1
        // unit 3: closing mark M_1 (covers F_1, end = 4*u)
        // unit 4: M_next (covers F_1, end = 7*u)
        // unit 5: F_2 (adjacent to F_3)
        // unit 6: F_3
        // unit 7: M_after (covers F_2, F_3)
        let mut f = log.open(&segment_file(1)).unwrap();
        // Remove M_after at unit 7 to simulate wave 2 never having been acknowledged.
        f.write_at((7 * u) as u64, &vec![0u8; u]).unwrap();
        match mode {
            "whole_m_zero_f1" => {
                f.write_at((5 * u) as u64, &vec![0u8; u]).unwrap();
            }
            "whole_m_torn_f1" => {
                f.write_at((5 * u) as u64, &vec![0xa5u8; u]).unwrap();
            }
            "zero_m_next" => {
                f.write_at((4 * u) as u64, &vec![0u8; u]).unwrap();
            }
            "torn_m_next" => {
                f.write_at((4 * u) as u64, &vec![0x5cu8; u]).unwrap();
            }
            _ => unreachable!(),
        }
        f.sync().unwrap();
        drop(f);
        // Reset the durable tail marker to wave 1 to match an unacknowledged wave 2 crash.
        meta.remove("tail.00000000000000000003").unwrap();
        drop(meta.create("tail.00000000000000000001").unwrap());
        meta.sync().unwrap();

        let (mut reopened, boot, bstats) =
            SegmentStore::boot_with_config(log.clone(), meta.clone(), shape, cfg).unwrap();
        assert!(
            boot.superblock.is_some(),
            "mode={mode}: must not withhold superblock into recovering"
        );
        assert_eq!(bstats.untrusted, 0, "mode={mode}: superblock stays trusted");
        if mode == "torn_m_next" {
            // A torn head mark (`ItemKind::Other`) followed immediately by whole
            // hash-chained frames is recovered directly by `class_log_with` with
            // all three intact batches preserved and a closing mark written.
            assert_eq!(
                boot.batches.len(),
                3,
                "mode={mode}: keeps all 3 intact chained batches"
            );
            for (first, frame) in all.iter().take(3) {
                assert_eq!(
                    reopened.run(DiskOp::Read { first: *first }),
                    DiskDone::Read(Some(frame.clone()))
                );
            }
            let r_next = reopened.run_append_group(vec![all[3].clone()]).unwrap();
            assert_eq!(r_next, vec![(4, DiskDone::Done)]);
            return;
        }
        assert_eq!(boot.batches.len(), 1, "mode={mode}: keeps durable batch 1");
        assert_eq!(
            reopened.run(DiskOp::Read { first: 1 }),
            DiskDone::Read(Some(all[0].1.clone()))
        );
        // Orphaned F_2 and F_3 must not remain readable or present on disk.
        assert_eq!(
            reopened.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(None)
        );
        assert_eq!(
            reopened.run(DiskOp::Read { first: 3 }),
            DiskDone::Read(None)
        );
        let seg = disk.read_file(LOG, &segment_file(1)).unwrap();
        if mode.starts_with("whole_m_") {
            // Whole M_next at unit 4 had `end = 7*u`, so recovery shortens past
            // unit 4, writes two closing `ZRM4` marks at units 5 and 6, and
            // zeroes units 7..segment_units (wiping orphaned F_2 and F_3).
            assert!(
                seg[5 * u..6 * u].starts_with(b"ZRM4"),
                "mode={mode}: expected first recovery closing mark at unit 5"
            );
            assert!(
                seg[6 * u..7 * u].starts_with(b"ZRM4"),
                "mode={mode}: expected second recovery closing mark at unit 6"
            );
            assert!(
                seg[7 * u..8 * u].iter().all(|&b| b == 0),
                "mode={mode}: unit 7 must be wiped to zero"
            );
        } else {
            assert!(
                seg[4 * u..8 * u].iter().all(|&b| b == 0),
                "mode={mode}: orphaned head mark and frames in units 4..8 must be wiped to zero"
            );
        }
        // New appends continue cleanly from batch 1.
        let r_next = reopened.run_append_group(vec![all[1].clone()]).unwrap();
        assert_eq!(r_next, vec![(2, DiskDone::Done)]);
    };

    for (i, mode) in [
        "whole_m_zero_f1",
        "whole_m_torn_f1",
        "zero_m_next",
        "torn_m_next",
    ]
    .into_iter()
    .enumerate()
    {
        run_case(910 + i as u64, mode);
    }
}

#[test]
fn non_adjacent_frames_with_lost_marks_still_withhold_superblock() {
    let (disk, _clock) = formatted_disk(920);
    let log = disk.dir(LOG);
    let meta = disk.dir(META);
    let shape = shape_for(&*log, 32);
    let u = shape.unit();
    let (mut store, _, _) = SegmentStore::boot(log.clone(), meta.clone(), shape).unwrap();
    let all = make_frames(1, 0, 3, 64);
    for (first, frame) in &all {
        assert_eq!(
            store.run(DiskOp::Append {
                first: *first,
                frame: frame.clone(),
            }),
            DiskDone::Done
        );
    }
    drop(store);

    // Single-frame writes leave a mark unit between every frame; wipe all
    // marks from batch 2 onward while keeping F_2 and F_3 (separated by a gap).
    let bytes = disk.read_file(LOG, &segment_file(1)).unwrap();
    let mut f = log.open(&segment_file(1)).unwrap();
    for unit_idx in 4..bytes.len() / u {
        let slice = &bytes[unit_idx * u..(unit_idx + 1) * u];
        if slice.starts_with(b"ZRM4") {
            f.write_at((unit_idx * u) as u64, &vec![0u8; u]).unwrap();
        }
    }
    f.sync().unwrap();
    drop(f);

    let (_, boot, bstats) = SegmentStore::boot(log, meta, shape).unwrap();
    assert!(
        boot.superblock.is_none(),
        "non-adjacent single-frame log with lost marks must withhold superblock"
    );
    assert!(bstats.untrusted > 0);
}

#[test]
fn grouped_wave_relaxation_never_drops_above_commit_anchor() {
    let (disk, _clock) = formatted_disk(921);
    let log = disk.dir(LOG);
    let meta = disk.dir(META);
    let shape = shape_for(&*log, 32);
    let u = shape.unit();
    let cfg = SegmentConfig {
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 8,
        max_in_flight_bytes: 16 * u,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), meta.clone(), shape, cfg).unwrap();
    let all = make_frames(1, 0, 3, 64);
    assert_eq!(
        store.run_append_group(vec![all[0].clone()]).unwrap(),
        vec![(1, DiskDone::Done)]
    );
    assert_eq!(
        store
            .run_append_group(vec![all[1].clone(), all[2].clone()])
            .unwrap(),
        vec![(2, DiskDone::Done), (3, DiskDone::Done)]
    );
    let h3 = check_batch(&all[2].1).unwrap();
    let mut sb = *store.superblock_state();
    sb.commit_lsn = Lsn(3);
    sb.commit_chain_hash = zr_wal::batch::batch_header_hash(&h3, false);
    assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
    drop(store);

    let mut f = log.open(&segment_file(1)).unwrap();
    f.write_at((4 * u) as u64, &vec![0u8; u]).unwrap();
    f.write_at((7 * u) as u64, &vec![0u8; u]).unwrap();
    f.sync().unwrap();
    drop(f);

    let (_, boot, _) = SegmentStore::boot_with_config(log, meta, shape, cfg).unwrap();
    assert!(
        boot.superblock.is_none() || boot.batches.len() >= 3,
        "committed grouped batches must never be dropped silently"
    );
}

#[test]
fn failure_message_is_none_until_stopped_and_reports_write_and_sync_errors() {
    // 1. Grouped write failure populates `failure_message()` only once stopped.
    let (disk, _) = formatted_disk(0x22b2_0001);
    let (log, meta) = (disk.dir(LOG), disk.dir(META));
    let shape = shape_for(&*log, 16);
    let cfg = SegmentConfig {
        data_sync_writes: true,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) = SegmentStore::boot_with_config(log, meta, shape, cfg).unwrap();
    assert!(!store.stopped());
    assert_eq!(store.failure_message(), None);

    let frames = make_frames(1, 0, 2, 64);
    assert_eq!(
        store.run_append_group(vec![frames[0].clone()]).unwrap(),
        vec![(1, DiskDone::Done)]
    );
    assert_eq!(store.failure_message(), None);

    // Wait for background next-segment prep so the injected write failure hits the frame write.
    while !store.poll_spare() {
        store.wait_append();
    }
    disk.fail_next_writes_in(LOG, 1);
    let res = store.run_append_group(vec![frames[1].clone()]).unwrap();
    assert_eq!(res, vec![(2, DiskDone::Failed)]);
    assert!(store.stopped());
    let msg = store
        .failure_message()
        .expect("stopped store must report write failure text");
    assert!(
        msg.contains("simulated write failure"),
        "unexpected write failure message: {msg:?}"
    );

    // 2. Standalone sync failure populates `failure_message()`.
    let (disk2, _) = formatted_disk(0x22b2_0002);
    let (log2, meta2) = (disk2.dir(LOG), disk2.dir(META));
    let shape2 = shape_for(&*log2, 16);
    let cfg2 = SegmentConfig {
        data_sync_writes: false,
        ..SegmentConfig::default()
    };
    let (mut store2, _, _) = SegmentStore::boot_with_config(log2, meta2, shape2, cfg2).unwrap();
    let f2 = make_frames(1, 0, 2, 64);
    assert_eq!(
        store2.run(DiskOp::Append {
            first: f2[0].0,
            frame: f2[0].1.clone(),
        }),
        DiskDone::Done
    );
    while !store2.poll_spare() {
        store2.wait_append();
    }
    assert_eq!(store2.failure_message(), None);
    disk2.fail_next_syncs_in(LOG, 1);
    assert_eq!(
        store2.run(DiskOp::Append {
            first: f2[1].0,
            frame: f2[1].1.clone(),
        }),
        DiskDone::Failed
    );
    assert!(store2.stopped());
    let sync_msg = store2
        .failure_message()
        .expect("stopped store must report sync failure text");
    assert!(
        sync_msg.contains("simulated sync failure"),
        "unexpected sync failure message: {sync_msg:?}"
    );

    // 3. Background spare failure remains hidden until the store actually stops.
    let (disk3, _) = formatted_disk(0x22b2_0003);
    let (log3, meta3) = (disk3.dir(LOG), disk3.dir(META));
    let shape3 = shape_for(&*log3, 16);
    let (mut store3, _, _) = SegmentStore::boot_with_config(log3, meta3, shape3, cfg).unwrap();
    disk3.fail_next_creates_in(LOG, 1);
    store3.warm_spare();
    let _ = store3.poll_spare();
    assert!(!store3.stopped());
    assert_eq!(
        store3.failure_message(),
        None,
        "running store must not report stale spare error before stop"
    );
}

#[test]
fn case_b_withholds_superblock_on_disconnected_torn_unit_after_zero_gap() {
    let (disk, _) = formatted_disk(0x22b2_0004);
    let (log, meta) = (disk.dir(LOG), disk.dir(META));
    let shape = shape_for(&*log, 16);
    let u = shape.unit();
    let cfg = SegmentConfig {
        data_sync_writes: true,
        max_group_batches: 4,
        max_in_flight: 8,
        max_in_flight_bytes: 16 * u,
        ..SegmentConfig::default()
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), meta.clone(), shape, cfg).unwrap();
    let all = make_frames(1, 0, 3, 64);
    assert_eq!(
        store.run_append_group(vec![all[0].clone()]).unwrap(),
        vec![(1, DiskDone::Done)]
    );
    assert_eq!(
        store
            .run_append_group(vec![all[1].clone(), all[2].clone()])
            .unwrap(),
        vec![(2, DiskDone::Done), (3, DiskDone::Done)]
    );
    drop(store);

    // Zero M_next (unit 4) and U (unit 7), leaving whole adjacent frames at units 5 and 6,
    // plus a disconnected torn unit at unit 9 after a zero gap (units 7 and 8).
    let mut f = log.open(&segment_file(1)).unwrap();
    f.write_at((4 * u) as u64, &vec![0u8; u]).unwrap();
    f.write_at((7 * u) as u64, &vec![0u8; u]).unwrap();
    let mut junk = vec![0u8; u];
    junk[0] = 0xde;
    junk[1] = 0xad;
    f.write_at((9 * u) as u64, &junk).unwrap();
    f.sync().unwrap();
    drop(f);

    let (_, boot, _) = SegmentStore::boot_with_config(log, meta, shape, cfg).unwrap();
    assert!(
        boot.superblock.is_none(),
        "disconnected torn unit after zero gap must stay withheld (recovering)"
    );
}

/// Starts the store again with the machine still up, after a data sync of
/// the log failed, then crashes the machine and starts it a third time:
/// every batch the second start reported durable, intact with its header,
/// is found so by the third, and so is every batch appended after the
/// second start. Returns whether the second start reported a batch past the
/// `acked` ones answered before the failure.
fn durable_after_failed_sync_survives_a_crash(
    disk: &SimDisk,
    shape: Shape,
    cfg: SegmentConfig,
    all: &[(u64, Bytes)],
    acked: usize,
    ctx: &str,
) -> bool {
    let (second, boot, _) =
        SegmentStore::boot_with_config(disk.dir(LOG), disk.dir(META), shape, cfg)
            .unwrap_or_else(|e| panic!("{ctx}: second start failed: {e}"));
    let durable: Vec<(u64, BatchHeader)> = boot
        .batches
        .iter()
        .filter(|b| b.intact)
        .filter_map(|b| b.header.map(|h| (b.first, h)))
        .collect();
    assert!(
        durable.len() >= acked,
        "{ctx}: the second start lost an answered batch: {durable:?}"
    );
    let reported = durable.len();
    // The log goes on after what the second start reported, one batch at a
    // time: each is answered, and must be found too.
    let mut second = second;
    let mut durable = durable;
    let next = durable.last().map_or(1, |(first, _)| first + 1);
    for (first, frame) in all.iter().skip((next - 1) as usize).take(3) {
        let op = DiskOp::Append {
            first: *first,
            frame: frame.clone(),
        };
        assert_eq!(second.run(op), DiskDone::Done, "{ctx}: append {first}");
        durable.push((*first, header_of(frame)));
    }
    drop(second);
    disk.crash();
    let (mut third, boot, _) =
        SegmentStore::boot_with_config(disk.dir(LOG), disk.dir(META), shape, cfg)
            .unwrap_or_else(|e| panic!("{ctx}: third start failed: {e}"));
    for (first, header) in &durable {
        let found = boot.batches.iter().find(|b| b.first == *first);
        assert!(
            found.is_some_and(|b| b.intact && b.header == Some(*header)),
            "{ctx}: batch {first}, reported durable by the start after the failed sync, is {found:?} after a crash"
        );
        let frame = &all[(*first - 1) as usize].1;
        assert_eq!(
            third.run(DiskOp::Read { first: *first }),
            DiskDone::Read(Some(frame.clone())),
            "{ctx}: batch {first}"
        );
    }
    reported > acked
}

#[test]
fn what_a_start_after_a_failed_data_sync_reports_durable_survives_a_later_crash() {
    let all = make_frames(1, 0, 14, 160);
    let mut past_acked = 0;
    // Appends one at a time: the data sync of the write of the frame, or
    // of the mark that covers it, fails.
    for seed in 0..seeds() {
        for appended in 0..9usize {
            for skip in 0..2usize {
                let (disk, _) =
                    formatted_disk(9_000 + seed * 100 + appended as u64 * 2 + skip as u64);
                let log = disk.dir(LOG);
                let shape = shape_for(&*log, 12);
                let cfg = SegmentConfig::default();
                let (mut store, _, _) =
                    SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg)
                        .unwrap();
                for (first, frame) in &all[..2 + appended] {
                    let op = DiskOp::Append {
                        first: *first,
                        frame: frame.clone(),
                    };
                    assert_eq!(store.run(op), DiskDone::Done);
                }
                let acked = 2 + appended;
                let (first, frame) = &all[acked];
                let mut pending = store.begin(DiskOp::Append {
                    first: *first,
                    frame: frame.clone(),
                });
                let mut done = None;
                for _ in 0..skip {
                    done = store.step(&mut pending);
                    if done.is_some() {
                        break;
                    }
                }
                if done.is_none() {
                    disk.fail_next_syncs_in(LOG, 1);
                    for _ in 0..1_000 {
                        done = store.step(&mut pending);
                        if done.is_some() {
                            break;
                        }
                        store.wait_append();
                    }
                }
                assert_eq!(
                    done,
                    Some(DiskDone::Failed),
                    "seed {seed} appended {appended} skip {skip}"
                );
                assert!(store.stopped());
                drop(store);
                let ctx = format!("one at a time: seed {seed} appended {appended} skip {skip}");
                if durable_after_failed_sync_survives_a_crash(&disk, shape, cfg, &all, acked, &ctx)
                {
                    past_acked += 1;
                }
            }
        }
    }
    // Appends in groups: the data sync of a later write fails.
    for seed in 0..seeds() {
        for stop in 0..20usize {
            let (disk, _) = formatted_disk(19_000 + seed * 100 + stop as u64);
            let log = disk.dir(LOG);
            let shape = shape_for(&*log, 12);
            let cfg = SegmentConfig {
                reuse_segments: 2,
                data_sync_writes: true,
                max_in_flight: 16,
                max_group_batches: 3,
                max_in_flight_bytes: 1 << 20,
            };
            let (mut store, _, _) =
                SegmentStore::boot_with_config(log.clone(), disk.dir(META), shape, cfg).unwrap();
            let init = store.run_append_group(all[..2].to_vec()).unwrap();
            assert_eq!(init, vec![(1, DiskDone::Done), (2, DiskDone::Done)]);
            for (first, frame) in &all[2..] {
                store.enqueue_append(*first, frame.clone()).unwrap();
            }
            let mut acked = 2usize;
            let mut finished = false;
            let mut failing = false;
            for step_no in 0..1_000usize {
                if step_no == stop {
                    disk.fail_next_syncs_in(LOG, 1);
                    failing = true;
                }
                let step = store.step_appends();
                for (first, done) in step.done {
                    if done == DiskDone::Done {
                        assert_eq!(first, (acked + 1) as u64, "out-of-order answer");
                        acked += 1;
                    }
                }
                if !step.active {
                    finished = !store.stopped();
                    break;
                }
                if step.waiting {
                    store.wait_append();
                }
            }
            if finished || !failing {
                // Every append was answered before the failure came.
                break;
            }
            assert!(store.stopped(), "seed {seed} stop {stop}");
            drop(store);
            let ctx = format!("grouped: seed {seed} stop {stop} acked {acked}");
            if durable_after_failed_sync_survives_a_crash(&disk, shape, cfg, &all, acked, &ctx) {
                past_acked += 1;
            }
        }
    }
    // The failed write was read back, and reported, at least once.
    assert!(
        past_acked > 0,
        "no start reported the write whose sync failed"
    );
}

#[test]
fn case_b_two_frame_wave_with_only_second_frame_whole_stays_trusted() {
    let (disk, _) = formatted_disk(0x22b2_0010);
    let (log, meta) = (disk.dir(LOG), disk.dir(META));
    let shape = shape_for(&*log, 16);
    let u = shape.unit();
    let cfg = SegmentConfig {
        reuse_segments: 2,
        data_sync_writes: true,
        max_in_flight: 16,
        max_group_batches: 8,
        max_in_flight_bytes: 16 * u,
    };
    let (mut store, _, _) =
        SegmentStore::boot_with_config(log.clone(), meta.clone(), shape, cfg).unwrap();
    let all = make_frames(1, 0, 4, 64);
    assert_eq!(
        store.run_append_group(vec![all[0].clone()]).unwrap(),
        vec![(1, DiskDone::Done)]
    );
    assert_eq!(
        store
            .run_append_group(vec![all[1].clone(), all[2].clone()])
            .unwrap(),
        vec![(2, DiskDone::Done), (3, DiskDone::Done)]
    );
    drop(store);

    // Wipe M_next (unit 4), tear F_1 (unit 5), keep F_2 (unit 6) whole, and wipe M_after (unit 7).
    let mut f = log.open(&segment_file(1)).unwrap();
    f.write_at((4 * u) as u64, &vec![0u8; u]).unwrap();
    f.write_at((5 * u) as u64, &vec![0x5cu8; u]).unwrap();
    f.write_at((7 * u) as u64, &vec![0u8; u]).unwrap();
    f.sync().unwrap();
    drop(f);
    meta.remove("tail.00000000000000000003").unwrap();
    drop(meta.create("tail.00000000000000000001").unwrap());
    meta.sync().unwrap();

    let (mut reopened, boot, bstats) =
        SegmentStore::boot_with_config(log, meta, shape, cfg).unwrap();
    assert!(
        boot.superblock.is_some(),
        "2-frame wave with only F_2 whole must stay trusted"
    );
    assert_eq!(bstats.untrusted, 0);
    assert_eq!(boot.batches.len(), 1);
    assert_eq!(
        reopened.run(DiskOp::Read { first: 1 }),
        DiskDone::Read(Some(all[0].1.clone()))
    );
    assert_eq!(
        reopened.run(DiskOp::Read { first: 2 }),
        DiskDone::Read(None)
    );
    assert_eq!(
        reopened.run(DiskOp::Read { first: 3 }),
        DiskDone::Read(None)
    );
}

#[test]
fn unshown_tail_withholds_superblock_but_preserves_durable_group_area() {
    let (disk, _) = formatted_disk(0x22b2_0011);
    let (log, meta) = (disk.dir(LOG), disk.dir(META));
    let shape = shape_for(&*log, 32);
    let u = shape.unit();
    let area = Arc::<[u8]>::from(vec![0x42u8; 64]);
    let (mut store, _, _) = SegmentStore::boot(log.clone(), meta.clone(), shape).unwrap();
    let all = make_frames(1, 0, 3, 64);
    for (first, frame) in &all {
        assert_eq!(
            store.run(DiskOp::Append {
                first: *first,
                frame: frame.clone(),
            }),
            DiskDone::Done
        );
    }
    let sb = *store.superblock_state();
    assert_eq!(
        store.run(DiskOp::SuperblockWithArea(sb, Arc::clone(&area))),
        DiskDone::Done
    );
    drop(store);

    // Wipe marks from batch 2 onward to force `!classed.shown` while keeping
    // the superblock intact and trusted.
    let bytes = disk.read_file(LOG, &segment_file(1)).unwrap();
    let mut f = log.open(&segment_file(1)).unwrap();
    for unit_idx in 4..bytes.len() / u {
        let slice = &bytes[unit_idx * u..(unit_idx + 1) * u];
        if slice.starts_with(b"ZRM4") {
            f.write_at((unit_idx * u) as u64, &vec![0u8; u]).unwrap();
        }
    }
    f.sync().unwrap();
    drop(f);

    let (_, boot, bstats) = SegmentStore::boot(log, meta, shape).unwrap();
    assert!(
        boot.superblock.is_none(),
        "unshown tail must withhold superblock state"
    );
    assert_eq!(
        boot.area.as_deref(),
        Some(area.as_ref()),
        "trusted superblock group area must be preserved when log tail is unshown"
    );
    assert!(bstats.untrusted > 0);
}
