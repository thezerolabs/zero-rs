//! Runtime single-node run book persistence, open-time floor checks, binary
//! search after log restore, lost/corrupt book reporting in health, and nonce
//! source failures.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use zero_rs_runtime::{
    DirLock, DirStorage, Durability, MAX_RUN_BOOK, Outcome, ReplicaDirs, RunBook, RunEntry,
    Runtime, RuntimeConfig, RuntimeError, Storage,
};
use zr_core::{
    Log, LogError, LogReader, Lsn, Mark, PartitionId, Position, Records, RoutingSeed,
    SnapshotStore, StoreError,
};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};

const LONG: Duration = Duration::from_secs(30);

fn fast_disk() -> SimDisk {
    let disk = SimDisk::new(7, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn read_dir_file(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let f = dir.open(name).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read_at(out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn write_dir_file(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    if dir.exists(name).unwrap() {
        dir.remove(name).unwrap();
    }
    let mut f = dir.create(name).unwrap();
    f.write_at(0, bytes).unwrap();
    f.sync().unwrap();
    drop(f);
    dir.sync().unwrap();
}

fn backup_log(root: &dyn Dir, partition: PartitionId) -> Vec<(String, Vec<u8>)> {
    let pdir = root.subdir(&format!("p{partition:04}")).unwrap();
    let ldir = pdir.subdir("log").unwrap();
    let mut names = ldir.list().unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let bytes = read_dir_file(&*ldir, &name);
            (name, bytes)
        })
        .collect()
}

fn restore_log(root: &dyn Dir, partition: PartitionId, saved: &[(String, Vec<u8>)]) {
    let pdir = root.subdir(&format!("p{partition:04}")).unwrap();
    let ldir = pdir.subdir("log").unwrap();
    for name in ldir.list().unwrap() {
        ldir.remove(&name).unwrap();
    }
    for (name, bytes) in saved {
        write_dir_file(&*ldir, name, bytes);
    }
    ldir.sync().unwrap();
    let sdir = pdir.subdir("snap").unwrap();
    for name in sdir.list().unwrap() {
        sdir.remove(&name).unwrap();
    }
    sdir.sync().unwrap();
}

fn start_node(root: Arc<dyn Dir>, partitions: u32, durability: Durability) -> Runtime<Ledger> {
    let mut cfg = RuntimeConfig {
        partitions,
        ..RuntimeConfig::default()
    };
    cfg.engine.durability = durability;
    Runtime::builder(Ledger)
        .config(cfg)
        .storage(DirStorage::new(root))
        .start()
        .unwrap()
}

fn accept(rt: &Runtime<Ledger>, key: &str, amount: u64) -> Position {
    match rt.handle().command(key, Command::Deposit(amount)).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted, got {other:?}"),
    }
}

fn current_mark(rt: &Runtime<Ledger>, key: &str) -> Mark {
    let mut sub = rt.handle().subscribe(key);
    match sub.recv_timeout(LONG) {
        Ok(Some(Outcome::Subscribed { mark })) => mark,
        other => panic!("expected Subscribed, got {other:?}"),
    }
}

fn push_after(rt: &Runtime<Ledger>, key: &str, amount: u64) -> Mark {
    let mut sub = rt.handle().subscribe(key);
    let _ = sub.recv_timeout(LONG).unwrap().unwrap();
    let _ = accept(rt, key, amount);
    match sub.recv_timeout(LONG) {
        Ok(Some(Outcome::Push { .. })) => sub.follow().mark().unwrap(),
        other => panic!("expected Push, got {other:?}"),
    }
}

struct CountingStorage {
    inner: DirStorage,
    fail_save: Arc<AtomicBool>,
    runs_calls: Arc<AtomicUsize>,
    last_book_len: Arc<AtomicUsize>,
    hash_reads: Arc<AtomicUsize>,
    served_before_runs: Arc<AtomicBool>,
    log_reads_total: Arc<AtomicUsize>,
}

impl CountingStorage {
    fn new(root: Arc<dyn Dir>) -> (Self, StorageSpy) {
        let spy = StorageSpy {
            fail_save: Arc::new(AtomicBool::new(false)),
            runs_calls: Arc::new(AtomicUsize::new(0)),
            last_book_len: Arc::new(AtomicUsize::new(0)),
            hash_reads: Arc::new(AtomicUsize::new(0)),
            served_before_runs: Arc::new(AtomicBool::new(false)),
            log_reads_total: Arc::new(AtomicUsize::new(0)),
        };
        let storage = Self {
            inner: DirStorage::new(root),
            fail_save: spy.fail_save.clone(),
            runs_calls: spy.runs_calls.clone(),
            last_book_len: spy.last_book_len.clone(),
            hash_reads: spy.hash_reads.clone(),
            served_before_runs: spy.served_before_runs.clone(),
            log_reads_total: spy.log_reads_total.clone(),
        };
        (storage, spy)
    }
}

#[derive(Clone)]
struct StorageSpy {
    fail_save: Arc<AtomicBool>,
    runs_calls: Arc<AtomicUsize>,
    last_book_len: Arc<AtomicUsize>,
    hash_reads: Arc<AtomicUsize>,
    served_before_runs: Arc<AtomicBool>,
    log_reads_total: Arc<AtomicUsize>,
}

impl Storage for CountingStorage {
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        self.inner.lock()
    }

    fn not_local(&self) -> Option<String> {
        self.inner.not_local()
    }

    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.inner.check_partitions(partitions)
    }

    fn check_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<RoutingSeed, StoreError> {
        self.inner.check_routing(partitions, given)
    }

    fn check_partition_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
        rule: zr_core::PartitionRule,
    ) -> Result<(RoutingSeed, zr_core::PartitionRule), StoreError> {
        self.inner.check_partition_routing(partitions, given, rule)
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(CountingLog {
            inner: self.inner.log(partition)?,
            hash_reads: self.hash_reads.clone(),
            runs_calls: self.runs_calls.clone(),
            served_before_runs: self.served_before_runs.clone(),
            log_reads_total: self.log_reads_total.clone(),
        }))
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        self.inner.snapshots(partition)
    }

    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        self.inner.replica(partition)
    }

    fn runs(
        &mut self,
        build: &mut dyn FnMut(&RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, StoreError> {
        self.runs_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_save.load(Ordering::SeqCst) {
            return Err(StoreError::Io(std::io::Error::other(
                "injected run book save error",
            )));
        }
        let prev = self.inner.runs(build)?;
        if let Some(book) = &prev {
            self.last_book_len.store(book.runs.len(), Ordering::SeqCst);
        }
        Ok(prev)
    }
}

struct CountingLog {
    inner: Box<dyn Log>,
    hash_reads: Arc<AtomicUsize>,
    runs_calls: Arc<AtomicUsize>,
    served_before_runs: Arc<AtomicBool>,
    log_reads_total: Arc<AtomicUsize>,
}

impl Log for CountingLog {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn durable(&self) -> Lsn {
        self.inner.durable()
    }

    fn first(&self) -> Lsn {
        self.inner.first()
    }

    fn last_chain_hash(&self) -> Option<u64> {
        self.inner.last_chain_hash()
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.runs_calls.load(Ordering::SeqCst) == 0 {
            self.served_before_runs.store(true, Ordering::SeqCst);
        }
        self.inner.begin_append(records)
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.inner.begin_change(record)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.inner.poll_append()
    }

    fn wait_append(&mut self, timeout: Duration) {
        self.inner.wait_append(timeout);
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.inner.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(CountingReader {
            inner: self.inner.reader()?,
            hash_reads: self.hash_reads.clone(),
            log_reads_total: self.log_reads_total.clone(),
        }))
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.inner.close()
    }
}

struct CountingReader {
    inner: Box<dyn LogReader>,
    hash_reads: Arc<AtomicUsize>,
    log_reads_total: Arc<AtomicUsize>,
}

impl LogReader for CountingReader {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.log_reads_total.fetch_add(1, Ordering::SeqCst);
        self.inner.read(from, max, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn first(&self) -> Option<Lsn> {
        self.inner.first()
    }

    fn chain_hash_at(&mut self, lsn: Lsn) -> Result<Option<u64>, LogError> {
        self.hash_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.chain_hash_at(lsn)
    }
}

#[test]
fn a_run_book_that_could_not_be_saved_fails_the_open() {
    let disk = fast_disk();
    let (storage, spy) = CountingStorage::new(disk.dir("data"));
    spy.fail_save.store(true, Ordering::SeqCst);
    let err = Runtime::builder(Ledger).storage(storage).start();
    assert!(
        err.is_err(),
        "open must fail when Storage::runs fails to save"
    );
}

#[test]
fn b2s_sequence_with_a_storage_whose_save_fails_never_opens_run_two() {
    let disk = fast_disk();
    let root = disk.dir("data");

    // Run 1 starts cleanly and commits record 1.
    let rt1 = start_node(root.clone(), 1, Durability::Relaxed);
    let _ = accept(&rt1, "alice", 10);
    rt1.shutdown();

    // Run 2's save of the run book fails: run 2 must not start or hand out positions.
    let (storage2, spy2) = CountingStorage::new(root.clone());
    spy2.fail_save.store(true, Ordering::SeqCst);
    let mut cfg = RuntimeConfig {
        partitions: 1,
        ..RuntimeConfig::default()
    };
    cfg.engine.durability = Durability::Relaxed;
    let res = Runtime::builder(Ledger)
        .config(cfg)
        .storage(storage2)
        .start();
    assert!(res.is_err(), "run two must never open when book save fails");
    assert_eq!(spy2.runs_calls.load(Ordering::SeqCst), 1);
    assert!(!spy2.served_before_runs.load(Ordering::SeqCst));
}

#[test]
fn a_damaged_or_missing_book_opens_reports_in_health_and_sends_earlier_runs_to_read_the_state() {
    enum Damage {
        Missing,
        BadCrc,
        Truncated,
    }
    for kind in [Damage::Missing, Damage::BadCrc, Damage::Truncated] {
        let disk = fast_disk();
        let root = disk.dir("data");

        // Run 1 writes 2 records so run 2 begins with floor = 2.
        let rt1 = start_node(root.clone(), 1, Durability::Relaxed);
        assert!(rt1.health().run_book.is_none());
        let _ = accept(&rt1, "a", 1);
        let _ = accept(&rt1, "a", 2);
        rt1.shutdown();

        // Run 2 starts at floor 2: take a mark at floor 2 (<= floor) and a mark at LSN 3 (> floor).
        let rt2 = start_node(root.clone(), 1, Durability::Relaxed);
        assert!(rt2.health().run_book.is_none());
        let mark_at_floor = current_mark(&rt2, "a");
        assert_eq!(mark_at_floor.lsn(), Lsn(2));
        let mark_past_floor = push_after(&rt2, "a", 3);
        assert_eq!(mark_past_floor.lsn(), Lsn(3));
        rt2.shutdown();

        match kind {
            Damage::Missing => root.remove("runs").unwrap(),
            Damage::BadCrc => {
                let mut bytes = read_dir_file(&*root, "runs");
                let last = bytes.len() - 1;
                bytes[last] ^= 0xff;
                write_dir_file(&*root, "runs", &bytes);
            }
            Damage::Truncated => {
                let bytes = read_dir_file(&*root, "runs");
                write_dir_file(&*root, "runs", &bytes[..bytes.len().min(6)]);
            }
        }

        // Run 3 still opens, stays healthy, and reports run_book damage.
        let rt3 = start_node(root.clone(), 1, Durability::Relaxed);
        let health = rt3.health();
        assert!(health.is_ok(), "lost book must not make node unhealthy");
        assert!(
            health.run_book.is_some(),
            "lost/damaged book must be reported in Health::run_book"
        );
        let _ = accept(&rt3, "a", 4);

        // Resume past run 2's floor (LSN 3 > 2): answered Subscribed (asked mark) + Lagged.
        let mut sub_past = rt3.handle().subscribe_after("a", mark_past_floor);
        match sub_past.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Subscribed { mark } => assert_eq!(mark, mark_past_floor),
            other => panic!("expected Subscribed, got {other:?}"),
        }
        assert!(matches!(
            sub_past.recv_timeout(LONG).unwrap().unwrap(),
            Outcome::Lagged { .. }
        ));

        // Resume at run 2's floor (LSN 2 <= 2): checked on follower and exact!
        let mut sub_at = rt3.handle().subscribe_after("a", mark_at_floor);
        let resumed_mark = match sub_at.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Subscribed { mark } => mark,
            other => panic!("expected Subscribed, got {other:?}"),
        };
        assert_eq!(resumed_mark.place, mark_at_floor.place);
        assert_ne!(resumed_mark.run, mark_at_floor.run);
        let p3 = match sub_at.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Push { place, .. } => place.lsn(),
            other => panic!("expected Push at 3, got {other:?}"),
        };
        let p4 = match sub_at.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Push { place, .. } => place.lsn(),
            other => panic!("expected Push at 4, got {other:?}"),
        };
        assert_eq!((p3, p4), (Lsn(3), Lsn(4)));
        rt3.shutdown();

        // A clean subsequent restart rewrites a good book and clears Health::run_book.
        let rt4 = start_node(root, 1, Durability::Relaxed);
        assert!(rt4.health().run_book.is_none());
        rt4.shutdown();
    }
}

#[test]
fn a_restore_within_the_runs_kept_is_told_the_history_changed() {
    for durability in [Durability::Strict, Durability::Relaxed] {
        // Case 1: log replaced with different content (different hash) at the same LSN.
        {
            let disk = fast_disk();
            let root = disk.dir("data");

            let rt1 = start_node(root.clone(), 1, durability);
            let _ = accept(&rt1, "a", 1);
            rt1.shutdown();
            let base_log = backup_log(&*root, 0);

            // Alternate universe writes different payload at LSN 2.
            let alt_disk = fast_disk();
            let alt_root = alt_disk.dir("data");
            let alt_rt0 = start_node(alt_root.clone(), 1, durability);
            alt_rt0.shutdown();
            restore_log(&*alt_root, 0, &base_log);
            let alt_rt = start_node(alt_root.clone(), 1, durability);
            let _ = accept(&alt_rt, "a", 999);
            alt_rt.shutdown();
            let alt_log = backup_log(&*alt_root, 0);

            // Main universe runs 2 and 3, committing deposit(2) at LSN 2 and deposit(3) at LSN 3.
            let rt2 = start_node(root.clone(), 1, durability);
            let mark_r2 = push_after(&rt2, "a", 2);
            rt2.shutdown();

            let rt3 = start_node(root.clone(), 1, durability);
            let mark_r3 = push_after(&rt3, "a", 3);
            rt3.shutdown();

            // Replace main log with alternate log (same LSN 2, different hash!) keeping `runs`.
            restore_log(&*root, 0, &alt_log);

            let rt4 = start_node(root, 1, durability);
            for asked in [mark_r2, mark_r3] {
                let mut sub = rt4.handle().subscribe_after("a", asked);
                match sub.recv_timeout(LONG).unwrap().unwrap() {
                    Outcome::Subscribed { mark } => assert_eq!(mark, asked),
                    other => panic!("{durability:?}: expected Subscribed, got {other:?}"),
                }
                assert!(
                    matches!(
                        sub.recv_timeout(LONG).unwrap().unwrap(),
                        Outcome::Lagged { .. }
                    ),
                    "{durability:?}: expected Lagged after replaced log for {asked:?}"
                );
            }
            rt4.shutdown();
        }

        // Case 2: restored log is shorter than previous run's floor.
        {
            let disk = fast_disk();
            let root = disk.dir("data");

            let rt1 = start_node(root.clone(), 1, durability);
            let _ = accept(&rt1, "a", 1);
            rt1.shutdown();
            let short_log = backup_log(&*root, 0);

            let rt2 = start_node(root.clone(), 1, durability);
            let _ = accept(&rt2, "a", 2);
            let mark_r2 = push_after(&rt2, "a", 3);
            rt2.shutdown();

            let rt3 = start_node(root.clone(), 1, durability);
            let _ = accept(&rt3, "a", 4);
            rt3.shutdown();

            // Restore shorter log (ends at LSN 1) keeping `runs`.
            restore_log(&*root, 0, &short_log);

            let rt4 = start_node(root, 1, durability);
            // Write new records 2..=4 so LSN 3 exists again with new history.
            let _ = accept(&rt4, "a", 20);
            let _ = accept(&rt4, "a", 30);
            let _ = accept(&rt4, "a", 40);

            let mut sub = rt4.handle().subscribe_after("a", mark_r2);
            match sub.recv_timeout(LONG).unwrap().unwrap() {
                Outcome::Subscribed { mark } => assert_eq!(mark, mark_r2),
                other => panic!("{durability:?}: expected Subscribed, got {other:?}"),
            }
            assert!(matches!(
                sub.recv_timeout(LONG).unwrap().unwrap(),
                Outcome::Lagged { .. }
            ));
            rt4.shutdown();
        }
    }
}

#[test]
fn after_a_restore_a_resume_whose_record_the_restore_kept_is_exact() {
    let disk = fast_disk();
    let root = disk.dir("data");

    // Run 1 writes 1..=2.
    let rt1 = start_node(root.clone(), 1, Durability::Strict);
    let _ = accept(&rt1, "a", 1);
    let mark_r1 = push_after(&rt1, "a", 2);
    rt1.shutdown();
    let snap = backup_log(&*root, 0);

    // Run 2 starts at floor 2 (so run 1's mark at 2 is durable at run 2's floor).
    let rt2 = start_node(root.clone(), 1, Durability::Strict);
    let mark_r2_floor = current_mark(&rt2, "a");
    let _ = accept(&rt2, "a", 3);
    rt2.shutdown();

    // Runs 3, 4, 5 advance far past floor 2.
    let mut mark_cut = mark_r1;
    for step in 0..3u64 {
        let rt = start_node(root.clone(), 1, Durability::Strict);
        mark_cut = push_after(&rt, "a", 10 + step);
        rt.shutdown();
    }

    // Restore log to end of run 1 (LSN 2), keeping `runs` with all 5 entries.
    restore_log(&*root, 0, &snap);

    // Run 6 opens: binary search skips cut-off runs 5, 4, 3 and links back to run 2 (floor 2).
    let rt6 = start_node(root, 1, Durability::Strict);
    let _ = accept(&rt6, "a", 100);

    // Run 1's mark at LSN 2 AND run 2's floor mark at LSN 2 are both exact!
    for kept in [mark_r1, mark_r2_floor] {
        let mut sub = rt6.handle().subscribe_after("a", kept);
        let sub_mark = match sub.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Subscribed { mark } => mark,
            other => panic!("expected Subscribed, got {other:?}"),
        };
        assert_eq!(sub_mark.place, kept.place);
        assert_ne!(sub_mark.run, kept.run);
        match sub.recv_timeout(LONG).unwrap().unwrap() {
            Outcome::Push { place, .. } => assert_eq!(place.lsn(), Lsn(3)),
            other => panic!("expected Push at 3, got {other:?}"),
        }
    }

    // Cut-off run 5's mark is told Lagged.
    let mut sub_cut = rt6.handle().subscribe_after("a", mark_cut);
    match sub_cut.recv_timeout(LONG).unwrap().unwrap() {
        Outcome::Subscribed { mark } => assert_eq!(mark, mark_cut),
        other => panic!("expected Subscribed, got {other:?}"),
    }
    assert!(matches!(
        sub_cut.recv_timeout(LONG).unwrap().unwrap(),
        Outcome::Lagged { .. }
    ));
    rt6.shutdown();
}

#[test]
fn back_links_are_set_by_one_test_at_open_and_carried_forward() {
    let disk = fast_disk();
    let root = disk.dir("data");

    // Run 1 (fresh): no earlier run -> zero chain_hash_at reads.
    let (s1, spy1) = CountingStorage::new(root.clone());
    let cfg = RuntimeConfig {
        partitions: 2,
        ..RuntimeConfig::default()
    };
    let rt1 = Runtime::builder(Ledger)
        .config(cfg.clone())
        .storage(s1)
        .start()
        .unwrap();
    assert_eq!(spy1.hash_reads.load(Ordering::SeqCst), 0);
    // Write nothing and close cleanly.
    rt1.shutdown();

    // Run 2: previous run had floor 0 and wrote nothing -> zero reads!
    let (s2, spy2) = CountingStorage::new(root.clone());
    let rt2 = Runtime::builder(Ledger)
        .config(cfg.clone())
        .storage(s2)
        .start()
        .unwrap();
    assert_eq!(spy2.hash_reads.load(Ordering::SeqCst), 0);
    // Now commit records to both partitions.
    for k in 0..16 {
        let _ = accept(&rt2, &format!("acct-{k}"), 1);
    }
    rt2.shutdown();

    // Run 3: previous run opened at floor 0 -> zero reads needed for floor 0.
    let (s3, spy3) = CountingStorage::new(root.clone());
    let rt3 = Runtime::builder(Ledger)
        .config(cfg.clone())
        .storage(s3)
        .start()
        .unwrap();
    assert_eq!(spy3.hash_reads.load(Ordering::SeqCst), 0);
    // Run 3 writes NOTHING (same open floor as run 4!).
    rt3.shutdown();

    // Run 4: previous run (run 3) had non-zero floor, wrote NOTHING (current floor == prev floor
    // and current hash == prev hash) -> fast in-memory equality check, ZERO disk reads!
    let (s4, spy4) = CountingStorage::new(root.clone());
    let rt4 = Runtime::builder(Ledger)
        .config(cfg.clone())
        .storage(s4)
        .start()
        .unwrap();
    assert_eq!(
        spy4.hash_reads.load(Ordering::SeqCst),
        0,
        "an open whose previous run wrote nothing must not read the log"
    );
    // Now run 4 writes new records to both partitions.
    for k in 0..16 {
        let _ = accept(&rt4, &format!("acct-{k}"), 2);
    }
    rt4.shutdown();

    // Run 5: previous run wrote records past its floor -> exactly 1 check per partition (2 total).
    let (s5, spy5) = CountingStorage::new(root);
    let rt5 = Runtime::builder(Ledger)
        .config(cfg)
        .storage(s5)
        .start()
        .unwrap();
    assert_eq!(spy5.hash_reads.load(Ordering::SeqCst), 2);
    rt5.shutdown();
}

#[test]
fn the_open_checks_only_the_previous_floor_of_each_partition() {
    let disk = fast_disk();
    let root = disk.dir("data");
    let cfg = RuntimeConfig {
        partitions: 2,
        ..RuntimeConfig::default()
    };

    // Build 6 successive runs, each writing to both partitions.
    for round in 0..6u64 {
        let (storage, spy) = CountingStorage::new(root.clone());
        let rt = Runtime::builder(Ledger)
            .config(cfg.clone())
            .storage(storage)
            .start()
            .unwrap();
        let reads = spy.hash_reads.load(Ordering::SeqCst);
        if round <= 1 {
            assert_eq!(reads, 0, "round {round}");
        } else {
            // Even with 5 earlier runs, open checks ONLY the single previous floor per partition.
            assert_eq!(reads, 2, "round {round}: checked more than previous floor");
        }
        for k in 0..16 {
            let _ = accept(&rt, &format!("user-{k}"), round + 1);
        }
        rt.shutdown();
    }
}

#[test]
fn the_run_book_is_written_once_before_any_partition_serves_and_keeps_256_runs() {
    let disk = fast_disk();
    let root = disk.dir("data");
    let mut storage = DirStorage::new(root.clone());
    storage.check_routing(1, None).unwrap();

    // Write 260 entries directly through DirStorage::runs and verify cap stays at 256.
    for i in 1..=(MAX_RUN_BOOK as u64 + 4) {
        let prev = storage
            .runs(&mut |_book| RunEntry {
                nonce: i,
                at: vec![zero_rs_runtime::RunAt {
                    floor: Lsn(i),
                    hash: i.wrapping_mul(17),
                    back: u8::from(i > 1),
                }],
            })
            .unwrap()
            .unwrap();
        assert_eq!(prev.runs.len(), ((i - 1) as usize).min(MAX_RUN_BOOK));
    }
    drop(storage);

    // Open a full runtime on the full 256-entry book: runs() called once before any append,
    // and the book returned has exactly 256 entries (dropping the oldest 4).
    let (counting, spy) = CountingStorage::new(root);
    let rt = Runtime::builder(Ledger).storage(counting).start().unwrap();
    assert_eq!(spy.runs_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.last_book_len.load(Ordering::SeqCst), MAX_RUN_BOOK);
    let _ = accept(&rt, "alice", 5);
    assert!(!spy.served_before_runs.load(Ordering::SeqCst));
    assert_eq!(spy.runs_calls.load(Ordering::SeqCst), 1);
    rt.shutdown();
}

#[test]
fn a_failed_random_source_fails_the_open() {
    let disk = fast_disk();
    let res = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("data")))
        .start_with_nonce_source(|_buf| Err(std::io::Error::other("entropy unavailable")));
    assert!(
        res.is_err(),
        "open must fail when the random source cannot supply a run nonce"
    );
}
