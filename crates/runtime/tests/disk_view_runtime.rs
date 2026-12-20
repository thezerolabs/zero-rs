//! Runtime integration tests for disk-backed views: isolated out-of-service
//! handling, never-silent health and offline marks-cleared reporting, starting
//! with a disk view behind the log, bounded backup log pinning, startup free
//! space warnings, and single-node backup log anchors.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_runtime::{DEFAULT_VIEW_PIN_BYTES, DirStorage, Outcome, Runtime, RuntimeConfig};
use zr_base::crc32c;
use zr_core::{
    Committed, Log, Lsn, PartitionId, Projection, Sink, SinkError, StoreError, Timestamp, ViewBatch,
};
use zr_io::{Dir, Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_store::dview::run::parse_run_name;
use zr_store::{
    DiskViewConfig, DiskViewHandle, DiskViewStore, LogAnchor, LogPositionConfirmation,
    StaticLogOracle,
};
use zr_testkit::ledger::{Command, Fact, Ledger};
use zr_wal::{Wal, WalConfig};

const PATIENCE: Duration = Duration::from_secs(20);
const ACCOUNTS: &[&str] = &["alice", "bob", "carol", "dave", "erin", "frank"];

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn sim_disk(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    (disk, clock)
}

fn small_disk_cfg(unit: u64, seed: u64, projection: &str, cluster: u64) -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: projection.to_string(),
        app_version: "1".to_string(),
        cluster,
        reads_only_through_step: true,
        journal_secret: seed ^ 0x51a7_3300_9911_2233,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * unit,
        scan_page_bytes: 256,
        table_bytes: 1 << 10,
        block_bytes: unit as usize,
        run_bytes: 4 * unit,
        filter_bits: 10,
        filter_key: *b"rt-disk-view-key",
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        step_bytes: unit as usize,
        cache_bytes: 64 << 10,
        open_files: 8,
        ..DiskViewConfig::default()
    }
}

struct NamedAccounts {
    name: &'static str,
}

impl Projection<Ledger> for NamedAccounts {
    fn name(&self) -> &str {
        self.name
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let account = String::from_utf8_lossy(key);
        match fact {
            Fact::Deposited(n) => out.put(format!("last/{account}"), format!("{lsn} +{n}")),
            Fact::Withdrawn(n) => out.put(format!("last/{account}"), format!("{lsn} -{n}")),
            Fact::ReminderSet { id, due, note } => out.put(
                format!("reminder/{id:06}"),
                format!("{account} {due} {}", String::from_utf8_lossy(note)),
            ),
            Fact::ReminderForgotten { id } => out.delete(format!("reminder/{id:06}")),
            Fact::Reminded { id, note } => {
                out.delete(format!("reminder/{id:06}"));
                out.put(
                    format!("reminded/{account}"),
                    format!("{lsn} {id} {}", String::from_utf8_lossy(note)),
                );
            }
            Fact::Padded(bytes) => out.put(
                format!("padded/{account}"),
                format!("{lsn} {}", bytes.len()),
            ),
        }
    }
}

struct AliceOnly;

impl Projection<Ledger> for AliceOnly {
    fn name(&self) -> &str {
        "alice_only"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if key == b"alice"
            && let Fact::Deposited(n) = fact
        {
            out.put("alice", format!("{lsn} +{n}"));
        }
    }
}

#[derive(Clone, Default)]
struct CollectedSink {
    lsns: Arc<Mutex<Vec<Lsn>>>,
}

impl CollectedSink {
    fn last(&self) -> Lsn {
        self.lsns
            .lock()
            .expect("lock")
            .last()
            .copied()
            .unwrap_or(Lsn::ZERO)
    }
}

impl Sink for CollectedSink {
    fn name(&self) -> &str {
        "collected"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.last())
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut guard = self.lsns.lock().expect("lock");
        for item in batch {
            if guard.last().copied().is_none_or(|prev| item.lsn > prev) {
                guard.push(item.lsn);
            }
        }
        Ok(())
    }
}

fn accept_deposit(rt: &Runtime<Ledger>, key: &str, amount: u64) -> Lsn {
    let outcome = rt
        .handle()
        .command(key, Command::Deposit(amount))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("command answer timed out"));
    match outcome {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected command accepted without refusal, got {other:?}"),
    }
}

fn accept_remind(rt: &Runtime<Ledger>, key: &str, id: u64, note: Vec<u8>) -> Lsn {
    let outcome = rt
        .handle()
        .command(
            key,
            Command::Remind {
                id,
                after: 3_600_000_000_000,
                note,
            },
        )
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("command answer timed out"));
    match outcome {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected command accepted without refusal, got {other:?}"),
    }
}

fn snapshot_dir_bytes(dir: &dyn Dir) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for name in dir.list().expect("list dir") {
        let file = dir.open(&name).expect("open file");
        let len = usize::try_from(file.len().expect("len")).expect("len fits usize");
        let mut buf = vec![0u8; len];
        let mut off = 0;
        while off < len {
            let n = file.read_at(off as u64, &mut buf[off..]).expect("read_at");
            if n == 0 {
                break;
            }
            off += n;
        }
        buf.truncate(off);
        out.insert(name, buf);
    }
    out
}

fn first_run_file(disk: &SimDisk, dir: &str) -> String {
    let mut runs: Vec<String> = disk
        .dir(dir)
        .list()
        .expect("list view dir")
        .into_iter()
        .filter(|name| parse_run_name(name).is_some())
        .collect();
    runs.sort();
    runs.into_iter().next().expect("at least one finalized run")
}

fn log_segments(disk: &SimDisk, root: &str) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir(root)
        .subdir("p0000")
        .expect("p0000")
        .subdir("log")
        .expect("log")
        .list()
        .expect("list log")
        .into_iter()
        .filter(|name| name.ends_with(".seg"))
        .collect();
    names.sort();
    names
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("zr-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn default_view_pin_bytes_is_16_gib() {
    assert_eq!(DEFAULT_VIEW_PIN_BYTES, 16 << 30);
    assert_eq!(RuntimeConfig::default().view_pin_bytes, 16 << 30);
}

#[test]
fn rotted_view_out_of_service_alone_and_never_silent() {
    let (disk, clock) = sim_disk(901);
    let bad_cfg = small_disk_cfg(4096, 901, "accounts", 0);
    let good_cfg = small_disk_cfg(4096, 902, "mirror", 0);
    let sink = CollectedSink::default();

    let start_rt = |disk: &SimDisk, clock: &SimClock, sink: &CollectedSink| {
        let bad_dir = disk.dir("view_bad");
        let good_dir = disk.dir("view_good");
        let bc = bad_cfg.clone();
        let gc = good_cfg.clone();
        let ck1 = Arc::new(clock.clone());
        let ck2 = Arc::new(clock.clone());
        let sink_c = sink.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|cfg| {
                cfg.snapshot_every = 8;
                cfg.follower_idle = Duration::from_millis(1);
                cfg.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(4096))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(DiskViewStore::open_runs_with_clock(
                        bad_dir.clone(),
                        bc.clone(),
                        ck1.clone(),
                    )?),
                ))
            })
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "mirror" }),
                    Box::new(DiskViewStore::open_runs_with_clock(
                        good_dir.clone(),
                        gc.clone(),
                        ck2.clone(),
                    )?),
                ))
            })
            .sink(move |_| Box::new(sink_c.clone()))
            .start()
            .expect("runtime start")
    };

    let rt = start_rt(&disk, &clock, &sink);
    assert!(rt.health().is_ok());
    assert_eq!(rt.health().views_out_of_service, 0);

    // Populate enough records to flush finalized sorted runs on both views.
    let mut last = Lsn::ZERO;
    for id in 1..=36u64 {
        let acct = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        last = accept_remind(&rt, acct, id, vec![b'x'; 80]);
    }
    let bad_view = rt.handle().view("accounts").expect("accounts view");
    let good_view = rt.handle().view("mirror").expect("mirror view");
    wait_for("both views caught up", || {
        bad_view.checkpoint(0).unwrap() == last && good_view.checkpoint(0).unwrap() == last
    });
    assert!(
        disk.dir("view_bad")
            .list()
            .unwrap()
            .iter()
            .any(|n| parse_run_name(n).is_some()),
        "expected finalized sorted run in view_bad"
    );

    // Rot a data block in view_bad's first finalized run while the partition is idle.
    let run_name = first_run_file(&disk, "view_bad");
    assert!(disk.corrupt("view_bad", &run_name, 4096, 0x01));

    // A reader scan hits the bad block, records DAMAGE, and refuses by name.
    let scan_err = bad_view
        .scan(0, b"", |_, _| true)
        .expect_err("rotted run must fail scan");
    let StoreError::Corrupt(mark) = scan_err else {
        panic!("expected Corrupt, got {scan_err:?}");
    };
    let disk_mark = DiskViewStore::damage_at(&*disk.dir("view_bad"), &bad_cfg)
        .expect("damage_at")
        .expect("durable DAMAGE written");
    assert_eq!(mark, disk_mark);
    assert!(mark.contains("accounts"), "mark names view: {mark}");
    assert!(
        mark.contains("unit") || mark.contains("block"),
        "mark names unit/block: {mark}"
    );
    assert!(mark.contains("file"), "mark names file: {mark}");
    assert!(
        mark.contains("scan") || mark.contains("lookup"),
        "mark names what found it: {mark}"
    );
    assert!(
        mark.contains("2023-11-14") && mark.contains("UTC"),
        "mark carries UTC timestamp from clock: {mark}"
    );

    // Even with zero new writes, health observes the reader-discovered mark promptly.
    wait_for("health reports out-of-service view", || {
        let h = rt.health();
        h.views_out_of_service == 1 && !h.is_ok()
    });
    let h = rt.health();
    assert!(h.stopped.is_empty(), "partition stays serving");
    assert!(
        h.followers.iter().any(|(p, name, err)| *p == 0
            && name == "accounts"
            && err == &format!("out of service: {mark}")),
        "health.followers missing exact out-of-service entry: {:?}",
        h.followers
    );
    assert!(
        !h.follower_lag.iter().any(|f| f.follower == "accounts"),
        "out-of-service view lag slot should be deactivated: {:?}",
        h.follower_lag
    );

    // Commands, mirror view, sink, subscription, and log release all continue
    // with zero refused appends.
    let mut sub = rt.handle().subscribe("alice");
    assert!(matches!(
        sub.recv_timeout(PATIENCE).expect("subscribed"),
        Some(Outcome::Subscribed { .. })
    ));
    let mut pushes = 0usize;
    for id in 37..=110u64 {
        let acct = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        if acct == "alice" {
            last = accept_deposit(&rt, acct, id);
            let item = sub.recv_timeout(PATIENCE).expect("push");
            assert!(matches!(item, Some(Outcome::Push { .. })), "{item:?}");
            pushes += 1;
        } else {
            last = accept_remind(&rt, acct, id, vec![b'y'; 120]);
        }
    }
    assert!(pushes > 0, "subscription received live items");
    wait_for("good view and sink catch up and segment 1 releases", || {
        good_view.checkpoint(0).unwrap() == last
            && sink.last() == last
            && !log_segments(&disk, "data")
                .iter()
                .any(|s| s == "0000000001.seg")
    });
    assert_eq!(
        rt.health().views_out_of_service,
        1,
        "out-of-service view counter must be counted once"
    );
    let get_err = bad_view
        .get(0, b"reminder/000001")
        .expect_err("marked view keeps refusing");
    assert!(matches!(get_err, StoreError::Corrupt(ref m) if m == &mark));
    drop(bad_view);
    drop(good_view);
    rt.shutdown();

    // Restart with the log already released past accounts's checkpoint:
    // startup succeeds, and health reports the mark immediately before any step.
    let rt2 = start_rt(&disk, &clock, &sink);
    let h2 = rt2.health();
    assert!(!h2.is_ok(), "restarted node with marked view is degraded");
    assert_eq!(h2.views_out_of_service, 1);
    assert!(
        h2.followers.iter().any(|(p, name, err)| *p == 0
            && name == "accounts"
            && err == &format!("out of service: {mark}")),
        "startup health missing exact mark: {:?}",
        h2.followers
    );
    let bad_after = rt2.handle().view("accounts").unwrap();
    let after_err = bad_after
        .get(0, b"reminder/000001")
        .expect_err("restarted marked view refuses");
    assert!(matches!(after_err, StoreError::Corrupt(ref m) if m == &mark));

    let post = accept_deposit(&rt2, "alice", 55);
    let good_after = rt2.handle().view("mirror").unwrap();
    wait_for("good view advances after restart", || {
        good_after.checkpoint(0).unwrap() == post && sink.last() == post
    });
    rt2.shutdown();
}

#[test]
fn marks_cleared_offline_count_shown_in_health() {
    let (disk, clock) = sim_disk(905);
    let cfg = small_disk_cfg(4096, 905, "accounts", 0);

    let rt = {
        let dir = disk.dir("view");
        let vc = cfg.clone();
        let ck = Arc::new(clock.clone());
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 0;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(16 << 10))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(DiskViewStore::open_runs_with_clock(
                        dir.clone(),
                        vc.clone(),
                        ck.clone(),
                    )?),
                ))
            })
            .start()
            .expect("start")
    };
    let mut last = Lsn::ZERO;
    for id in 1..=30u64 {
        last = accept_remind(&rt, "alice", id, vec![b'm'; 80]);
    }
    let view = rt.handle().view("accounts").unwrap();
    wait_for("view catches up", || view.checkpoint(0).unwrap() == last);
    rt.shutdown();

    // Inject a transient 1-byte flip so offline check writes a real DAMAGE mark,
    // then flip it back and clear the mark via a clean whole-view offline check.
    let run_name = first_run_file(&disk, "view");
    assert!(disk.corrupt("view", &run_name, 4096, 0x01));
    let bad_report = DiskViewStore::check_dir(&*disk.dir("view")).expect("check_dir bad");
    assert!(bad_report.first_finding.is_some());

    assert!(disk.corrupt("view", &run_name, 4096, 0x01));
    let clean_report = DiskViewStore::check_dir(&*disk.dir("view")).expect("check_dir clean");
    assert!(
        clean_report.first_finding.is_none(),
        "expected clean check: {:?}",
        clean_report.first_finding
    );
    assert!(clean_report.already_marked);

    let log_dir = disk
        .dir("data")
        .subdir("p0000")
        .unwrap()
        .subdir("log")
        .unwrap();
    let wal = Wal::open(
        log_dir,
        WalConfig {
            segment_size: 16 << 10,
            ..WalConfig::default()
        },
    )
    .expect("open wal");
    let mut reader = wal.reader().expect("wal reader");
    let anchor = reader.anchor(last).expect("anchor").expect("some anchor");
    drop(reader);
    drop(wal);

    let cleared = DiskViewStore::clear_damage_mark(
        &*disk.dir("view"),
        &clean_report,
        LogPositionConfirmation::ChainHashMatched {
            checkpoint: last,
            anchor,
        },
    )
    .expect("clear_damage_mark");
    assert_eq!(cleared, 1);

    let rt2 = {
        let dir = disk.dir("view");
        let vc = cfg.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 0;
                c.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(16 << 10))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(DiskViewStore::open_runs(dir.clone(), vc.clone())?),
                ))
            })
            .start()
            .expect("restart after mark cleared")
    };
    let h = rt2.health();
    assert!(h.is_ok(), "repaired view should be healthy: {h:?}");
    assert_eq!(h.views_out_of_service, 0);
    assert_eq!(h.view_marks_cleared, vec![(0, "accounts".to_string(), 1)]);
    rt2.shutdown();
}

#[test]
fn behind_disk_view_goes_out_of_service_while_good_view_serves() {
    let (disk, _clock) = sim_disk(911);
    let good_cfg = small_disk_cfg(4096, 911, "good", 0);
    let stale_cfg = small_disk_cfg(4096, 912, "stale", 0);

    // Phase 1: open both views at position 3, then shut down cleanly (unmarked).
    {
        let gd = disk.dir("good");
        let sd = disk.dir("stale");
        let gc = good_cfg.clone();
        let sc = stale_cfg.clone();
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 8;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(4096))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "good" }),
                    Box::new(DiskViewStore::open_runs(gd.clone(), gc.clone())?),
                ))
            })
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "stale" }),
                    Box::new(DiskViewStore::open_runs(sd.clone(), sc.clone())?),
                ))
            })
            .start()
            .expect("phase 1 start");
        let mut last = Lsn::ZERO;
        for i in 1..=3u64 {
            last = accept_deposit(&rt, "alice", i);
        }
        let gv = rt.handle().view("good").unwrap();
        let sv = rt.handle().view("stale").unwrap();
        wait_for("phase 1 caught up", || {
            gv.checkpoint(0).unwrap() == last && sv.checkpoint(0).unwrap() == last
        });
        rt.shutdown();
    }

    // Phase 2: advance log and release segment 1 without opening `stale`.
    {
        let gd = disk.dir("good");
        let gc = good_cfg.clone();
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 8;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(4096))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "good" }),
                    Box::new(DiskViewStore::open_runs(gd.clone(), gc.clone())?),
                ))
            })
            .start()
            .expect("phase 2 start");
        let mut last = Lsn::ZERO;
        for id in 1..=60u64 {
            last = accept_remind(&rt, "bob", id, vec![b'z'; 120]);
        }
        let gv = rt.handle().view("good").unwrap();
        wait_for("segment 1 released", || {
            gv.checkpoint(0).unwrap() == last
                && !log_segments(&disk, "data")
                    .iter()
                    .any(|s| s == "0000000001.seg")
        });
        rt.shutdown();
    }

    // Confirm `stale` has no durable DAMAGE mark on disk.
    assert_eq!(
        DiskViewStore::damage_at(&*disk.dir("stale"), &stale_cfg).unwrap(),
        None
    );

    // Phase 3: start with BOTH `stale` (behind log start) and `good`.
    // Startup must succeed; `stale` goes out of service while `good` and commands serve.
    let stale_handle: Arc<Mutex<Option<DiskViewHandle>>> = Arc::new(Mutex::new(None));
    let stale_handle_slot = Arc::clone(&stale_handle);
    let rt = {
        let gd = disk.dir("good");
        let sd = disk.dir("stale");
        let gc = good_cfg.clone();
        let sc = stale_cfg.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 8;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(4096))
            .view(move |_| {
                Ok((
                    Box::new(NamedAccounts { name: "good" }),
                    Box::new(DiskViewStore::open_runs(gd.clone(), gc.clone())?),
                ))
            })
            .view(move |_| {
                let store = DiskViewStore::open_runs(sd.clone(), sc.clone())?;
                *stale_handle_slot.lock().expect("lock") = Some(store.handle());
                Ok((Box::new(NamedAccounts { name: "stale" }), Box::new(store)))
            })
            .start()
            .expect("behind disk view must not fail node startup")
    };

    let h = rt.health();
    assert!(!h.is_ok(), "behind view must degrade health");
    assert_eq!(h.views_out_of_service, 1);
    assert!(
        h.followers.iter().any(|(p, name, err)| {
            *p == 0
                && name == "stale"
                && err.starts_with("out of service: ")
                && err.contains("stale")
                && err.contains("behind")
        }),
        "expected out-of-service entry for stale: {:?}",
        h.followers
    );

    let sv = rt.handle().view("stale").unwrap();
    assert_eq!(sv.checkpoint(0).unwrap(), Lsn(3));
    let get_err = sv.get(0, b"last/alice").expect_err("stale get refused");
    assert!(
        matches!(get_err, StoreError::Corrupt(ref m) if m.contains("stale") && m.contains("behind")),
        "unexpected error: {get_err:?}"
    );
    let scan_err = sv
        .scan(0, b"", |_, _| true)
        .expect_err("stale scan refused");
    assert!(matches!(scan_err, StoreError::Corrupt(_)));

    // Any backup handle grabbed inside the closure must fail promptly rather than hang.
    let h_stale = stale_handle
        .lock()
        .expect("lock")
        .take()
        .expect("handle captured");
    assert!(h_stale.backup(0).is_err());

    // Good view and commands keep serving normally.
    let post = accept_deposit(&rt, "carol", 77);
    let gv = rt.handle().view("good").unwrap();
    wait_for("good view serves new write", || {
        gv.checkpoint(0).unwrap() == post
    });
    assert!(gv.get(0, b"last/carol").unwrap().is_some());
    rt.shutdown();
}

#[test]
fn backup_pin_holds_log_moves_on_newer_backup_and_drops_at_bound() {
    let seg_bytes = 16 << 10;
    let (disk, _clock) = sim_disk(921);
    let cfg = small_disk_cfg(4096, 921, "accounts", 0);
    let handle_slot: Arc<Mutex<Option<DiskViewHandle>>> = Arc::new(Mutex::new(None));
    let slot_c = Arc::clone(&handle_slot);

    // Part A: pin bound of 3 segments (`48 KiB`), with 4 KiB write units giving
    // 3 or 4 sequential single-record batches per 16 KiB segment.
    let rt = {
        let dir = disk.dir("view");
        let vc = cfg.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(move |c| {
                c.snapshot_every = 3;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
                c.view_pin_bytes = 3 * seg_bytes;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(seg_bytes))
            .view(move |_| {
                let store = DiskViewStore::open_runs(dir.clone(), vc.clone())?;
                *slot_c.lock().expect("lock") = Some(store.handle());
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(store),
                ))
            })
            .start()
            .expect("start")
    };
    let vh = handle_slot.lock().expect("lock").clone().expect("handle");
    let view = rt.handle().view("accounts").unwrap();

    // Commit LSNs 1 and 2 inside segment 1 and take backup 1 at P1 = 2 (so P1 + 1 = 3
    // lies in segment 1).
    accept_deposit(&rt, "alice", 1);
    let mut last = accept_deposit(&rt, "alice", 2);
    assert_eq!(last, Lsn(2));
    wait_for("view at P1", || view.checkpoint(0).unwrap() == last);
    let bk1 = vh.backup(0).expect("backup 1");
    assert_eq!(bk1.position, Lsn(2));

    // Advance sequentially to LSN 9: snapshots land at 3, 6, and 9 (older = 6,
    // strictly past segment 1), while durable segments holding LSN >= 3 are at
    // most 3 segments (<= view_pin_bytes), so backup 1 keeps segment 1 pinned.
    for i in 3..=9u64 {
        last = accept_deposit(&rt, "bob", i);
    }
    assert_eq!(last, Lsn(9));
    wait_for("view caught up at LSN 9 within pin bound", || {
        view.checkpoint(0).unwrap() == last
    });
    std::thread::sleep(Duration::from_millis(25));
    let segs_pinned = log_segments(&disk, "data");
    assert!(
        segs_pinned.iter().any(|s| s == "0000000001.seg"),
        "backup 1 pin must hold segment 1 while within view_pin_bytes: {segs_pinned:?}"
    );
    assert_eq!(rt.health().view_pins_dropped, 0);

    // Take backup 2 at P2 = 9 (inside segment 3): pin moves up, releasing segment 1.
    let bk2 = vh.backup(0).expect("backup 2");
    assert_eq!(bk2.position, Lsn(9));
    let p2 = bk2.position;
    wait_for("segment 1 released after pin moved to P2", || {
        !log_segments(&disk, "data")
            .iter()
            .any(|s| s == "0000000001.seg")
    });
    assert_eq!(rt.health().view_pins_dropped, 0);

    // Write enough sequential commits past P2 to exceed 3 * seg_bytes: pin must
    // drop, counter increments once, health line notes P2, segment 3 releases,
    // and zero appends are refused.
    for i in 10..=36u64 {
        last = accept_deposit(&rt, "dave", i);
    }
    wait_for("pin at P2 dropped and segment 3 released", || {
        let h = rt.health();
        view.checkpoint(0).unwrap() == last
            && h.view_pins_dropped == 1
            && !log_segments(&disk, "data")
                .iter()
                .any(|s| s == "0000000003.seg")
    });
    let h = rt.health();
    assert!(h.is_ok(), "dropped pin is a warning, not unhealthy: {h:?}");
    let expected_phrase = format!("backup at {p2} no longer pins the log");
    assert!(
        h.view_pin_notes.iter().any(|(p, name, note)| *p == 0
            && name == "accounts"
            && note.contains(&expected_phrase)),
        "expected {expected_phrase:?} in {:?}",
        h.view_pin_notes
    );
    // Further writes must not re-count the already-dropped pin.
    for i in 37..=48u64 {
        last = accept_deposit(&rt, "erin", i);
    }
    wait_for("more writes processed", || {
        view.checkpoint(0).unwrap() == last
    });
    assert_eq!(rt.health().view_pins_dropped, 1);
    rt.shutdown();

    // Part B: view_pin_bytes == 0 pins nothing and never increments view_pins_dropped.
    let (disk0, _clock0) = sim_disk(922);
    let slot0: Arc<Mutex<Option<DiskViewHandle>>> = Arc::new(Mutex::new(None));
    let slot0_c = Arc::clone(&slot0);
    let rt0 = {
        let dir = disk0.dir("view");
        let vc = small_disk_cfg(4096, 922, "accounts", 0);
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 4;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
                c.view_pin_bytes = 0;
            })
            .storage(DirStorage::new(disk0.dir("data")).segment_size(4096))
            .view(move |_| {
                let store = DiskViewStore::open_runs(dir.clone(), vc.clone())?;
                *slot0_c.lock().expect("lock") = Some(store.handle());
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(store),
                ))
            })
            .start()
            .expect("start zero pin")
    };
    let vh0 = slot0.lock().expect("lock").clone().expect("handle");
    let v0 = rt0.handle().view("accounts").unwrap();
    let p0 = accept_deposit(&rt0, "alice", 10);
    wait_for("v0 caught up", || v0.checkpoint(0).unwrap() == p0);
    vh0.backup(0).expect("backup with zero pin");
    let mut end0 = p0;
    for id in 1..=60u64 {
        end0 = accept_remind(&rt0, "bob", id, vec![b'0'; 140]);
    }
    wait_for("segment 1 released with view_pin_bytes == 0", || {
        v0.checkpoint(0).unwrap() == end0
            && !log_segments(&disk0, "data")
                .iter()
                .any(|s| s == "0000000001.seg")
    });
    assert_eq!(rt0.health().view_pins_dropped, 0);
    assert!(rt0.health().view_pin_notes.is_empty());
    rt0.shutdown();
}

#[test]
fn startup_warns_without_refusal_when_configured_pins_exceed_free_space() {
    let tmp = TempDir::new("pin-space");
    let data_path = tmp.0.join("data");
    let views_path = tmp.0.join("views");
    std::fs::create_dir_all(&data_path).expect("data dir");
    std::fs::create_dir_all(&views_path).expect("views dir");
    let avail = zr_io::system::free_bytes(&data_path).expect("free_bytes");
    // Choose a per-partition pin under `avail` whose 2-partition sum stays well
    // above `avail` (~1.5x) even while parallel tests delete temporary files.
    let over_per_part = (avail / 2).saturating_add((avail / 4).max(1));

    let open_with_pin = |pin_bytes: u64| {
        let storage = DirStorage::open(&data_path).expect("DirStorage::open");
        let vp = views_path.clone();
        Runtime::builder(Ledger)
            .partitions(2)
            .configure(move |c| {
                c.snapshot_every = 0;
                c.scrub_rate = 0;
                c.view_pin_bytes = pin_bytes;
            })
            .storage(storage)
            .view(move |p| {
                let pdir = StdDir::open(vp.join(format!("p{p}")), StdOptions::default())?;
                let unit = pdir.write_unit() as u64;
                let mut vc = small_disk_cfg(unit, 930 + u64::from(p), "accounts", 0);
                vc.partition = p;
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(DiskViewStore::open_runs(pdir, vc)?),
                ))
            })
            .start()
            .expect("startup must warn, never refuse, when pins exceed free space")
    };

    // 2 partitions * (avail / 2 + 1) > avail -> non-fatal warning in health.
    let rt_warn = open_with_pin(over_per_part);
    let hw = rt_warn.health();
    assert!(hw.is_ok(), "pin space warning must not mark node unhealthy");
    let warning = hw
        .view_pin_warning
        .as_deref()
        .expect("expected view_pin_warning");
    assert!(
        warning.contains("the pin refuses no append; the device is the bound"),
        "{warning}"
    );
    assert!(warning.contains("2 partition(s)"), "{warning}");
    rt_warn.shutdown();

    // Small pin well below free space -> no warning.
    let rt_ok = open_with_pin(4096.min(avail / 4));
    assert_eq!(rt_ok.health().view_pin_warning, None);
    rt_ok.shutdown();

    // Zero pin -> no warning.
    let rt_zero = open_with_pin(0);
    assert_eq!(rt_zero.health().view_pin_warning, None);
    rt_zero.shutdown();
}

#[test]
fn single_node_online_backup_anchor_format1_and_released_batch() {
    // 1. Online backup carries exact LogAnchor matching offline backup and WalReader::anchor.
    let (disk, _clock) = sim_disk(941);
    let cfg = small_disk_cfg(4096, 941, "accounts", 7);
    let alice_cfg = small_disk_cfg(4096, 942, "alice_only", 7);
    let h_acc: Arc<Mutex<Option<DiskViewHandle>>> = Arc::new(Mutex::new(None));
    let h_alice: Arc<Mutex<Option<DiskViewHandle>>> = Arc::new(Mutex::new(None));
    let h_acc_c = Arc::clone(&h_acc);
    let h_alice_c = Arc::clone(&h_alice);

    let rt = {
        let d_acc = disk.dir("view_acc");
        let d_alice = disk.dir("view_alice");
        let vc = cfg.clone();
        let ac = alice_cfg.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 4;
                c.follower_idle = Duration::from_millis(1);
                c.scrub_rate = 0;
                // Disable backup pinning here so segment 1 (holding only LSN 1)
                // can be released after taking an early online backup.
                c.view_pin_bytes = 0;
            })
            .storage(DirStorage::new(disk.dir("data")).segment_size(4096))
            .view(move |_| {
                let store = DiskViewStore::open_runs(d_acc.clone(), vc.clone())?;
                *h_acc_c.lock().expect("lock") = Some(store.handle());
                Ok((
                    Box::new(NamedAccounts { name: "accounts" }),
                    Box::new(store),
                ))
            })
            .view(move |_| {
                let store = DiskViewStore::open_runs(d_alice.clone(), ac.clone())?;
                *h_alice_c.lock().expect("lock") = Some(store.handle());
                Ok((Box::new(AliceOnly), Box::new(store)))
            })
            .start()
            .expect("start")
    };
    let vh_acc = h_acc.lock().expect("lock").clone().expect("acc handle");
    let vh_alice = h_alice.lock().expect("lock").clone().expect("alice handle");
    let v_acc = rt.handle().view("accounts").unwrap();
    let v_alice = rt.handle().view("alice_only").unwrap();

    // LSN 1 touches alice; wait for alice_only to commit LSN 1 alone before appending
    // bob-only records so ViewFollower does not fold LSNs 1..=5 into a single commit.
    let first_lsn = accept_deposit(&rt, "alice", 10);
    assert_eq!(first_lsn, Lsn(1));
    wait_for("alice_only commits Lsn(1)", || {
        v_alice.checkpoint(0).unwrap() == Lsn(1)
    });
    let mut last = first_lsn;
    for i in 2..=5u64 {
        last = accept_deposit(&rt, "bob", i);
    }
    wait_for("views caught up", || {
        v_acc.checkpoint(0).unwrap() == last && v_alice.checkpoint(0).unwrap() == Lsn(1)
    });

    // Online backup of accounts carries exact anchor at `last`.
    let online = vh_acc.backup(0).expect("online backup");
    assert_eq!(online.position, last);
    let online_anchor = online.anchor.expect("online backup carries anchor");
    assert!(online_anchor.contains(last));

    // Roll and release segment 1 using bob-only records so alice_only stays healthy
    // at checkpoint 1 while batch 1 is released.
    for id in 1..=60u64 {
        last = accept_remind(&rt, "bob", id, vec![b'b'; 120]);
    }
    wait_for(
        "segment 1 released while alice_only remains at Lsn(1)",
        || {
            v_acc.checkpoint(0).unwrap() == last
                && v_alice.checkpoint(0).unwrap() == Lsn(1)
                && !log_segments(&disk, "data")
                    .iter()
                    .any(|s| s == "0000000001.seg")
        },
    );

    // Online backup of alice_only at released Lsn(1) records anchor == None.
    let released_bk = vh_alice.backup(1).expect("released backup");
    assert_eq!(released_bk.position, Lsn(1));
    assert_eq!(released_bk.anchor, None);

    // Online backup of accounts at current `last` to compare with offline backup.
    let online_tip = vh_acc.backup(0).expect("online tip backup");
    assert_eq!(online_tip.position, last);
    let tip_anchor = online_tip.anchor.expect("tip anchor");
    drop((v_acc, v_alice, vh_acc, vh_alice));
    rt.shutdown();

    // Offline backup reads the exact same anchor from WalReader.
    let log_dir = disk
        .dir("data")
        .subdir("p0000")
        .unwrap()
        .subdir("log")
        .unwrap();
    let wal = Wal::open(
        log_dir,
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
    )
    .expect("open wal");
    let mut reader = wal.reader().expect("wal reader");
    assert_eq!(reader.anchor(Lsn::ZERO).unwrap(), None);
    assert_eq!(reader.anchor(Lsn(1)).unwrap(), None);
    assert_eq!(reader.anchor(Lsn(last.0 + 100)).unwrap(), None);
    let wal_anchor = reader.anchor(last).unwrap().expect("wal anchor at tip");
    assert_eq!(wal_anchor, tip_anchor);
    assert_eq!(
        reader.chain_hash_at(last).unwrap(),
        Some(tip_anchor.chain_hash)
    );
    let offline = DiskViewStore::backup_offline(disk.dir("view_acc"), &cfg, 0, |p| {
        reader.anchor(p).ok().flatten()
    })
    .expect("offline backup");
    assert_eq!(offline.anchor, online_tip.anchor);

    // Released-batch backup (anchor == None) is refused for a peer by name.
    let rel_sub = disk
        .dir("view_alice")
        .open_subdir(released_bk.dir_name.as_deref().expect("dir_name"))
        .unwrap()
        .expect("backup subdir");
    let peer_dst = disk.dir("peer_empty");
    let peer_store = DiskViewStore::open_runs(peer_dst.clone(), alice_cfg.clone()).unwrap();
    drop(peer_store);
    let before_rel = snapshot_dir_bytes(&*peer_dst);
    let oracle_rel = StaticLogOracle::new(Some(Lsn(2)), last);
    let err = DiskViewStore::restore_from_peer(&*peer_dst, &*rel_sub, &alice_cfg, &oracle_rel)
        .expect_err("peer restore without anchor must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("no chain hash"),
        "expected refusal naming missing chain hash, got: {msg}"
    );
    assert_eq!(snapshot_dir_bytes(&*peer_dst), before_rel);

    // Peer backup whose anchor disagrees with the receiver's log is refused before
    // any file in the receiver directory changes.
    let tip_sub = disk
        .dir("view_acc")
        .open_subdir(offline.dir_name.as_deref().expect("dir_name"))
        .unwrap()
        .expect("tip subdir");
    let recv_dir = disk.dir("peer_recv");
    let recv_store = DiskViewStore::open_runs(recv_dir.clone(), cfg.clone()).unwrap();
    drop(recv_store);
    let before_mismatch = snapshot_dir_bytes(&*recv_dir);
    let wrong_anchor = LogAnchor {
        chain_hash: tip_anchor.chain_hash ^ 0xdead_beef,
        ..tip_anchor
    };
    let oracle_bad = StaticLogOracle::new(reader.first(), last).with_anchor(last, wrong_anchor);
    let err = DiskViewStore::restore_from_peer(&*recv_dir, &*tip_sub, &cfg, &oracle_bad)
        .expect_err("mismatched anchor must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("differs from this replica's log"),
        "expected mismatch refusal, got: {msg}"
    );
    assert_eq!(snapshot_dir_bytes(&*recv_dir), before_mismatch);

    // 2. Format-1 WAL segment carries no chain hash -> WalReader::anchor returns Ok(None).
    let (f1_disk, _) = sim_disk(949);
    let seg_len = 4096usize;
    let mut seg = vec![0u8; seg_len];
    seg[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    seg[8..16].copy_from_slice(&1u64.to_le_bytes());
    seg[16..24].copy_from_slice(&1u64.to_le_bytes());
    seg[24..32].copy_from_slice(&(seg_len as u64).to_le_bytes());
    let hcrc = crc32c(&seg[..60]);
    seg[60..64].copy_from_slice(&hcrc.to_le_bytes());
    let payload = b"legacy-v1-record";
    let mut body = Vec::new();
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend_from_slice(payload);
    let bh = &mut seg[64..96];
    bh[0..4].copy_from_slice(b"ZRB1");
    bh[4..8].copy_from_slice(&1u32.to_le_bytes());
    bh[8..16].copy_from_slice(&1u64.to_le_bytes());
    bh[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    bh[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
    let bcrc = crc32c(&bh[..28]);
    bh[28..32].copy_from_slice(&bcrc.to_le_bytes());
    seg[96..96 + body.len()].copy_from_slice(&body);
    let wal_dir = f1_disk.dir("wal");
    let mut f = wal_dir.create("0000000001.seg").unwrap();
    f.write_at(0, &seg).unwrap();
    f.sync().unwrap();
    wal_dir.sync().unwrap();
    drop(f);

    let f1_wal = Wal::open(
        wal_dir,
        WalConfig {
            segment_size: seg_len as u64,
            ..WalConfig::default()
        },
    )
    .expect("open format-1 wal");
    let mut f1_reader = f1_wal.reader().expect("f1 reader");
    assert_eq!(f1_reader.last(), Lsn(1));
    assert_eq!(f1_reader.anchor(Lsn(1)).unwrap(), None);
    assert_eq!(f1_reader.anchor(Lsn::ZERO).unwrap(), None);
}

#[test]
fn idle_disk_view_drains_owed_bytes_without_further_commits() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use zr_core::{LogAnchor, Submitted, ViewReader, ViewStore};

    struct TrackedDiskViewStore {
        inner: DiskViewStore,
        owed: Arc<AtomicU64>,
        saw_nonzero: Arc<AtomicBool>,
        steps_after_commit: Arc<AtomicU64>,
        commits_done: Arc<AtomicBool>,
    }

    impl ViewStore for TrackedDiskViewStore {
        fn checkpoint(&self) -> Lsn {
            self.inner.checkpoint()
        }
        fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
            self.inner.commit(batch, checkpoint)?;
            let o = self.inner.stats().owed_bytes;
            self.owed.store(o, Ordering::Release);
            if o > 0 {
                self.saw_nonzero.store(true, Ordering::Release);
            }
            Ok(())
        }
        fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
            self.inner.submit(batch, checkpoint)
        }
        fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
            self.inner.poll_durable()
        }
        fn wait_durable(&mut self, timeout: Duration) {
            self.inner.wait_durable(timeout)
        }
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get(key)
        }
        fn scan(
            &self,
            prefix: &[u8],
            visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
        ) -> Result<(), StoreError> {
            self.inner.scan(prefix, visit)
        }
        fn reader(&self) -> Option<Arc<dyn ViewReader>> {
            self.inner.reader()
        }
        fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
            self.inner.set_catching_up(catching_up)
        }
        fn damage(&self) -> Option<String> {
            self.inner.damage()
        }
        fn pin(&self) -> Option<Lsn> {
            self.inner.pin()
        }
        fn marks_cleared(&self) -> u64 {
            self.inner.marks_cleared()
        }
        fn isolates_behind(&self) -> bool {
            self.inner.isolates_behind()
        }
        fn is_durable(&self) -> bool {
            self.inner.is_durable()
        }
        fn replace_all(
            &mut self,
            entries: &[(Vec<u8>, Vec<u8>)],
            checkpoint: Lsn,
        ) -> Result<bool, StoreError> {
            self.inner.replace_all(entries, checkpoint)
        }
        fn serve(
            &mut self,
            anchor: &mut dyn FnMut(Lsn) -> Option<LogAnchor>,
        ) -> Result<(), StoreError> {
            <DiskViewStore as ViewStore>::serve(&mut self.inner, anchor)
        }
        fn step(&mut self) -> Result<u64, StoreError> {
            let rem = self.inner.step()?;
            self.owed.store(rem, Ordering::Release);
            if rem > 0 {
                self.saw_nonzero.store(true, Ordering::Release);
            }
            if self.commits_done.load(Ordering::Acquire) {
                self.steps_after_commit.fetch_add(1, Ordering::Relaxed);
            }
            Ok(rem)
        }
    }

    struct FanoutView;
    impl Projection<Ledger> for FanoutView {
        fn name(&self) -> &str {
            "fanout"
        }
        fn project(
            &mut self,
            lsn: Lsn,
            _at: Timestamp,
            _key: &[u8],
            _fact: &Fact,
            out: &mut ViewBatch,
        ) {
            for i in 0..8u32 {
                let mut key = [0u8; 12];
                key[0..8].copy_from_slice(&lsn.0.wrapping_mul(2_654_435_761).to_le_bytes());
                key[8..12].copy_from_slice(&i.to_le_bytes());
                let val = vec![(lsn.0 as u8).wrapping_add(i as u8); 1500];
                out.put(key.to_vec(), val);
            }
        }
    }

    let (disk, _clock) = sim_disk(332);
    let mut cfg = small_disk_cfg(4096, 332, "fanout", 0);
    cfg.level0_runs = 2;
    cfg.l0_stop = 8;
    cfg.run_bytes = 4 * 4096;
    cfg.table_bytes = 2 * 4096;
    cfg.max_batch_bytes = 64 << 10;

    let owed = Arc::new(AtomicU64::new(0));
    let saw_nonzero = Arc::new(AtomicBool::new(false));
    let steps_after_commit = Arc::new(AtomicU64::new(0));
    let commits_done = Arc::new(AtomicBool::new(false));

    let owed_c = Arc::clone(&owed);
    let nonzero_c = Arc::clone(&saw_nonzero);
    let steps_c = Arc::clone(&steps_after_commit);
    let done_c = Arc::clone(&commits_done);
    let view_dir = disk.dir("view");

    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 0;
            c.snapshot_on_shutdown = false;
            c.follower_idle = Duration::from_millis(1);
            c.scrub_rate = 0;
        })
        .storage(DirStorage::new(disk.dir("data")).segment_size(64 << 10))
        .view(move |_| {
            let inner = DiskViewStore::open_runs(view_dir.clone(), cfg.clone())?;
            Ok((
                Box::new(FanoutView),
                Box::new(TrackedDiskViewStore {
                    inner,
                    owed: owed_c.clone(),
                    saw_nonzero: nonzero_c.clone(),
                    steps_after_commit: steps_c.clone(),
                    commits_done: done_c.clone(),
                }),
            ))
        })
        .start()
        .expect("start");

    let view = rt.handle().view("fanout").unwrap();
    for i in 1..=24u64 {
        let last = accept_deposit(&rt, &format!("u{i}"), i);
        // Let each commit land as its own table (> table_bytes) so multiple
        // L0 runs accumulate and accrue real compaction debt (`owed_bytes > 0`)
        // instead of coalescing into a single oversized ViewBatch.
        let deadline = Instant::now() + PATIENCE;
        while view.checkpoint(0).unwrap() < last {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for view commit {i} ({last}); health={:?}",
                rt.health()
            );
            std::thread::yield_now();
        }
    }
    commits_done.store(true, Ordering::Release);

    // Wait while idle (zero further commits) until `step()` drains `owed_bytes` to 0.
    wait_for("idle disk view drains owed_bytes to zero", || {
        owed.load(Ordering::Acquire) == 0 && steps_after_commit.load(Ordering::Acquire) >= 1
    });
    assert!(
        saw_nonzero.load(Ordering::Acquire),
        "expected workload to accrue owed_bytes > 0 before idle drain"
    );
    assert_eq!(owed.load(Ordering::Acquire), 0);
    rt.shutdown();
}
