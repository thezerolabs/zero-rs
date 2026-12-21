//! Multi-partition runtime group boot isolation test: when one partition's log
//! store fails to open, healthy sibling partitions start, elect a primary, and
//! serve commands while the failed partition is reported stopped and refuses
//! requests with `RefusalCode::Stopped`.

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, GroupConfig, Inbound, Outcome, PeerLinks, ReplicaConfig, RunBook, RunEntry,
    Runtime, Storage,
};
use zr_cluster::Role;
use zr_core::{PartitionId, Partitioner, RefusalCode, RoutingSeed};
use zr_io::{Dir, DirLock, File, Pending, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_secs(30);

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

struct NoopLinks;

impl PeerLinks for NoopLinks {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }

    fn cluster(&self, _group: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
        true
    }

    fn stop(&self) {}
}

struct UnreadableMarkDir {
    inner: Arc<dyn Dir>,
    fail_doubt: Arc<AtomicBool>,
}

impl Dir for UnreadableMarkDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if name == "doubt.mark" && self.fail_doubt.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected unreadable doubt.mark",
            ));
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
        self.inner.subdir(name)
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

struct FailPart0Storage {
    inner: DirStorage,
    fail_doubt: Arc<AtomicBool>,
}

impl Storage for FailPart0Storage {
    fn lock(&mut self) -> Result<Option<zr_io::DirLock>, zero_rs_runtime::RuntimeError> {
        self.inner.lock()
    }

    fn check_partitions(&mut self, partitions: u32) -> Result<(), zr_core::StoreError> {
        self.inner.check_partitions(partitions)
    }

    fn check_partition_routing(
        &mut self,
        partitions: u32,
        expected_seed: Option<RoutingSeed>,
        rule: zr_core::PartitionRule,
    ) -> Result<(RoutingSeed, zr_core::PartitionRule), zr_core::StoreError> {
        self.inner
            .check_partition_routing(partitions, expected_seed, rule)
    }

    fn replica(
        &mut self,
        partition: PartitionId,
    ) -> Result<zero_rs_runtime::ReplicaDirs, zero_rs_runtime::RuntimeError> {
        let mut dirs = self.inner.replica(partition)?;
        if partition == 0 {
            dirs.log = Arc::new(UnreadableMarkDir {
                inner: dirs.log,
                fail_doubt: self.fail_doubt.clone(),
            });
        }
        Ok(dirs)
    }

    fn log(
        &mut self,
        partition: PartitionId,
    ) -> Result<Box<dyn zr_core::Log>, zero_rs_runtime::RuntimeError> {
        self.inner.log(partition)
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn zr_core::SnapshotStore>>, zero_rs_runtime::RuntimeError> {
        self.inner.snapshots(partition)
    }

    fn runs(
        &mut self,
        build: &mut dyn for<'a> FnMut(&'a RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, zr_core::StoreError> {
        self.inner.runs(build)
    }
}

fn key_for_partition(partitioner: &Partitioner, target: PartitionId) -> String {
    for i in 0..10_000u32 {
        let k = format!("acct-{i}");
        if partitioner.partition_of(k.as_bytes()) == target {
            return k;
        }
    }
    panic!("could not find key routing to partition {target}");
}

#[test]
fn failed_partition_is_isolated_while_sibling_serves() {
    let disk = SimDisk::new(327, SimClock::new(0));
    let fail_doubt = Arc::new(AtomicBool::new(false));
    let partitioner = Partitioner::new(2, GROUP_SEED);
    let key0 = key_for_partition(&partitioner, 0);
    let key1 = key_for_partition(&partitioner, 1);

    // First boot cleanly so both partitions are formatted with valid superblocks.
    {
        let mut gcfg = GroupConfig::new(327, 0, 1, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.tune = quick;
        let rt = Runtime::builder(Ledger)
            .partitions(2)
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, Arc::new(NoopLinks))
            .start()
            .unwrap();
        let deadline = Instant::now() + SETTLE;
        while rt
            .members(1)
            .ok()
            .and_then(|m| m.active().map(|a| a.consensus_role))
            != Some(Role::Primary)
        {
            assert!(Instant::now() < deadline, "partition 1 did not lead");
            std::thread::sleep(Duration::from_millis(10));
        }
        let seed_deadline = Instant::now() + SETTLE;
        let ans = loop {
            assert!(Instant::now() < seed_deadline, "seed command timed out");
            match rt
                .handle()
                .command(key1.clone(), Command::Deposit(25))
                .wait_timeout(PATIENCE)
                .unwrap_or_else(|_| panic!("seed command timed out"))
            {
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => break other,
            }
        };
        assert!(
            matches!(
                ans,
                Outcome::Accepted {
                    reply: Balance(25),
                    ..
                }
            ),
            "unexpected seed reply: {ans:?}"
        );
        rt.shutdown();
    }

    // Reopen with partition 0's `doubt.mark` failing reads.
    fail_doubt.store(true, Ordering::SeqCst);
    let storage = FailPart0Storage {
        inner: DirStorage::new(disk.dir("node")),
        fail_doubt,
    };
    let mut gcfg = GroupConfig::new(327, 0, 1, GROUP_SEED);
    gcfg.tune = quick;
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .storage(storage)
        .group(gcfg, Arc::new(NoopLinks))
        .start()
        .expect("healthy sibling partition must allow runtime start");

    let health = rt.health();
    assert!(
        health.stopped.iter().any(|(p, _)| *p == 0),
        "partition 0 must appear in health.stopped: {:?}",
        health.stopped
    );
    assert!(
        !health.stopped.iter().any(|(p, _)| *p == 1),
        "partition 1 must remain healthy: {:?}",
        health.stopped
    );

    let err = rt
        .handle()
        .command(key0, Command::Deposit(10))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("failed partition command timed out"));
    match err {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}"),
        other => panic!("expected Refused(Stopped), got {other:?}"),
    }

    let deadline = Instant::now() + SETTLE;
    while rt
        .members(1)
        .ok()
        .and_then(|m| m.active().map(|a| a.consensus_role))
        != Some(Role::Primary)
    {
        assert!(
            Instant::now() < deadline,
            "partition 1 did not elect primary"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let cmd_deadline = Instant::now() + SETTLE;
    let ans = loop {
        assert!(
            Instant::now() < cmd_deadline,
            "partition 1 command timed out"
        );
        match rt
            .handle()
            .command(key1.clone(), Command::Deposit(17))
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("partition 1 command timed out"))
        {
            Outcome::Refused(r)
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                ) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => break other,
        }
    };
    assert!(
        matches!(
            ans,
            Outcome::Accepted {
                reply: Balance(42),
                ..
            }
        ),
        "unexpected partition 1 reply: {ans:?}"
    );
    let bal = rt
        .handle()
        .query(key1, Query::Balance)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("partition 1 query timed out"));
    assert!(
        matches!(
            bal,
            Outcome::Answer {
                answer: Answer(42),
                ..
            }
        ),
        "unexpected partition 1 query answer: {bal:?}"
    );

    rt.shutdown();
}
