//! The profiles. In the frugal one, the default, a partition with nothing to
//! do sleeps; in the latency one it never does, and it must be pinned.
//!
//! A runtime in the latency profile takes a whole processor for each
//! partition while it runs, so the tests that start one run one at a time,
//! keep their runs short, wait for no answer without a limit, and end the
//! runtime on every path (dropping it ends it).

use std::sync::Arc;
use std::time::Duration;

use zero_rs_runtime::{
    GroupConfig, Inbound, Outcome, PeerLinks, Profile, Runtime, RuntimeError, Sleeps,
};
use zr_core::RoutingSeed;
use zr_testkit::ledger::{Command, Ledger};

/// The routing seed used by group profile tests.
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);

/// No-op peer links for single-replica configuration tests.
struct SoloLinks;

impl PeerLinks for SoloLinks {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
        Ok(())
    }
    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }
    fn send(&self, _to: u16, _version: u16, _message: bytes::Bytes) -> bool {
        false
    }
    fn stop(&self) {}
}

fn solo_group() -> GroupConfig {
    let mut cfg = GroupConfig::new(77, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg
}

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

/// Sends a command for each of `keys` keys, spread over the partitions, and
/// waits for each answer.
fn send(runtime: &Runtime<Ledger>, keys: usize) {
    let handle = runtime.handle();
    for k in 0..keys {
        match handle
            .command(format!("k{k}"), Command::Memo(vec![7; 64]))
            .wait_timeout(ANSWER)
        {
            Ok(Outcome::Accepted { .. }) => {}
            Ok(other) => panic!("a command was not accepted: {other:?}"),
            Err(_) => panic!("a command had no answer in {ANSWER:?}"),
        }
    }
}

/// How often each partition has slept so far.
fn sleeps(runtime: &Runtime<Ledger>) -> Vec<Sleeps> {
    let handle = runtime.handle();
    (0..handle.partitions())
        .map(|partition| handle.sleeps(partition))
        .collect()
}

#[test]
fn every_partition_in_the_frugal_profile_has_parked_after_a_second_without_load() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .start()
        .unwrap();
    assert_eq!(runtime.config().profile, Profile::Frugal);
    send(&runtime, 64);
    std::thread::sleep(Duration::from_secs(1));
    let slept = sleeps(&runtime);
    runtime.shutdown();
    for (partition, slept) in slept.iter().enumerate() {
        assert!(slept.parked > 0, "partition {partition}: {slept:?}");
    }
}

#[test]
fn the_latency_profile_refuses_to_start_with_partitions_that_are_not_pinned() {
    let started = Runtime::builder(Ledger)
        .memory()
        .profile(Profile::Latency)
        .start();
    match started {
        Err(RuntimeError::Config(why)) => assert!(why.contains("pin_from"), "{why}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a runtime in the latency profile started with no partition pinned");
        }
    }
}

#[test]
fn a_group_replica_in_the_latency_profile_refuses_to_start_without_pin_from() {
    let started = Runtime::builder(Ledger)
        .memory()
        .group(solo_group(), Arc::new(SoloLinks))
        .profile(Profile::Latency)
        .start();
    match started {
        Err(RuntimeError::Config(why)) => assert!(why.contains("pin_from"), "{why}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a group replica in the latency profile started without pin_from");
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn a_group_replica_in_the_latency_profile_refuses_to_start_where_nothing_can_be_pinned() {
    let started = Runtime::builder(Ledger)
        .memory()
        .group(solo_group(), Arc::new(SoloLinks))
        .profile(Profile::Latency)
        .configure(|cfg| cfg.pin_from = Some(0))
        .start();
    match started {
        Err(RuntimeError::Pin {
            partition: 0,
            core: 0,
            reason,
        }) => assert!(reason.contains("cannot pin"), "{reason}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a group replica in the latency profile started where nothing can be pinned");
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn the_latency_profile_refuses_to_start_where_nothing_can_be_pinned() {
    let started = Runtime::builder(Ledger)
        .memory()
        .profile(Profile::Latency)
        .configure(|cfg| cfg.pin_from = Some(0))
        .start();
    match started {
        Err(RuntimeError::Pin {
            partition: 0,
            core: 0,
            reason,
        }) => assert!(reason.contains("cannot pin"), "{reason}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a runtime in the latency profile started where nothing can be pinned");
        }
    }
}

#[cfg(target_os = "linux")]
mod pinned {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The first of the last two processors in a row that this process may
    /// run on, where it may run on one more besides them: the latency
    /// profile leaves a processor for the threads that are not pinned, and
    /// refuses to start where it cannot. `None` where it may not.
    fn two_processors() -> Option<usize> {
        let allowed = zr_io::thread::allowed_cores()?;
        if allowed.len() < 3 {
            return None;
        }
        allowed
            .iter()
            .filter(|core| allowed.contains(core + 1))
            .last()
    }

    /// Where a runtime of the test keeps its partitions.
    enum Kept {
        Memory,
        /// In a directory, written through io_uring or not.
        Dir {
            uring: bool,
        },
    }

    /// Starts a runtime of two partitions in the latency profile, sends it
    /// commands, leaves it without load, sends it more, and returns how
    /// often each partition slept. `None`, said on the output, where this
    /// process may not run on two processors in a row and one more.
    fn latency_run(kept: Kept) -> Option<Vec<Sleeps>> {
        let _one = one_at_a_time();
        let Some(first) = two_processors() else {
            // Not on the gate's machine, which sets the switch, and where
            // nothing of these tests may be skipped.
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "the process may run on {:?}, and this needs two processors in a row and one more",
                zr_io::thread::allowed_cores()
            );
            println!(
                "skipped: this needs two processors in a row and one more, and the process may \
                 run on {:?}",
                zr_io::thread::allowed_cores()
            );
            return None;
        };
        let builder = Runtime::builder(Ledger)
            .profile(Profile::Latency)
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
            });
        let root = std::env::temp_dir().join(format!("zr-profile-{}", std::process::id()));
        let builder = match kept {
            Kept::Memory => builder.memory(),
            Kept::Dir { uring } => {
                let _ = std::fs::remove_dir_all(&root);
                let options = zr_io::StdOptions {
                    uring,
                    ..zr_io::StdOptions::default()
                };
                builder.dir_with(&root, options)
            }
        };
        let runtime = builder.start().unwrap();
        assert_eq!(runtime.config().profile, Profile::Latency);
        send(&runtime, 64);
        // Without load, the partitions still look at their queues, logs and
        // timers, and do not sleep.
        std::thread::sleep(Duration::from_millis(200));
        send(&runtime, 64);
        let slept = sleeps(&runtime);
        runtime.shutdown();
        let _ = std::fs::remove_dir_all(&root);
        Some(slept)
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_in_memory() {
        if let Some(slept) = latency_run(Kept::Memory) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_on_a_log_written_through_io_uring() {
        if let Some(slept) = latency_run(Kept::Dir { uring: true }) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_on_a_log_written_by_a_helper_thread() {
        if let Some(slept) = latency_run(Kept::Dir { uring: false }) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_frugal_profile_sleeps_on_the_same_runs() {
        // The runs above, frugal: the partitions sleep, so the counts above
        // count what they should.
        let _one = one_at_a_time();
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        send(&runtime, 64);
        std::thread::sleep(Duration::from_millis(200));
        send(&runtime, 64);
        let slept = sleeps(&runtime);
        runtime.shutdown();
        for (partition, slept) in slept.iter().enumerate() {
            assert!(slept.parked > 0, "partition {partition}: {slept:?}");
        }
    }

    fn quick_group(c: &mut zero_rs_runtime::ReplicaConfig) {
        c.heartbeat = 20_000_000;
        c.election_timeout = 300_000_000;
        c.request_timeout = 50_000_000;
    }

    fn parse_list(text: &str) -> Vec<usize> {
        let mut cores = Vec::new();
        for part in text.trim().split(',').filter(|part| !part.is_empty()) {
            match part.split_once('-') {
                Some((from, to)) => {
                    cores.extend(from.parse::<usize>().unwrap()..=to.parse::<usize>().unwrap())
                }
                None => cores.push(part.parse().unwrap()),
            }
        }
        cores
    }

    /// All threads of this process as `(name, tid, allowed_cores)`.
    fn process_threads() -> Vec<(String, u32, Vec<usize>)> {
        let mut found = Vec::new();
        for task in std::fs::read_dir("/proc/self/task").unwrap() {
            let task = task.unwrap().path();
            let (Ok(comm), Ok(status)) = (
                std::fs::read_to_string(task.join("comm")),
                std::fs::read_to_string(task.join("status")),
            ) else {
                continue;
            };
            let Some(list) = status
                .lines()
                .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
            else {
                continue;
            };
            let id = task.file_name().unwrap().to_str().unwrap().parse().unwrap();
            found.push((comm.trim().to_string(), id, parse_list(list)));
        }
        found
    }

    fn bind_three_tcp_links() -> Vec<Arc<zero_rs_runtime::TcpLinks>> {
        let listeners: Vec<std::net::TcpListener> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs: Vec<std::net::SocketAddr> =
            listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        listeners
            .into_iter()
            .enumerate()
            .map(|(me, listener)| {
                Arc::new(
                    zero_rs_runtime::TcpLinks::new(
                        me as u16,
                        listener,
                        addrs.clone(),
                        zero_rs_runtime::LinkConfig::default(),
                    )
                    .unwrap(),
                )
            })
            .collect()
    }

    /// Sends `count` commands to whichever node currently leads partition 0.
    fn send_to_group(nodes: &[Runtime<Ledger>], count: usize, prefix: &str) {
        let handles: Vec<_> = nodes.iter().map(Runtime::handle).collect();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut leader = 0usize;
        for k in 0..count {
            let key = format!("{prefix}-{k}");
            loop {
                match handles[leader]
                    .command(key.clone(), Command::Memo(vec![5; 64]))
                    .wait_timeout(ANSWER)
                {
                    Ok(Outcome::Accepted { .. }) => break,
                    Ok(Outcome::Refused(refusal))
                        if matches!(
                            refusal.code,
                            zr_core::RefusalCode::NotLeader | zr_core::RefusalCode::Overloaded
                        ) && std::time::Instant::now() < deadline =>
                    {
                        if refusal.code == zr_core::RefusalCode::NotLeader {
                            leader = refusal
                                .leader
                                .map(|id| id as usize)
                                .filter(|id| *id < handles.len() && *id != leader)
                                .unwrap_or((leader + 1) % handles.len());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(other) => panic!("group command {key} was not accepted: {other:?}"),
                    Err(_) => panic!("group command {key} timed out"),
                }
            }
        }
    }

    #[test]
    fn a_replicated_group_in_the_latency_profile_never_sleeps_and_keeps_other_threads_off_pinned_cores()
     {
        let _one = one_at_a_time();
        let Some(allowed) = zr_io::thread::allowed_cores() else {
            return;
        };
        let cores: Vec<usize> = allowed.iter().collect();
        if cores.len() < 4 {
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "the process may run on {allowed}, and this needs at least 4 processors"
            );
            println!(
                "skipped: this needs 4 processors (3 replicas + 1 for unpinned threads), and the \
                 process may run on {allowed}"
            );
            return;
        }
        let pinned = [
            cores[cores.len() - 3],
            cores[cores.len() - 2],
            cores[cores.len() - 1],
        ];
        let earlier: Vec<u32> = process_threads().into_iter().map(|(_, id, _)| id).collect();
        let links = bind_three_tcp_links();
        let mut nodes = Vec::with_capacity(3);
        for (me, link) in links.into_iter().enumerate() {
            let mut group = GroupConfig::new(88, me as u16, 3, GROUP_SEED);
            group.new_group = true;
            group.tune = quick_group;
            let keep_off: zr_io::thread::CoreSet = pinned
                .iter()
                .copied()
                .filter(|c| *c != pinned[me])
                .collect();
            let runtime = Runtime::builder(Ledger)
                .memory()
                .group(group, link)
                .profile(Profile::Latency)
                .configure(|cfg| {
                    cfg.partitions = 1;
                    cfg.pin_from = Some(pinned[me]);
                    cfg.keep_off = keep_off;
                })
                .start()
                .unwrap();
            assert_eq!(runtime.config().profile, Profile::Latency);
            nodes.push(runtime);
        }
        send_to_group(&nodes, 16, "lat-a");
        std::thread::sleep(Duration::from_millis(200));
        send_to_group(&nodes, 16, "lat-b");

        let live = process_threads();
        let mut saw_disk = 0usize;
        let mut saw_follow = 0usize;
        let mut saw_links = 0usize;
        let mut saw_link_in = 0usize;
        for (name, id, list) in &live {
            if earlier.contains(id) {
                continue;
            }
            if name.starts_with("zr-disk-") {
                saw_disk += 1;
            } else if name.starts_with("zr-follow-") {
                saw_follow += 1;
            } else if name == "zr-link-in" {
                saw_links += 1;
                saw_link_in += 1;
            } else if name.starts_with("zr-link") {
                saw_links += 1;
            } else if !name.starts_with("zr-watch") && name != "zr-sync" && name != "zr-prepare" {
                continue;
            }
            for core in pinned {
                assert!(
                    !list.contains(&core),
                    "unpinned thread {name} ({id}) may run on {list:?}, which includes pinned core \
                     {core}"
                );
            }
        }
        let part_sleeps: Vec<(Sleeps, u64)> = nodes
            .iter()
            .map(|node| {
                let handle = node.handle();
                let s = handle.sleeps(0);
                let g = handle
                    .stats_snapshot(0)
                    .expect("partition stats")
                    .group
                    .as_deref()
                    .expect("group stats")
                    .hand
                    .sleeps;
                (s, g)
            })
            .collect();
        let healths: Vec<_> = nodes.iter().map(Runtime::health).collect();
        for node in nodes {
            node.shutdown();
        }
        assert!(
            saw_disk >= 3,
            "expected at least 3 disk threads, saw {saw_disk}"
        );
        assert!(
            saw_follow >= 3,
            "expected at least 3 follower threads, saw {saw_follow}"
        );
        assert!(
            saw_links >= 3,
            "expected at least 3 peer link threads, saw {saw_links}"
        );
        assert!(
            saw_link_in >= 1,
            "expected at least 1 inbound peer link thread, saw {saw_link_in}"
        );
        for (me, (s, g)) in part_sleeps.iter().enumerate() {
            assert_eq!(*s, Sleeps::default(), "replica {me} slept: {s:?}");
            assert_eq!(*g, 0, "replica {me} group stats recorded sleeps: {g}");
        }
        for (me, health) in healths.iter().enumerate() {
            assert!(health.is_ok(), "replica {me} unhealthy: {health:?}");
            for setting in ["pin_from", "keep_off"] {
                assert!(
                    !health.refused.iter().any(|(name, _)| *name == setting),
                    "replica {me} refused {setting}: {health:?}"
                );
            }
        }
    }

    #[test]
    fn a_replicated_group_in_the_frugal_profile_parks_when_idle() {
        let _one = one_at_a_time();
        let links = bind_three_tcp_links();
        let mut nodes = Vec::with_capacity(3);
        for (me, link) in links.into_iter().enumerate() {
            let mut group = GroupConfig::new(89, me as u16, 3, GROUP_SEED);
            group.new_group = true;
            group.tune = quick_group;
            let runtime = Runtime::builder(Ledger)
                .memory()
                .group(group, link)
                .partitions(1)
                .start()
                .unwrap();
            assert_eq!(runtime.config().profile, Profile::Frugal);
            nodes.push(runtime);
        }
        send_to_group(&nodes, 16, "frug-a");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !nodes.iter().all(|node| node.handle().sleeps(0).parked > 0) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        send_to_group(&nodes, 16, "frug-b");
        let slept: Vec<Sleeps> = nodes.iter().map(|node| node.handle().sleeps(0)).collect();
        for node in nodes {
            node.shutdown();
        }
        for (me, s) in slept.iter().enumerate() {
            assert!(s.parked > 0, "frugal replica {me} never parked: {s:?}");
        }
    }

    #[test]
    fn a_group_replica_in_the_latency_profile_refuses_when_no_core_remains_for_other_threads() {
        let _one = one_at_a_time();
        let Some(allowed) = zr_io::thread::allowed_cores() else {
            return;
        };
        if allowed.len() < 2 {
            println!("skipped: this needs two processors, and there is {allowed}");
            return;
        }
        let first = allowed.iter().next().unwrap();
        let mut keep_off = allowed;
        keep_off.remove(first);
        let started = Runtime::builder(Ledger)
            .memory()
            .group(solo_group(), Arc::new(SoloLinks))
            .profile(Profile::Latency)
            .configure(|cfg| {
                cfg.partitions = 1;
                cfg.pin_from = Some(first);
                cfg.keep_off = keep_off;
            })
            .start();
        match started {
            Err(RuntimeError::Config(why)) => {
                assert!(
                    why.contains(&format!("{} processors are needed", allowed.len() + 1)),
                    "{why}"
                );
                assert!(
                    why.contains(&format!("may run on {}", allowed.len())),
                    "{why}"
                );
            }
            Err(other) => panic!("expected Config error, got {other:?}"),
            Ok(runtime) => {
                runtime.shutdown();
                panic!("latency group replica started with no core left for unpinned threads");
            }
        }
        // Also when partitions alone consume every allowed processor.
        let contiguous = (first..first + allowed.len()).all(|core| allowed.contains(core));
        if contiguous {
            let full = Runtime::builder(Ledger)
                .memory()
                .group(solo_group(), Arc::new(SoloLinks))
                .profile(Profile::Latency)
                .configure(|cfg| {
                    cfg.partitions = allowed.len() as u32;
                    cfg.pin_from = Some(first);
                })
                .start();
            match full {
                Err(RuntimeError::Config(why)) => {
                    assert!(
                        why.contains(&format!("{} processors are needed", allowed.len() + 1)),
                        "{why}"
                    );
                }
                Err(other) => panic!("expected Config error, got {other:?}"),
                Ok(runtime) => {
                    runtime.shutdown();
                    panic!("latency group replica started with every allowed core pinned");
                }
            }
        }
    }

    #[test]
    fn a_group_replica_in_the_latency_profile_refuses_pin_from_outside_allowed_set() {
        let _one = one_at_a_time();
        let Some(allowed) = zr_io::thread::allowed_cores() else {
            return;
        };
        let mut iter = allowed.iter();
        let (Some(mine), Some(other)) = (iter.next(), iter.next()) else {
            println!("skipped: this needs two processors, and there is {allowed}");
            return;
        };
        // Core outside the thread's restricted allowed set.
        let outcome = std::thread::spawn(move || {
            zr_io::thread::set_affinity(&zr_io::thread::CoreSet::one(mine)).unwrap();
            Runtime::builder(Ledger)
                .memory()
                .group(solo_group(), Arc::new(SoloLinks))
                .profile(Profile::Latency)
                .configure(|cfg| {
                    cfg.partitions = 1;
                    cfg.pin_from = Some(other);
                })
                .start()
        })
        .join()
        .unwrap();
        match outcome {
            Err(RuntimeError::Pin {
                partition: 0, core, ..
            }) => assert_eq!(core, other),
            Err(other_err) => panic!("expected Pin error, got {other_err:?}"),
            Ok(runtime) => {
                runtime.shutdown();
                panic!("latency group replica started pinned outside allowed set");
            }
        }
        // Core beyond what the host provides.
        let far = Runtime::builder(Ledger)
            .memory()
            .group(solo_group(), Arc::new(SoloLinks))
            .profile(Profile::Latency)
            .configure(|cfg| {
                cfg.partitions = 1;
                cfg.pin_from = Some(1000);
            })
            .start();
        match far {
            Err(RuntimeError::Pin {
                partition: 0,
                core: 1000,
                ..
            }) => {}
            Err(other_err) => panic!("expected Pin error for core 1000, got {other_err:?}"),
            Ok(runtime) => {
                runtime.shutdown();
                panic!("latency group replica started pinned to nonexistent core 1000");
            }
        }
    }
}
