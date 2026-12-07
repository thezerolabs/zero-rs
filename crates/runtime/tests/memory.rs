//! The memory settings: off by default, each named in the health where the
//! system refuses it, and the runtime serving either way.
//!
//! They act on the whole process (locked memory stays locked until it
//! ends), so they are tested in a test binary of their own.

use std::time::Duration;

use zero_rs_runtime::{Outcome, Runtime};
use zr_testkit::ledger::{Command, Ledger};

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

const SETTINGS: [&str; 4] = ["lock_memory", "prefault", "huge_pages", "local_memory"];

/// Sends a command for each of `keys` keys and waits for each answer.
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

#[test]
fn a_default_runtime_touches_no_memory_setting_and_names_no_refusal() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let cfg = runtime.config();
    assert!(!cfg.lock_memory && !cfg.prefault && !cfg.huge_pages && !cfg.local_memory);
    send(&runtime, 16);
    let health = runtime.health();
    runtime.shutdown();
    assert!(health.refused.is_empty(), "{health:?}");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn where_nothing_can_be_done_with_memory_each_setting_is_named_and_the_runtime_serves() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .configure(|cfg| {
            cfg.lock_memory = true;
            cfg.prefault = true;
            cfg.huge_pages = true;
            cfg.local_memory = true;
        })
        .start()
        .unwrap();
    send(&runtime, 16);
    let health = runtime.health();
    runtime.shutdown();
    let named: Vec<&str> = health.refused.iter().map(|(setting, _)| *setting).collect();
    for setting in SETTINGS {
        assert!(named.contains(&setting), "{setting}: {health:?}");
    }
    assert!(health.is_ok());
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A list of processors as `/proc` writes it, such as `0-3,8`.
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

    /// The processors a thread may run on, from its `status` file.
    fn allowed_in(status: &str) -> Vec<usize> {
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
            .unwrap();
        parse_list(line)
    }

    fn allowed_here() -> Vec<usize> {
        allowed_in(&std::fs::read_to_string("/proc/thread-self/status").unwrap())
    }

    /// The processors each thread of this process named `name` may run on.
    fn threads_named(name: &str) -> Vec<Vec<usize>> {
        let mut found = Vec::new();
        for task in std::fs::read_dir("/proc/self/task").unwrap() {
            let task = task.unwrap().path();
            let Ok(comm) = std::fs::read_to_string(task.join("comm")) else {
                continue;
            };
            if comm.trim() != name {
                continue;
            }
            if let Ok(status) = std::fs::read_to_string(task.join("status")) {
                found.push(allowed_in(&status));
            }
        }
        found
    }

    /// Whether the system may refuse `setting` here, and why.
    fn may_refuse(setting: &str) -> Option<String> {
        match setting {
            "lock_memory" => {
                let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
                let status = std::fs::read_to_string("/proc/self/status").unwrap();
                let unlimited = limits
                    .lines()
                    .find(|line| line.starts_with("Max locked memory"))
                    .is_some_and(|line| line.contains("unlimited"));
                let may = zr_io::mem::holds_capability(&status, zr_io::mem::CAP_IPC_LOCK);
                (!unlimited && !may).then(|| "a limit on locked memory".to_string())
            }
            "huge_pages" => {
                let mode = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
                    .unwrap_or_default();
                (zr_io::mem::huge_page_mode(&mode).is_none_or(|mode| mode == "never"))
                    .then(|| format!("huge pages: {}", mode.trim()))
            }
            "prefault" | "local_memory" => {
                let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
                let mut numbers = release
                    .split(|c: char| !c.is_ascii_digit())
                    .filter_map(|n| n.parse::<u32>().ok());
                let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
                (version < (5, 14)).then(|| format!("Linux {}", release.trim()))
            }
            _ => None,
        }
    }

    #[test]
    fn a_runtime_with_every_memory_setting_serves_and_names_only_what_the_system_refused() {
        let _one = one_at_a_time();
        let allowed = allowed_here();
        let Some(&first) = allowed
            .iter()
            .rev()
            .find(|core| allowed.contains(&(*core + 1)))
        else {
            println!("skipped: this needs two processors in a row, and there is {allowed:?}");
            return;
        };
        let runtime = Runtime::builder(Ledger)
            .memory()
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
                cfg.lock_memory = true;
                cfg.prefault = true;
                cfg.huge_pages = true;
                cfg.local_memory = true;
            })
            .start()
            .unwrap();
        // The thread that started it is back where it was.
        assert_eq!(allowed_here(), allowed);
        send(&runtime, 64);
        let health = runtime.health();
        runtime.shutdown();
        assert!(health.is_ok(), "{health:?}");
        for (setting, why) in &health.refused {
            println!("refused {setting}: {why}");
            assert!(SETTINGS.contains(setting), "{setting}: {why}");
        }
        for setting in SETTINGS {
            let refused = health.refused.iter().any(|(named, _)| *named == setting);
            match may_refuse(setting) {
                None => assert!(!refused, "{setting} was refused: {health:?}"),
                Some(why) => println!("{setting} may be refused here: {why}; refused: {refused}"),
            }
        }
        if may_refuse("lock_memory").is_some() {
            let (_, why) = health
                .refused
                .iter()
                .find(|(named, _)| *named == "lock_memory")
                .expect("the lock is refused under a limit");
            assert!(why.contains("limit"), "{why}");
        }
    }

    #[test]
    fn memory_is_not_opened_on_a_partitions_processor_when_none_is_pinned() {
        let _one = one_at_a_time();
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .configure(|cfg| cfg.local_memory = true)
            .start()
            .unwrap();
        send(&runtime, 16);
        let health = runtime.health();
        runtime.shutdown();
        assert_eq!(health.refused.len(), 1, "{health:?}");
        let (setting, why) = &health.refused[0];
        assert_eq!(*setting, "local_memory");
        assert!(why.contains("not pinned"), "{why}");
    }

    #[test]
    fn with_every_processor_pinned_the_threads_that_write_the_logs_may_run_on_all_of_them() {
        let _one = one_at_a_time();
        let allowed = allowed_here();
        let first = allowed[0];
        if allowed != (first..first + allowed.len()).collect::<Vec<_>>() {
            println!("skipped: this needs the processors in a row, and there is {allowed:?}");
            return;
        }
        let root = std::env::temp_dir().join(format!("zr-memory-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let options = zr_io::StdOptions {
            uring: false,
            ..zr_io::StdOptions::default()
        };
        let runtime = Runtime::builder(Ledger)
            .dir_with(&root, options)
            .configure(|cfg| {
                cfg.partitions = allowed.len() as u32;
                cfg.pin_from = Some(first);
                cfg.local_memory = true;
            })
            .start()
            .unwrap();
        assert_eq!(allowed_here(), allowed);
        send(&runtime, 64);
        let helpers: Vec<Vec<usize>> = ["zr-sync", "zr-prepare"]
            .iter()
            .flat_map(|name| threads_named(name))
            .collect();
        let health = runtime.health();
        runtime.shutdown();
        let _ = std::fs::remove_dir_all(&root);
        assert!(!helpers.is_empty(), "no thread writes the logs");
        for cores in &helpers {
            assert_eq!(cores, &allowed, "{helpers:?}");
        }
        assert!(
            health
                .refused
                .iter()
                .any(|(setting, why)| *setting == "pin_from" && why.contains("share")),
            "{health:?}"
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Seen {
        thread: std::thread::ThreadId,
        name: Option<String>,
        allowed: Option<zr_io::thread::CoreSet>,
    }

    fn here() -> Seen {
        let current = std::thread::current();
        Seen {
            thread: current.id(),
            name: current.name().map(str::to_string),
            allowed: zr_io::thread::allowed_cores(),
        }
    }

    #[derive(Default)]
    struct Recorded {
        log: Mutex<Vec<(zr_core::PartitionId, Seen)>>,
        snapshots: Mutex<Vec<(zr_core::PartitionId, Seen)>>,
        init: Mutex<Vec<(zr_core::PartitionId, Seen)>>,
        decide: Mutex<Vec<(zr_core::PartitionId, Seen)>>,
    }

    struct RecordingApp {
        seen: std::sync::Arc<Recorded>,
    }

    impl zr_core::App for RecordingApp {
        type Command = ();
        type Query = ();
        type Fact = ();
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, partition: zr_core::PartitionId) {
            self.seen.init.lock().unwrap().push((partition, here()));
        }

        fn decide(
            &self,
            _state: &(),
            _command: &(),
            ctx: &zr_core::DecideCtx<'_>,
            _facts: &mut Vec<()>,
        ) -> Result<(), ()> {
            self.seen
                .decide
                .lock()
                .unwrap()
                .push((ctx.partition, here()));
            Ok(())
        }

        fn apply(&self, _state: &mut (), _fact: &(), _ctx: &mut zr_core::ApplyCtx<'_>) {}

        fn query(&self, _state: &(), _query: &(), _ctx: &zr_core::QueryCtx<'_>) {}

        fn encode_fact(&self, _fact: &(), _ctx: &zr_core::CodecCtx<'_>, _out: &mut Vec<u8>) {}

        fn decode_fact(
            &self,
            _bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }

        fn encode_reply(&self, _reply: &(), _ctx: &zr_core::CodecCtx<'_>, _out: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }
    }

    struct RecordingStorage {
        inner: zero_rs_runtime::DirStorage,
        seen: std::sync::Arc<Recorded>,
        fail_log: Option<zr_core::PartitionId>,
    }

    impl zero_rs_runtime::Storage for RecordingStorage {
        fn lock(
            &mut self,
        ) -> Result<Option<zero_rs_runtime::DirLock>, zero_rs_runtime::RuntimeError> {
            self.inner.lock()
        }

        fn not_local(&self) -> Option<String> {
            self.inner.not_local()
        }

        fn check_partitions(&mut self, partitions: u32) -> Result<(), zr_core::StoreError> {
            self.inner.check_partitions(partitions)
        }

        fn runs(
            &mut self,
            build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
        ) -> Result<Option<zero_rs_runtime::RunBook>, zr_core::StoreError> {
            self.inner.runs(build)
        }

        fn check_routing(
            &mut self,
            partitions: u32,
            given: Option<zr_core::RoutingSeed>,
        ) -> Result<zr_core::RoutingSeed, zr_core::StoreError> {
            self.inner.check_routing(partitions, given)
        }

        fn check_partition_routing(
            &mut self,
            partitions: u32,
            given: Option<zr_core::RoutingSeed>,
            rule: zr_core::PartitionRule,
        ) -> Result<(zr_core::RoutingSeed, zr_core::PartitionRule), zr_core::StoreError> {
            self.inner.check_partition_routing(partitions, given, rule)
        }

        fn log(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<Box<dyn zr_core::Log>, zero_rs_runtime::RuntimeError> {
            self.seen.log.lock().unwrap().push((partition, here()));
            if self.fail_log == Some(partition) {
                return Err(zero_rs_runtime::RuntimeError::Storage(
                    zr_core::StoreError::Invalid(format!("injected failure on {partition}")),
                ));
            }
            self.inner.log(partition)
        }

        fn snapshots(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<Option<Box<dyn zr_core::SnapshotStore>>, zero_rs_runtime::RuntimeError>
        {
            self.seen
                .snapshots
                .lock()
                .unwrap()
                .push((partition, here()));
            self.inner.snapshots(partition)
        }

        fn replica(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<zero_rs_runtime::ReplicaDirs, zero_rs_runtime::RuntimeError> {
            self.inner.replica(partition)
        }
    }

    struct SoloLinks;

    impl zero_rs_runtime::PeerLinks for SoloLinks {
        fn start(
            &self,
            _inbound: std::sync::Arc<dyn zero_rs_runtime::Inbound>,
        ) -> std::io::Result<()> {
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

    fn send_unit_all_partitions(runtime: &Runtime<RecordingApp>, partitions: u32) {
        let handle = runtime.handle();
        let mut hit = vec![false; partitions as usize];
        for k in 0..4096 {
            if hit.iter().all(|seen| *seen) {
                break;
            }
            let key = format!("k{k}");
            let part = handle.partition_of(key.as_bytes()) as usize;
            if hit[part] {
                continue;
            }
            let deadline = std::time::Instant::now() + ANSWER;
            loop {
                match handle.command(key.clone(), ()).wait_timeout(ANSWER) {
                    Ok(Outcome::Accepted { .. }) => {
                        hit[part] = true;
                        break;
                    }
                    Ok(Outcome::Refused(refusal))
                        if matches!(
                            refusal.code,
                            zr_core::RefusalCode::NotLeader | zr_core::RefusalCode::Overloaded
                        ) && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(other) => panic!("partition {part} command was not accepted: {other:?}"),
                    Err(_) => panic!("partition {part} command timed out"),
                }
            }
        }
        assert!(
            hit.iter().all(|seen| *seen),
            "did not reach all partitions: {hit:?}"
        );
    }

    #[test]
    fn local_memory_opens_each_partition_on_its_own_pinned_thread() {
        let _one = one_at_a_time();
        let allowed = allowed_here();
        let Some(&first) = allowed
            .iter()
            .rev()
            .find(|core| allowed.contains(&(*core + 1)))
        else {
            println!("skipped: this needs two processors in a row, and there is {allowed:?}");
            return;
        };
        let starter = here();
        let seen = std::sync::Arc::new(Recorded::default());
        let runtime = Runtime::builder(RecordingApp { seen: seen.clone() })
            .storage(RecordingStorage {
                inner: zero_rs_runtime::DirStorage::memory(),
                seen: seen.clone(),
                fail_log: None,
            })
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
                cfg.local_memory = true;
            })
            .start()
            .unwrap();
        assert_eq!(allowed_here(), allowed);
        send_unit_all_partitions(&runtime, 2);
        let health = runtime.health();
        runtime.shutdown();
        if may_refuse("local_memory").is_none() {
            assert!(
                !health
                    .refused
                    .iter()
                    .any(|(setting, _)| *setting == "local_memory"),
                "{health:?}"
            );
        }
        let logs = seen.log.lock().unwrap();
        let snaps = seen.snapshots.lock().unwrap();
        let inits = seen.init.lock().unwrap();
        let decides = seen.decide.lock().unwrap();
        for p in 0..2u32 {
            let core = zr_io::thread::CoreSet::one(first + p as usize);
            let expected_name = Some(format!("zr-part-{p}"));
            let decide = decides
                .iter()
                .find(|(part, _)| *part == p)
                .map(|(_, s)| s)
                .expect("command decided on partition");
            assert_eq!(decide.name, expected_name);
            assert_eq!(decide.allowed, Some(core));
            assert_ne!(decide.thread, starter.thread);

            let log_seen = &logs.iter().find(|(part, _)| *part == p).unwrap().1;
            let snap_seen = &snaps.iter().find(|(part, _)| *part == p).unwrap().1;
            let part_inits: Vec<&Seen> = inits
                .iter()
                .filter(|(part, _)| *part == p)
                .map(|(_, s)| s)
                .collect();
            assert_eq!(
                log_seen, decide,
                "partition {p} log opened off its pinned thread"
            );
            assert_eq!(
                snap_seen, decide,
                "partition {p} snapshots opened off its pinned thread"
            );
            assert_eq!(
                part_inits[0], decide,
                "partition {p} live state initialized off its pinned thread"
            );
            if let Some(standby_init) = part_inits.get(1) {
                assert_eq!(
                    standby_init.thread, starter.thread,
                    "partition {p} standby should initialize on the starting thread"
                );
            }
        }

        // Without local_memory, opening stays on the starting thread.
        let frugal_seen = std::sync::Arc::new(Recorded::default());
        let frugal = Runtime::builder(RecordingApp {
            seen: frugal_seen.clone(),
        })
        .storage(RecordingStorage {
            inner: zero_rs_runtime::DirStorage::memory(),
            seen: frugal_seen.clone(),
            fail_log: None,
        })
        .partitions(2)
        .start()
        .unwrap();
        frugal.shutdown();
        for (p, s) in frugal_seen.log.lock().unwrap().iter() {
            assert_eq!(s.thread, starter.thread, "frugal partition {p} log");
        }
        for (p, s) in frugal_seen.init.lock().unwrap().iter() {
            assert_eq!(s.thread, starter.thread, "frugal partition {p} init");
        }
    }

    #[test]
    fn local_memory_failure_on_later_partition_joins_earlier_threads_and_releases_lock() {
        let _one = one_at_a_time();
        let allowed = allowed_here();
        let Some(&first) = allowed
            .iter()
            .rev()
            .find(|core| allowed.contains(&(*core + 1)))
        else {
            println!("skipped: this needs two processors in a row, and there is {allowed:?}");
            return;
        };
        let root = std::env::temp_dir().join(format!("zr-local-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let seen = std::sync::Arc::new(Recorded::default());
        let failed = Runtime::builder(RecordingApp { seen: seen.clone() })
            .storage(RecordingStorage {
                inner: zero_rs_runtime::DirStorage::open(&root).unwrap(),
                seen: seen.clone(),
                fail_log: Some(1),
            })
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
                cfg.local_memory = true;
            })
            .start();
        assert!(matches!(
            failed,
            Err(zero_rs_runtime::RuntimeError::Storage(
                zr_core::StoreError::Invalid(_)
            ))
        ));
        // The storage lock must already be released so an immediate restart succeeds.
        let restarted = Runtime::builder(RecordingApp { seen })
            .dir(&root)
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
                cfg.local_memory = true;
            })
            .start()
            .unwrap();
        restarted.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_memory_on_a_group_replica_opens_on_its_own_pinned_thread_without_refusal() {
        let _one = one_at_a_time();
        let allowed = allowed_here();
        let Some(&first) = allowed
            .iter()
            .rev()
            .find(|core| allowed.contains(&(*core + 1)))
        else {
            println!("skipped: this needs two processors in a row, and there is {allowed:?}");
            return;
        };
        let seed = zr_core::RoutingSeed::from_bytes([11; 16]);
        let mut group = zero_rs_runtime::GroupConfig::new(42, 0, 1, seed);
        group.new_group = true;
        let starter = here();
        let seen = std::sync::Arc::new(Recorded::default());
        let hook_cores: std::sync::Arc<Mutex<Vec<Vec<usize>>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let record_hook = hook_cores.clone();
        let runtime = Runtime::builder(RecordingApp { seen: seen.clone() })
            .memory()
            .hooks(move |_| {
                let cores = std::thread::spawn(allowed_here).join().unwrap();
                record_hook.lock().unwrap().push(cores);
            })
            .group(group.clone(), std::sync::Arc::new(SoloLinks))
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
                cfg.local_memory = true;
                cfg.snapshot_every = 0;
            })
            .start()
            .unwrap();
        assert_eq!(allowed_here(), allowed);
        send_unit_all_partitions(&runtime, 2);
        let health = runtime.health();
        runtime.shutdown();
        assert!(health.is_ok(), "{health:?}");
        if may_refuse("local_memory").is_none() {
            assert!(
                !health
                    .refused
                    .iter()
                    .any(|(setting, _)| *setting == "local_memory"),
                "{health:?}"
            );
        }
        for cores in hook_cores.lock().unwrap().iter() {
            assert_eq!(cores, &allowed, "hook thread inherited a single-core pin");
        }
        let inits = seen.init.lock().unwrap();
        let decides = seen.decide.lock().unwrap();
        for p in 0..2u32 {
            let core = zr_io::thread::CoreSet::one(first + p as usize);
            let decide = &decides.iter().find(|(part, _)| *part == p).unwrap().1;
            let init = &inits.iter().find(|(part, _)| *part == p).unwrap().1;
            assert_eq!(decide.name, Some(format!("zr-part-{p}")));
            assert_eq!(decide.allowed, Some(core));
            assert_ne!(decide.thread, starter.thread);
            assert_eq!(
                init, decide,
                "replica partition {p} init ran off its pinned thread"
            );
        }

        // Without pin_from, a group replica reports local_memory refused as not pinned.
        let unpinned = Runtime::builder(Ledger)
            .memory()
            .group(group, std::sync::Arc::new(SoloLinks))
            .configure(|cfg| {
                cfg.partitions = 1;
                cfg.local_memory = true;
            })
            .start()
            .unwrap();
        let health = unpinned.health();
        unpinned.shutdown();
        assert!(
            health
                .refused
                .iter()
                .any(|(setting, why)| *setting == "local_memory" && why.contains("not pinned")),
            "{health:?}"
        );
    }
}
