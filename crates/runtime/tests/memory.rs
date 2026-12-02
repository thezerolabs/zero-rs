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
}
