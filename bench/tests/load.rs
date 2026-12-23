//! What the options of a load do. Left out, every run sends what it always
//! sent: plain deposits, no idempotency keys, no subscribers. Given, each
//! command carries the payload to its record and an idempotency key of its
//! own, and every subscriber is sent what its key is sent.

use std::process::Command;
use std::time::Duration;

use zero_rs_bench::drive::{RemoteGroup, drive_open_loop};
use zero_rs_bench::{
    Caller, Counted, Listeners, Load, LocalGroup, closed_loop, group_loop, group_open_loop, h3,
    h3_open_loop, network, network_open_loop, open_loop,
};
use zr_runtime::{Handle, Outcome, Runtime};
use zr_server::{Protocol, Server, TlsSettings};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Query};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

/// A load with everything a command can carry.
const HEAVY: Load = Load {
    keys: 7,
    payload: 1024,
    idem: true,
};

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .partitions(partitions)
        .memory()
        .start()
        .expect("the runtime did not start")
}

/// The sum of the balances of the accounts of a load of `keys` keys. Each
/// command of a load adds 1 to one of them.
fn balances(handle: &Handle<Ledger>, keys: u64) -> u64 {
    (0..keys)
        .map(
            |account| match handle.query(format!("k{account}"), Query::Balance).wait() {
                Outcome::Answer {
                    answer: Answer(balance),
                    ..
                } => balance,
                other => panic!("k{account}: {other:?}"),
            },
        )
        .sum()
}

#[test]
fn the_plain_load_is_named_and_counted_as_it_always_was() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let load = Load::deposits(7);
    let closed = closed_loop(&handle, 2, 4, &load, Duration::from_millis(100));
    assert_eq!(
        closed.name,
        "closed loop: 2 threads x 4 on their way, 7 keys"
    );
    assert!(closed.ops > 0 && closed.failed == 0, "{closed}");
    // 2,000 a second for a fifth of a second.
    let open = open_loop(&handle, 2_000, &load, Duration::from_millis(200), 2);
    assert_eq!(open.name, "open loop: 2000/s from 2 threads, 7 keys");
    assert_eq!((open.ops, open.failed), (400, 0), "{open}");
    let one = open_loop(&handle, 2_000, &load, Duration::from_millis(100), 1);
    assert_eq!(one.name, "open loop: 2000/s, 7 keys");
    assert_eq!((one.ops, one.failed), (200, 0), "{one}");
    let sent = closed.ops + 600;
    // A record for each command, and nothing else: none remembered, none
    // published to anyone.
    assert_eq!(
        Counted::of(&handle),
        Counted {
            records: sent,
            ..Counted::default()
        }
    );
    assert_eq!(balances(&handle, 7), sent);
    drop(handle);
    runtime.shutdown();
}

#[test]
fn a_payload_and_an_idempotency_key_ride_on_every_command_of_this_process() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let closed = closed_loop(&handle, 3, 4, &HEAVY, Duration::from_millis(100));
    assert_eq!(
        closed.name,
        "closed loop: 3 threads x 4 on their way, 7 keys, payloads of 1024 bytes, an \
         idempotency key each"
    );
    assert!(closed.ops > 0 && closed.failed == 0, "{closed}");
    let open = open_loop(&handle, 2_000, &HEAVY, Duration::from_millis(200), 2);
    assert_eq!((open.ops, open.failed), (400, 0), "{open}");
    let mut caller = Caller::new(&handle, 4, &HEAVY);
    let (answered, failed) = caller.run(Duration::from_millis(50));
    assert!(
        answered > 0 && failed == 0,
        "{answered} answered, {failed} failed"
    );
    drop(caller);
    let sent = closed.ops + open.ops + answered;
    // Every command wrote a record and is remembered: no two of them, from
    // whichever thread or loop, had the same idempotency key, or the later
    // one would have been answered as a duplicate and written nothing.
    let counted = Counted::of(&handle);
    assert_eq!(counted.records, sent);
    assert_eq!(counted.duplicates, 0);
    assert_eq!(counted.remembered as u64, sent);
    assert_eq!(balances(&handle, HEAVY.keys), sent);
    drop(handle);
    runtime.shutdown();
}

#[test]
fn a_payload_is_in_the_record_so_one_too_large_for_a_record_is_refused() {
    let runtime = runtime(1);
    let handle = runtime.handle();
    // A log in memory has segments of 4 MiB, and a record fits in one.
    let load = Load {
        keys: 1,
        payload: 4 << 20,
        idem: false,
    };
    // 100 a second for a twentieth of a second: the open loop sends the 5
    // commands of its schedule however late its thread first runs, so what
    // is checked is a count and not what a window of time held.
    let report = open_loop(&handle, 100, &load, Duration::from_millis(50), 1);
    assert_eq!((report.ops, report.failed), (0, 5), "{report}");
    assert_eq!(report.latency.count(), 0, "{report}");
    assert_eq!(report.refused_latency.count(), 5, "{report}");
    assert!(!report.comparable(), "{report}");
    assert!(report.to_string().contains("[not comparable]"), "{report}");
    assert_eq!(report.refused.get("TooLarge"), Some(&5), "{report}");
    assert_eq!(Counted::of(&handle), Counted::default());
    // One that fits is recorded.
    let load = Load {
        payload: 64 << 10,
        ..load
    };
    let report = open_loop(&handle, 100, &load, Duration::from_millis(50), 1);
    assert_eq!((report.ops, report.failed), (5, 0), "{report}");
    assert!(report.comparable(), "{report}");
    assert!(!report.to_string().contains("[not comparable]"), "{report}");
    assert_eq!(Counted::of(&handle).records, report.ops);
    drop(handle);
    runtime.shutdown();
}

#[test]
fn each_thread_of_a_closed_loop_sends_however_late_it_first_runs_and_its_refusals_are_counted() {
    let runtime = runtime(1);
    let handle = runtime.handle();
    // Every command is refused, being too large for a record.
    let load = Load {
        keys: 1,
        payload: 4 << 20,
        idem: false,
    };
    // A thread's clock starts when the thread first runs, and its first
    // commands go out at that instant, so even a closed loop of a
    // nanosecond sends 2 from each of its 3 threads, however late each
    // first runs; and no more, as no command is answered within a
    // nanosecond. The refusals of every thread are counted by reason.
    let report = closed_loop(&handle, 3, 2, &load, Duration::from_nanos(1));
    assert_eq!((report.ops, report.failed), (0, 6), "{report}");
    assert_eq!(report.latency.count(), 0, "{report}");
    assert_eq!(report.refused_latency.count(), 6, "{report}");
    assert!(!report.comparable(), "{report}");
    assert!(report.to_string().contains("[not comparable]"), "{report}");
    assert_eq!(report.refused.get("TooLarge"), Some(&6), "{report}");
    assert_eq!(report.refused.len(), 1, "{report}");
    assert_eq!(Counted::of(&handle), Counted::default());
    drop(handle);
    runtime.shutdown();
}

#[test]
fn a_payload_and_an_idempotency_key_ride_on_every_command_over_the_native_protocol() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = 2)
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let mut sent = 0;
    // One at a time, many on their way one to a frame, and in batches.
    for (depth, batch) in [(1, 0), (8, 0), (16, 4)] {
        let run = format!("depth {depth}, batch {batch}");
        let report = network(addr, 2, &HEAVY, Duration::from_millis(200), depth, batch);
        assert!(
            report
                .name
                .ends_with(", 7 keys, payloads of 1024 bytes, an idempotency key each"),
            "{run}: {report}"
        );
        assert!(report.ops > 0, "{run}: {report}");
        assert_eq!(report.failed, 0, "{run}: {report}");
        sent += report.ops;
        let counted = Counted::of(&handle);
        assert_eq!(counted.records, sent, "{run}");
        assert_eq!(counted.duplicates, 0, "{run}");
        assert_eq!(counted.remembered as u64, sent, "{run}");
        assert_eq!(balances(&handle, HEAVY.keys), sent, "{run}");
    }
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn a_payload_and_an_idempotency_key_ride_on_every_request_over_http3() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
        .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Http3).expect("an HTTP/3 listener");
    let mut sent = 0;
    for load in [Load::deposits(7), HEAVY] {
        let report = h3(addr, 2, &load, Duration::from_millis(200));
        assert_eq!(
            report.name,
            format!("h3: 2 HTTP/3 clients, one request each on its way, {load}")
        );
        assert!(report.ops > 0, "{report}");
        assert_eq!(report.failed, 0, "{report}");
        sent += report.ops;
        let counted = Counted::of(&handle);
        assert_eq!(counted.records, sent, "{load}");
        assert_eq!(counted.duplicates, 0, "{load}");
        // Only the requests of the second load carried a key.
        let remembered = if load.idem { report.ops } else { 0 };
        assert_eq!(counted.remembered as u64, remembered, "{load}");
        assert_eq!(balances(&handle, 7), sent, "{load}");
    }
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn every_subscriber_is_sent_what_its_key_is_sent() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let load = Load::deposits(7);
    let listeners = Listeners::start(load.keys, 3, |_| &handle).expect("the subscriptions");
    assert_eq!(listeners.subscriptions(), 21);
    assert_eq!(Counted::of(&handle).subscriptions, 21);
    // 400 commands over 7 keys: fewer for any key than a subscription's
    // buffer holds, so that no subscriber can be dropped as lagging however
    // late the thread that reads them runs.
    let report = open_loop(&handle, 2_000, &load, Duration::from_millis(200), 2);
    assert_eq!((report.ops, report.failed), (400, 0), "{report}");
    assert_eq!(listeners.wait_delivered(1_200, PATIENCE), 1_200);
    let counted = Counted::of(&handle);
    assert_eq!((counted.pushes, counted.lagged), (1_200, 0));
    assert_eq!(listeners.ended(), 0);
    // Nothing more comes once the commands have stopped.
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(listeners.delivered(), 1_200);
    drop(listeners);
    drop(handle);
    runtime.shutdown();
}

#[test]
fn each_client_of_a_network_run_sends_however_late_it_first_runs() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = 2)
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let load = Load::deposits(7);
    let mut sent = 0;
    // A client's clock starts when its thread first runs, and its first
    // commands go out at that instant, so even a run of a nanosecond sends
    // from each of its 2 clients: one, one at a time; as many as its depth
    // holds, one to a frame; and as many whole batches as its depth holds.
    // And no more, as no reply comes within a nanosecond.
    for (depth, batch, each) in [(1, 0, 1), (4, 0, 4), (4, 2, 4)] {
        let run = format!("depth {depth}, batch {batch}");
        let report = network(addr, 2, &load, Duration::from_nanos(1), depth, batch);
        assert_eq!(
            (report.ops, report.failed),
            (2 * each, 0),
            "{run}: {report}"
        );
        assert_eq!(report.latency.count(), 2 * each, "{run}: {report}");
        sent += report.ops;
        assert_eq!(balances(&handle, load.keys), sent, "{run}");
    }
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn each_client_of_an_http3_run_sends_however_late_it_first_runs() {
    let runtime = runtime(2);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
        .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Http3).expect("an HTTP/3 listener");
    let load = Load::deposits(7);
    // As over the native protocol: one request from each of 2 clients.
    let report = h3(addr, 2, &load, Duration::from_nanos(1));
    assert_eq!((report.ops, report.failed), (2, 0), "{report}");
    assert_eq!(report.latency.count(), 2, "{report}");
    assert_eq!(balances(&handle, load.keys), 2);
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn each_thread_of_a_group_loop_sends_however_late_it_first_runs() {
    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    group.wait_ready(PATIENCE).expect("the group became ready");
    // As in a closed loop: 3 commands from each of 2 threads, each
    // answered. A command whose primary stepped down is answered
    // `NotLeader`.
    let report = group_loop(&group, 2, 3, &Load::deposits(7), Duration::from_nanos(1));
    assert_eq!(report.ops, 6, "{report}");
    assert_eq!(report.latency.count(), 6, "{report}");
    for why in report.refused.keys() {
        assert_eq!(why, "NotLeader", "{report}");
    }
    group.shutdown();
}

#[test]
fn the_subscribers_of_a_group_are_sent_what_its_primaries_commit() {
    // Enough keys that one caller with one command at a time cannot send
    // any of them more than a subscription's buffer holds.
    let load = Load {
        keys: 64,
        payload: 100,
        idem: true,
    };
    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    group.wait_ready(PATIENCE).expect("the group became ready");
    let listeners =
        Listeners::start(load.keys, 1, |key| group.handle_for(key)).expect("the subscriptions");
    assert_eq!(listeners.subscriptions(), 64);
    assert_eq!(group.counted().subscriptions, 64);
    let report = group_loop(&group, 1, 1, &load, Duration::from_millis(200));
    assert!(report.ops > report.failed, "{report}");
    // A primary that stepped down ends its subscriptions, and the commands
    // it refused may or may not have been carried out.
    if report.failed == 0 && listeners.ended() == 0 {
        let counted = group.counted();
        assert_eq!(counted.records, report.ops, "{report}");
        assert_eq!(counted.duplicates, 0, "{report}");
        assert_eq!(counted.remembered as u64, report.ops, "{report}");
        assert_eq!(
            (counted.pushes, counted.lagged),
            (report.ops, 0),
            "{report}"
        );
        assert_eq!(listeners.wait_delivered(report.ops, PATIENCE), report.ops);
    }
    drop(listeners);
    group.shutdown();
}

/// Runs the benchmark with `args` and returns what it printed, and whether
/// it ended well with what it wrote of errors.
fn bench(args: &[&str]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(args)
        .output()
        .expect("the benchmark ran");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_default_command_line_runs_the_load_it_always_ran() {
    // Only the length of each loop is given, to keep the test short.
    let (text, ok, errors) = bench(&["--seconds", "0.1"]);
    assert!(ok, "{text}\n{errors}");
    let first = text.lines().next().unwrap_or_default();
    assert!(
        first.starts_with("zero-rs ")
            && first.ends_with(": 4 partitions, bells on, storage memory"),
        "{text}"
    );
    let runs: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with(' ') && line.contains(" keys"))
        .collect();
    assert_eq!(
        runs,
        [
            "closed loop: 4 threads x 64 on their way, 10000 keys",
            "closed loop: 1 threads x 1 on their way, 10000 keys",
            "open loop: 100000/s from 2 threads, 10000 keys",
            "allocations: one caller x 64 on their way, 10000 keys",
            "network: 1 native clients, one command each on its way, 10000 keys",
            "network: 16 native clients, one command each on its way, 10000 keys",
        ],
        "{text}"
    );
    // Nothing of a load that was not asked for.
    for absent in [
        "payloads of",
        "idempotency",
        "subscribers:",
        "load in this loop",
    ] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
    // Each of the five timed runs prints its latencies, up to p99.99.
    let latencies: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  latency µs: "))
        .collect();
    assert_eq!(latencies.len(), 5, "{text}");
    for line in latencies {
        for part in [
            " min ",
            " p50 ",
            " p90 ",
            " p99 ",
            " p99.9 ",
            " p99.99 ",
            " max ",
            " mean ",
            " samples ",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
}

#[test]
fn the_options_of_a_load_change_what_a_run_sends_and_the_run_says_so() {
    // Enough keys that the warm-up, which runs as fast as it can, sends no
    // key more than a subscription's buffer holds.
    let (text, ok, errors) = bench(&[
        "open",
        "--rate",
        "2000",
        "--duration",
        "0.2",
        "--partitions",
        "2",
        "--keys",
        "5000",
        "--payload",
        "100",
        "--idem",
        "on",
        "--subscribers",
        "1",
    ]);
    assert!(ok, "{text}\n{errors}");
    for expected in [
        "subscribers: 1 to each of 5000 keys, 5000 subscriptions read by one thread of this \
         process",
        "open loop: 2000/s from 2 threads, 5000 keys, payloads of 100 bytes, an idempotency key \
         each",
        "  load in this loop: 400 records, 0 answered as duplicates, ",
        " remembered now; 400 items for 5000 subscriptions, 400 of them taken, 0 subscribers \
         dropped as lagging",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
}

#[test]
fn the_group_run_takes_the_options_of_a_load_too() {
    let (text, ok, errors) = bench(&[
        "cluster",
        "--partitions",
        "2",
        "--seconds",
        "0.1",
        "--keys",
        "2000",
        "--threads",
        "1",
        "--depth",
        "4",
        "--payload",
        "100",
        "--idem",
        "on",
        "--subscribers",
        "1",
    ]);
    assert!(ok, "{text}\n{errors}");
    for expected in [
        "subscribers: 1 to each of 2000 keys, 2000 subscriptions read by one thread of this \
         process",
        "cluster: a group of 3 on the loopback interface, 1 threads x 4 on their way, 2000 keys, \
         payloads of 100 bytes, an idempotency key each",
        "cluster: a group of 3 on the loopback interface, 1 threads x 1 on their way, 2000 keys, \
         payloads of 100 bytes, an idempotency key each",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let loads: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  load in this loop: "))
        .collect();
    assert_eq!(loads.len(), 2, "{text}");
    for line in loads {
        assert!(
            line.contains(" records, 0 answered as duplicates, "),
            "{line}"
        );
        assert!(line.contains(" items for "), "{line}");
    }
}

#[test]
fn a_run_or_an_option_that_there_is_none_of_is_refused() {
    let (text, ok, errors) = bench(&["closed", "--paylod", "100"]);
    assert!(!ok, "{text}");
    assert!(errors.contains("--paylod: no such option"), "{errors}");
    assert!(!text.contains("closed loop"), "{text}");
    let (text, ok, errors) = bench(&["closd"]);
    assert!(!ok, "{text}");
    assert!(errors.contains("closd: one of closed, open"), "{errors}");
    let (text, ok, errors) = bench(&["--seconds", "1", "--duration", "1"]);
    assert!(!ok, "{text}");
    assert!(errors.contains("two names for one option"), "{errors}");
}

#[test]
fn accepted_only_metrics_exclude_refused_commands_and_mark_report_not_comparable() {
    use zr_core::{Refusal, RefusalCode};
    use zr_gateway::{Check, CheckCtx, Checks, Message, Slot, Verdict};

    struct RefuseK1Slowly;

    impl Check for RefuseK1Slowly {
        fn name(&self) -> &'static str {
            "refuse-k1-slowly"
        }

        fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
            if message.key.as_ref() == b"k1" {
                std::thread::sleep(Duration::from_millis(150));
                return Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "refused"));
            }
            Verdict::Pass
        }
    }

    let runtime = runtime(1);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = 1)
        .checks(|_| Checks::new().with(Slot::Authorize, Box::new(RefuseK1Slowly)))
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");

    // 2 keys with one client at a time alternates k1 (refused, >=150 ms) and
    // k0 (accepted, fast).
    let report = network(
        addr,
        1,
        &Load::deposits(2),
        Duration::from_millis(1200),
        1,
        0,
    );
    assert!(report.ops >= 3 && report.failed >= 3, "{report}");
    assert!(
        (report.ops as i64 - report.failed as i64).abs() <= 1,
        "{report}"
    );
    assert_eq!(report.latency.count(), report.ops, "{report}");
    assert_eq!(report.refused_latency.count(), report.failed, "{report}");
    assert_eq!(
        report.refused.get("Forbidden"),
        Some(&report.failed),
        "{report}"
    );
    assert!(!report.comparable(), "{report}");
    let printed = report.to_string();
    assert!(printed.contains("[not comparable]"), "{printed}");
    let summary = printed.lines().nth(1).unwrap_or_default();
    assert!(
        summary.ends_with(&format!(
            ", {} failed (Forbidden {}) [not comparable]",
            report.failed, report.failed
        )),
        "{summary}"
    );
    // Accepted latency percentiles reflect only fast accepted commands, not
    // the 150 ms refused commands recorded in refused_latency.
    assert!(
        report.latency.quantile(0.5) < 100_000_000,
        "accepted p50 {} ns should exclude 150 ms refusals: {report}",
        report.latency.quantile(0.5)
    );
    assert!(
        report.refused_latency.quantile(0.5) >= 150_000_000,
        "refused p50 {} ns should reflect 150 ms refusals: {report}",
        report.refused_latency.quantile(0.5)
    );
    assert!(
        report.latency.quantile(0.5) * 2 <= report.refused_latency.quantile(0.5),
        "accepted p50 should stay well below refused p50: {report}"
    );
    assert_eq!(Counted::of(&handle).records, report.ops, "{report}");
    assert_eq!(balances(&handle, 2), report.ops, "{report}");

    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn open_loop_network_h3_cluster_and_drive_schedule_exact_counts_and_keep_accepted_only_latency() {
    use zr_core::{Refusal, RefusalCode};
    use zr_gateway::{Check, CheckCtx, Checks, Message, Slot, Verdict};

    struct RefuseK1Slowly;

    impl Check for RefuseK1Slowly {
        fn name(&self) -> &'static str {
            "refuse-k1-slowly"
        }

        fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
            if message.key.as_ref() == b"k1" {
                std::thread::sleep(Duration::from_millis(150));
                return Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "refused"));
            }
            Verdict::Pass
        }
    }

    // 1. network --rate (including batch > 1, refused separation, and exact schedule count)
    let runtime = runtime(2);
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = 2)
        .checks(|_| Checks::new().with(Slot::Authorize, Box::new(RefuseK1Slowly)))
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    // 1a. network --rate accepted-only latency separation (1 client, 5/s over
    // 1200ms = 6 commands alternating k1 refused in >=150ms and k0 accepted fast,
    // spaced 200ms apart so open-loop k0 does not queue behind k1's edge sleep).
    let net_ref = network_open_loop(
        addr,
        1,
        5,
        &Load::deposits(2),
        Duration::from_millis(1200),
        1,
        0,
    );
    assert!(net_ref.at_most.is_none(), "{net_ref}");
    assert_eq!(net_ref.ops + net_ref.failed, 6, "{net_ref}");
    assert_eq!((net_ref.ops, net_ref.failed), (3, 3), "{net_ref}");
    assert_eq!(net_ref.latency.count(), 3, "{net_ref}");
    assert_eq!(net_ref.refused_latency.count(), 3, "{net_ref}");
    assert_eq!(net_ref.refused.get("Forbidden"), Some(&3), "{net_ref}");
    assert!(
        net_ref.refused_latency.quantile(0.5) >= 150_000_000,
        "refused p50 {} ns should include 150ms delay: {net_ref}",
        net_ref.refused_latency.quantile(0.5)
    );
    assert!(
        net_ref.latency.quantile(0.5) < 100_000_000,
        "accepted p50 {} ns should exclude 150ms refusals: {net_ref}",
        net_ref.latency.quantile(0.5)
    );
    assert!(!net_ref.comparable(), "{net_ref}");

    // 1b. Multi-client and batched network open-loop (batch = 4, only already-due
    // commands batched immediately). Use key k0 via 1 key so all succeed fast.
    let net_open = network_open_loop(
        addr,
        2,
        200,
        &Load::deposits(1),
        Duration::from_millis(100),
        1,
        0,
    );
    assert!(net_open.at_most.is_none(), "{net_open}");
    assert_eq!(net_open.ops + net_open.failed, 20, "{net_open}");
    assert_eq!((net_open.ops, net_open.failed), (20, 0), "{net_open}");
    assert_eq!(net_open.latency.count(), 20, "{net_open}");

    let net_batched = network_open_loop(
        addr,
        2,
        200,
        &Load::deposits(1),
        Duration::from_millis(100),
        4,
        4,
    );
    assert!(net_batched.at_most.is_none(), "{net_batched}");
    assert_eq!(net_batched.ops + net_batched.failed, 20, "{net_batched}");
    assert_eq!(
        (net_batched.ops, net_batched.failed),
        (20, 0),
        "{net_batched}"
    );
    assert_eq!(net_batched.latency.count(), 20, "{net_batched}");

    // 2. drive_open_loop against the same native server (1-node RemoteGroup).
    let remote = RemoteGroup::new(vec![addr], 2);
    remote.wait_ready(PATIENCE).expect("remote ready");
    let drv_ref = drive_open_loop(
        &remote,
        5,
        &Load::deposits(2),
        Duration::from_millis(1200),
        1,
    );
    assert!(drv_ref.at_most.is_none(), "{drv_ref}");
    assert_eq!(drv_ref.ops + drv_ref.failed, 6, "{drv_ref}");
    assert_eq!((drv_ref.ops, drv_ref.failed), (3, 3), "{drv_ref}");
    assert_eq!(drv_ref.latency.count(), 3, "{drv_ref}");
    assert_eq!(drv_ref.refused_latency.count(), 3, "{drv_ref}");
    assert_eq!(drv_ref.refused.get("Forbidden"), Some(&3), "{drv_ref}");
    assert!(
        drv_ref.refused_latency.quantile(0.5) >= 150_000_000,
        "{drv_ref}"
    );
    assert!(drv_ref.latency.quantile(0.5) < 100_000_000, "{drv_ref}");

    let drv_open = drive_open_loop(
        &remote,
        200,
        &Load::deposits(1),
        Duration::from_millis(100),
        2,
    );
    assert!(drv_open.at_most.is_none(), "{drv_open}");
    assert_eq!(drv_open.ops + drv_open.failed, 20, "{drv_open}");
    assert_eq!((drv_open.ops, drv_open.failed), (20, 0), "{drv_open}");
    assert_eq!(drv_open.latency.count(), 20, "{drv_open}");
    server.shutdown();
    drop(handle);
    runtime.shutdown();

    // 3. h3_open_loop
    let h3_rt = self::runtime(2);
    let handle = h3_rt.handle();
    let h3_server = Server::builder(&h3_rt)
        .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
        .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
        .start()
        .expect("the HTTP/3 server did not start");
    let h3_addr = h3_server.addr(Protocol::Http3).expect("an HTTP/3 listener");
    let h3_open = h3_open_loop(
        h3_addr,
        2,
        100,
        &Load::deposits(7),
        Duration::from_millis(200),
    );
    assert!(h3_open.at_most.is_none(), "{h3_open}");
    assert_eq!(h3_open.ops + h3_open.failed, 20, "{h3_open}");
    assert_eq!((h3_open.ops, h3_open.failed), (20, 0), "{h3_open}");
    assert_eq!(h3_open.latency.count(), 20, "{h3_open}");
    assert_eq!(balances(&handle, 7), 20, "{h3_open}");
    h3_server.shutdown();
    drop(handle);
    h3_rt.shutdown();

    // 4. group_open_loop
    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    group.wait_ready(PATIENCE).expect("the group became ready");
    let grp_open = group_open_loop(
        &group,
        100,
        &Load::deposits(7),
        Duration::from_millis(200),
        2,
    );
    assert!(grp_open.at_most.is_none(), "{grp_open}");
    assert_eq!(grp_open.ops + grp_open.failed, 20, "{grp_open}");
    assert_eq!(grp_open.latency.count(), grp_open.ops, "{grp_open}");
    assert_eq!(
        grp_open.refused_latency.count(),
        grp_open.failed,
        "{grp_open}"
    );
    assert!(!group.breakdown().is_empty());
    group.shutdown();
}

#[test]
fn cli_rate_selects_open_loop_for_network_and_cluster_but_keeps_all_network_closed_loop() {
    let (net_text, ok, err) = bench(&[
        "network",
        "--rate",
        "100",
        "--seconds",
        "0.1",
        "--clients",
        "2",
        "--partitions",
        "2",
    ]);
    assert!(ok, "{net_text}\n{err}");
    assert!(
        net_text.contains("network open loop: 100/s across 1 native clients"),
        "{net_text}"
    );
    assert!(
        net_text.contains("network open loop: 100/s across 2 native clients"),
        "{net_text}"
    );
    assert!(!net_text.contains("of at most"), "{net_text}");

    let (cluster_text, ok, err) = bench(&[
        "cluster",
        "--rate",
        "100",
        "--seconds",
        "0.1",
        "--senders",
        "2",
        "--partitions",
        "2",
    ]);
    assert!(ok, "{cluster_text}\n{err}");
    assert!(
        cluster_text.contains(
            "cluster open loop: a group of 3 on the loopback interface, 100/s from 2 threads"
        ),
        "{cluster_text}"
    );
    assert!(!cluster_text.contains("of at most"), "{cluster_text}");

    let (all_text, ok, err) =
        bench(&["all", "--rate", "100", "--seconds", "0.1", "--clients", "2"]);
    assert!(ok, "{all_text}\n{err}");
    assert!(
        all_text.contains("network: 1 native clients, one command each on its way"),
        "{all_text}"
    );
    assert!(
        all_text.contains("network: 2 native clients, one command each on its way"),
        "{all_text}"
    );
}
