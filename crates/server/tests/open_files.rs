//! Linux open-file-descriptor soft-limit check at server startup.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};

use zero_rs_server::{Protocol, Server};
#[cfg(target_os = "linux")]
use zero_rs_server::{ServerError, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

#[cfg(target_os = "linux")]
fn refused(result: Result<Server, ServerError>) -> String {
    match result {
        Err(ServerError::Config(why)) => why,
        Err(other) => panic!("expected ServerError::Config, got {other:?}"),
        Ok(server) => {
            server.shutdown();
            panic!("the server started despite an insufficient open-files limit");
        }
    }
}

#[cfg(target_os = "linux")]
fn read_soft_limit() -> Option<u64> {
    let text =
        std::fs::read_to_string("/proc/self/limits").expect("read /proc/self/limits on Linux");
    let soft = text
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("Max open files")?;
            (rest.starts_with("  ") || rest.starts_with('\t')).then_some(rest)
        })
        .and_then(|rest| rest.split_ascii_whitespace().next())
        .expect("Max open files row in /proc/self/limits");
    if soft == "unlimited" {
        None
    } else {
        Some(
            soft.parse::<u64>()
                .expect("numeric Max open files soft limit"),
        )
    }
}

#[cfg(target_os = "linux")]
#[test]
fn refuses_start_when_settings_exceed_process_soft_limit() {
    let soft_limit = read_soft_limit();
    let runtime = runtime();

    if let Some(soft) = soft_limit
        && let Ok(soft_usize) = usize::try_from(soft)
    {
        if let Some(over) = soft_usize.checked_add(100) {
            let required = u128::from(soft) + 100 + 1 + 2;
            let why = refused(
                Server::builder(&runtime)
                    .listen(Protocol::Http, local())
                    .configure(|config| {
                        config.edges = 1;
                        config.max_connections = over;
                    })
                    .start(),
            );
            assert!(why.contains(&soft.to_string()), "{why}");
            assert!(why.contains(&required.to_string()), "{why}");
            assert!(why.contains(&over.to_string()), "{why}");
        }

        if soft >= 4 {
            let per_edge = soft_usize / 2 + 1;
            assert!(per_edge < soft_usize);
            let required = 2 * (u128::try_from(per_edge).unwrap() + 1 + 2);
            let why = refused(
                Server::builder(&runtime)
                    .listen(Protocol::Http, local())
                    .configure(|config| {
                        config.edges = 2;
                        config.max_connections = per_edge;
                    })
                    .start(),
            );
            assert!(why.contains(&soft.to_string()), "{why}");
            assert!(why.contains(&required.to_string()), "{why}");
            assert!(why.contains(&per_edge.to_string()), "{why}");
        }
    }

    if soft_limit.is_none_or(|soft| soft >= 64) {
        let server = Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| {
                config.edges = 1;
                config.max_connections = 8;
            })
            .start()
            .expect("small TCP max_connections fits under the process limit");
        server.shutdown();

        let server = Server::builder(&runtime)
            .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
            .listen(Protocol::Http3, local())
            .configure(|config| {
                config.edges = 1;
                config.max_connections = 10_000_000;
            })
            .start()
            .expect("HTTP/3 multiplexes connections over its UDP listener socket");
        server.shutdown();
    }

    runtime.shutdown();
}

#[cfg(target_os = "linux")]
const LOW_LIMIT: &str = "ZR_OPEN_FILES_LOW_LIMIT";

#[cfg(target_os = "linux")]
#[test]
fn refuses_start_under_lowered_open_files_limit_and_allows_exact_fit() {
    const NAME: &str = "refuses_start_under_lowered_open_files_limit_and_allows_exact_fit";
    if std::env::var_os(LOW_LIMIT).is_none() {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("ulimit -n 256 && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
            .env(LOW_LIMIT, "1")
            .output()
            .unwrap();
        let (out, errors) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            output.status.success() && out.contains("1 passed"),
            "{NAME}, run with a limit of 256 open files:\n{out}\n{errors}"
        );
        return;
    }

    assert_eq!(read_soft_limit(), Some(256));
    let runtime = runtime();

    // Default max_connections (100,000) across 1 edge + 1 listener + 2 event-loop fds.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("100003"), "{why}");
    assert!(why.contains("100000"), "{why}");

    // One descriptor past the soft limit is refused.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| {
                config.edges = 1;
                config.max_connections = 254;
            })
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("257"), "{why}");

    // Multi-edge sum past the soft limit is refused even when each edge fits alone.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| {
                config.edges = 2;
                config.max_connections = 126;
            })
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("258"), "{why}");

    // Exact boundary (253 connections + 1 listener + 2 event-loop fds == 256) passes.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| {
            config.edges = 1;
            config.max_connections = 253;
        })
        .start()
        .expect("exact soft-limit boundary starts cleanly");
    server.shutdown();

    // Pure configuration checks still run before the open-files check.
    let why = refused(Server::builder(&runtime).start());
    assert!(why.contains("no listener"), "{why}");

    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| config.edges = 0)
            .start(),
    );
    assert!(why.contains("edges"), "{why}");

    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .configure(|config| config.limits.max_payload = 2 << 20)
            .start(),
    );
    assert!(why.contains("max_payload"), "{why}");

    runtime.shutdown();
}

#[cfg(not(target_os = "linux"))]
#[test]
fn no_open_files_check_on_other_systems() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| {
            config.edges = 1;
            config.max_connections = 10_000_000;
        })
        .start()
        .expect("non-Linux targets skip the /proc/self/limits check");
    server.shutdown();
    runtime.shutdown();
}
