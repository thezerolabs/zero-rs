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
        // 1-partition single-node runtime overhead is 32 + 8 * 1 = 40 descriptors.
        if let Some(over) = soft_usize.checked_add(100) {
            let required = u128::from(soft) + 100 + 1 + 2 + 40;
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

        if soft >= 44 {
            let per_edge = soft_usize / 2 + 1;
            assert!(per_edge < soft_usize);
            let required = 2 * (u128::try_from(per_edge).unwrap() + 1 + 2) + 40;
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

    // Default max_connections (100,000) across 1 edge + 1 listener + 2 event-loop + 40 runtime fds.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("100043"), "{why}");
    assert!(why.contains("100000"), "{why}");

    // One descriptor past the soft limit (214 + 3 + 40 == 257) is refused.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| {
                config.edges = 1;
                config.max_connections = 214;
            })
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("257"), "{why}");

    // Multi-edge sum past the soft limit (2 * (106 + 3) + 40 == 258) is refused even when each edge fits alone.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| {
                config.edges = 2;
                config.max_connections = 106;
            })
            .start(),
    );
    assert!(why.contains("256"), "{why}");
    assert!(why.contains("258"), "{why}");

    // Exact boundary (213 connections + 1 listener + 2 event-loop + 40 runtime fds == 256) passes.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| {
            config.edges = 1;
            config.max_connections = 213;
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

#[cfg(target_os = "linux")]
const EXACT_GROUP_MODE: &str = "ZR_OPEN_FILES_EXACT_GROUP_MODE";
#[cfg(target_os = "linux")]
const EXACT_GROUP_DIR: &str = "ZR_OPEN_FILES_EXACT_GROUP_DIR";
#[cfg(target_os = "linux")]
const EXACT_GROUP_PEER1: &str = "ZR_OPEN_FILES_EXACT_GROUP_PEER1";
#[cfg(target_os = "linux")]
const EXACT_GROUP_PEER2: &str = "ZR_OPEN_FILES_EXACT_GROUP_PEER2";

#[cfg(target_os = "linux")]
#[test]
fn starts_at_exact_computed_limit_with_partitions_and_peers_and_fills_max_connections_without_emfile()
 {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use zr_core::RoutingSeed;
    use zr_runtime::{DirStorage, GroupConfig, LinkConfig, PeerLinks, TcpLinks};

    const NAME: &str = "starts_at_exact_computed_limit_with_partitions_and_peers_and_fills_max_connections_without_emfile";
    // 1 edge * (32 max_connections + 1 HTTP listener + 2 event-loop fds) = 35
    // + 32 base + 8 * 4 partitions + (2 peer listener + 4 * 2 remote peers) = 74
    // => exact computed requirement = 109.
    const PARTITIONS: u32 = 4;
    const MAX_CONNS: usize = 32;
    const EXACT_LIMIT: u64 = 109;
    let seed = RoutingSeed::from_bytes([0x42; 16]);

    if let Some(mode) = std::env::var_os(EXACT_GROUP_MODE) {
        let mode = mode.to_string_lossy();
        let node0_dir = std::path::PathBuf::from(std::env::var_os(EXACT_GROUP_DIR).unwrap());
        let peer1_addr: SocketAddr = std::env::var(EXACT_GROUP_PEER1).unwrap().parse().unwrap();
        let peer2_addr: SocketAddr = std::env::var(EXACT_GROUP_PEER2).unwrap().parse().unwrap();
        let peer0_listener = TcpListener::bind(local()).unwrap();
        let peer0_addr = peer0_listener.local_addr().unwrap();
        let links0 = Arc::new(
            TcpLinks::new(
                0,
                peer0_listener,
                vec![peer0_addr, peer1_addr, peer2_addr],
                LinkConfig::default(),
            )
            .unwrap(),
        );
        let mut group0 = GroupConfig::new(91, 0, 3, seed);
        group0.new_group = true;
        let rt0 = Runtime::builder(Ledger)
            .storage(DirStorage::open(&node0_dir).unwrap())
            .partitions(PARTITIONS)
            .group(group0, links0)
            .start()
            .unwrap();

        if mode == "refuse" {
            assert_eq!(read_soft_limit(), Some(EXACT_LIMIT - 1));
            let why = refused(
                Server::builder(&rt0)
                    .listen(Protocol::Http, local())
                    .configure(|c| {
                        c.edges = 1;
                        c.max_connections = MAX_CONNS;
                        c.metrics_listeners.push(0);
                    })
                    .start(),
            );
            assert!(why.contains(&(EXACT_LIMIT - 1).to_string()), "{why}");
            assert!(why.contains(&EXACT_LIMIT.to_string()), "{why}");
            rt0.shutdown();
            return;
        }

        assert_eq!(read_soft_limit(), Some(EXACT_LIMIT));
        let server = Server::builder(&rt0)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.edges = 1;
                c.max_connections = MAX_CONNS;
                c.metrics_listeners.push(0);
            })
            .start()
            .expect("server starts cleanly at exact computed RLIMIT_NOFILE");
        let ready_tmp = node0_dir.join("ready.tmp");
        let ready_path = node0_dir.join("ready.addr");
        std::fs::write(
            &ready_tmp,
            format!("{} {}", server.addrs()[0].1, peer0_addr),
        )
        .unwrap();
        std::fs::rename(&ready_tmp, &ready_path).unwrap();

        let stdin = std::io::stdin();
        let _ = stdin.lock().lines().next();
        server.shutdown();
        rt0.shutdown();
        return;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let base_dir = std::env::temp_dir().join(format!(
        "zr-open-files-exact-{}-{nanos}",
        std::process::id()
    ));
    let refuse_dir = base_dir.join("refuse0");
    let node0_dir = base_dir.join("node0");
    let node1_dir = base_dir.join("node1");
    let node2_dir = base_dir.join("node2");
    std::fs::create_dir_all(&refuse_dir).unwrap();
    std::fs::create_dir_all(&node0_dir).unwrap();
    std::fs::create_dir_all(&node1_dir).unwrap();
    std::fs::create_dir_all(&node2_dir).unwrap();

    // Bind peer 1 and peer 2 listeners in the parent process so real bidirectional
    // replication sockets establish between node 0 and both remote peers.
    let peer1_listener = TcpListener::bind(local()).unwrap();
    let peer1_addr = peer1_listener.local_addr().unwrap();
    let peer2_listener = TcpListener::bind(local()).unwrap();
    let peer2_addr = peer2_listener.local_addr().unwrap();

    // 1. Verify exact - 1 (108) is refused at startup before starting peer runtimes.
    let exe = std::env::current_exe().unwrap();
    let refuse_out = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; ulimit -n 108 && exec \"$0\" \"$@\"")
        .arg(&exe)
        .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
        .env(EXACT_GROUP_MODE, "refuse")
        .env(EXACT_GROUP_DIR, &refuse_dir)
        .env(EXACT_GROUP_PEER1, peer1_addr.to_string())
        .env(EXACT_GROUP_PEER2, peer2_addr.to_string())
        .output()
        .unwrap();
    assert!(
        refuse_out.status.success()
            && String::from_utf8_lossy(&refuse_out.stdout).contains("1 passed"),
        "refuse child failed:\n{}\n{}",
        String::from_utf8_lossy(&refuse_out.stdout),
        String::from_utf8_lossy(&refuse_out.stderr),
    );

    let links1 = Arc::new(
        TcpLinks::new(
            1,
            peer1_listener,
            vec![peer1_addr, peer1_addr, peer2_addr],
            LinkConfig::default(),
        )
        .unwrap(),
    );
    links1.peer(0, None);
    let mut group1 = GroupConfig::new(91, 1, 3, seed);
    group1.new_group = true;
    let rt1 = Runtime::builder(Ledger)
        .storage(DirStorage::open(&node1_dir).unwrap())
        .partitions(PARTITIONS)
        .group(group1, links1.clone())
        .start()
        .unwrap();

    let links2 = Arc::new(
        TcpLinks::new(
            2,
            peer2_listener,
            vec![peer2_addr, peer1_addr, peer2_addr],
            LinkConfig::default(),
        )
        .unwrap(),
    );
    links2.peer(0, None);
    let mut group2 = GroupConfig::new(91, 2, 3, seed);
    group2.new_group = true;
    let rt2 = Runtime::builder(Ledger)
        .storage(DirStorage::open(&node2_dir).unwrap())
        .partitions(PARTITIONS)
        .group(group2, links2.clone())
        .start()
        .unwrap();

    // 2. Start child at exact computed limit (109), connect both replication peers,
    // and fill all 32 max_connections simultaneously without EMFILE.
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; ulimit -n 109 && exec \"$0\" \"$@\"")
        .arg(&exe)
        .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
        .env(EXACT_GROUP_MODE, "serve")
        .env(EXACT_GROUP_DIR, &node0_dir)
        .env(EXACT_GROUP_PEER1, peer1_addr.to_string())
        .env(EXACT_GROUP_PEER2, peer2_addr.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(Some(child));

    let child_stdin = guard.0.as_mut().unwrap().stdin.take().unwrap();
    let ready_path = node0_dir.join("ready.addr");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let (http_addr, peer0_addr): (SocketAddr, SocketAddr) = loop {
        if let Ok(text) = std::fs::read_to_string(&ready_path) {
            let mut parts = text.split_ascii_whitespace();
            let h: SocketAddr = parts.next().unwrap().parse().unwrap();
            let p: SocketAddr = parts.next().unwrap().parse().unwrap();
            break (h, p);
        }
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            let out = guard.0.take().unwrap().wait_with_output().unwrap();
            panic!(
                "child exited early ({status}) before writing ready.addr:\n{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for child ready.addr"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    links1.peer(0, Some(&peer0_addr.to_string()));
    links2.peer(0, Some(&peer0_addr.to_string()));
    std::thread::sleep(Duration::from_millis(100));

    // Open all MAX_CONNS (32) TCP connections concurrently and keep every one alive.
    let mut conns: Vec<BufReader<TcpStream>> = Vec::with_capacity(MAX_CONNS);
    for idx in 0..MAX_CONNS {
        let stream = TcpStream::connect(http_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let (status, _body) = read_http_response(&mut reader);
        assert_eq!(
            status, 200,
            "connection {idx} /healthz failed with {status}"
        );
        conns.push(reader);
    }

    // While all 32 connections remain open, scrape /metrics over connection #31 (keep-alive)
    // and verify 32 active connections and 0 accept errors (zero EMFILE).
    let last = conns.last_mut().unwrap();
    last.get_mut()
        .write_all(b"GET /metrics HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let (m_status, metrics_body) = read_http_response(last);
    assert_eq!(m_status, 200);
    assert_eq!(
        metric_sample(&metrics_body, "zr_edge_connections{edge=\"0\"}"),
        MAX_CONNS as u64,
        "{metrics_body}"
    );
    assert_eq!(
        metric_sample(&metrics_body, "zr_edge_accept_errors_total{edge=\"0\"}"),
        0,
        "{metrics_body}"
    );
    assert_eq!(
        metric_sample(&metrics_body, "zr_edge_closed_at_limit_total{edge=\"0\"}"),
        0,
        "{metrics_body}"
    );

    drop(conns);
    drop(child_stdin);
    let wait_out = guard.0.take().unwrap().wait_with_output().unwrap();
    rt1.shutdown();
    rt2.shutdown();
    let _ = std::fs::remove_dir_all(&base_dir);
    assert!(
        wait_out.status.success(),
        "serve child failed:\n{}",
        String::from_utf8_lossy(&wait_out.stderr),
    );
}

#[cfg(target_os = "linux")]
fn read_http_response(reader: &mut std::io::BufReader<std::net::TcpStream>) -> (u16, String) {
    use std::io::{BufRead, Read};

    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_ascii_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"))
        .parse()
        .unwrap();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; content_len];
    reader.read_exact(&mut body).unwrap();
    (status, String::from_utf8(body).unwrap())
}

#[cfg(target_os = "linux")]
fn metric_sample(text: &str, series: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing metric {series} in:\n{text}"))
        .parse()
        .unwrap()
}
