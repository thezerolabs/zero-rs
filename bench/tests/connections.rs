//! Two-process CLI tests for `zr-bench connections` across every protocol kind
//! and guardrail/smoke checks for `scripts/connections.sh`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const START_WAIT: Duration = Duration::from_secs(15);

/// Stops and reaps a spawned child process on drop.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> ChildGuard {
        ChildGuard(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn id(&self) -> u32 {
        self.0.as_ref().map_or(0, Child::id)
    }

    fn is_running(&mut self) -> bool {
        self.0
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Removes a temporary directory when the test scope leaves.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("zr-bench-conn-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test directory");
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Extracts the comma-separated bound addresses from a `zr-bench connections`
/// server startup log.
fn parse_bound_addrs(log: &str) -> Option<String> {
    for line in log.lines() {
        if !line.contains("connections: the server, process ") {
            continue;
        }
        let after = line
            .split_once(" over plain TCP at ")
            .or_else(|| line.split_once(" over TLS at "))?
            .1;
        let list = after.split(';').next()?;
        let compact: Vec<&str> = list.split(',').map(str::trim).collect();
        if !compact.is_empty() && compact.iter().all(|item| !item.is_empty()) {
            return Some(compact.join(","));
        }
    }
    None
}

/// Starts a `zr-bench connections --listen` server process and waits until it
/// announces its bound address (and writes `cert` when TLS is requested).
fn spawn_server(
    dir: &Path,
    kind: &str,
    cert: Option<&Path>,
    extra: &[&str],
) -> (ChildGuard, String, PathBuf) {
    let log_path = dir.join(format!("server-{kind}.log"));
    let stdout = File::create(&log_path).expect("create server log");
    let stderr = stdout.try_clone().expect("clone server log handle");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zr-bench"));
    cmd.args([
        "connections",
        "--listen",
        "127.0.0.1:0",
        "--kind",
        kind,
        "--max-connections",
        "64",
        "--stop-after",
        "30",
    ]);
    if let Some(cert_path) = cert {
        cmd.arg("--cert").arg(cert_path);
    }
    cmd.args(extra);
    cmd.stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
    let mut guard = ChildGuard::new(cmd.spawn().expect("spawn server"));

    let deadline = Instant::now() + START_WAIT;
    loop {
        let text = fs::read_to_string(&log_path).unwrap_or_default();
        if let Some(addrs) = parse_bound_addrs(&text) {
            let cert_ready = cert.is_none_or(|p| fs::metadata(p).is_ok_and(|m| m.len() > 0));
            if cert_ready {
                return (guard, addrs, log_path);
            }
        }
        if let Some(child) = guard.as_mut()
            && let Some(status) = child.try_wait().expect("poll server")
        {
            panic!("server ({kind}) exited early with {status}; log:\n{text}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for server ({kind}); log:\n{text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn two_process_cli_holds_every_protocol_kind() {
    let temp = TempDir::new("cli-kinds");
    let cases: &[(&str, bool, &[&str], &str)] = &[
        (
            "native",
            false,
            &["--exchange", "1024", "--probe-interval", "0.04"],
            "probe: ",
        ),
        (
            "native",
            true,
            &["--exchange", "1024", "--pings", "1"],
            "pings: ",
        ),
        ("http1", false, &["--exchange", "1024"], "exchange: 6 "),
        (
            "ws",
            false,
            &["--exchange", "1024", "--pings", "1"],
            "pings: 6 ",
        ),
        (
            "mqtt",
            false,
            &["--exchange", "1024", "--pings", "1"],
            "pings: 6 ",
        ),
        (
            "sub",
            false,
            &["--delivery", "2", "--sub-keys", "2"],
            "delivery: 2 of 2 ",
        ),
    ];

    for (idx, &(kind, tls, extra, expect_line)) in cases.iter().enumerate() {
        let case_dir = temp.path().join(format!("{idx}-{kind}"));
        fs::create_dir_all(&case_dir).expect("create case dir");
        let cert_path = case_dir.join("server.der");
        let cert = tls.then_some(cert_path.as_path());
        let (mut server, addrs, server_log) = spawn_server(&case_dir, kind, cert, &[]);
        let pid = server.id().to_string();

        let mut holder = Command::new(env!("CARGO_BIN_EXE_zr-bench"));
        holder.args([
            "connections",
            "--to",
            &addrs,
            "--kind",
            kind,
            "--count",
            "6",
            "--threads",
            "2",
            "--server-pid",
            &pid,
            "--settle",
            "0.05",
            "--hold",
            "0.08",
            "--start-mb",
            "0",
            "--floor-mb",
            "0",
            "--stop-after",
            "30",
        ]);
        if let Some(cert_path) = cert {
            holder.arg("--cert").arg(cert_path);
        }
        holder.args(extra);

        let output = holder.output().expect("run holder");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let srv = fs::read_to_string(&server_log).unwrap_or_default();
        assert!(
            output.status.success(),
            "kind={kind} tls={tls} failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}\nserver:\n{srv}",
            output.status
        );
        assert!(
            stdout.contains("at the end: 6 of the 6 connections are open"),
            "kind={kind} tls={tls} missing open count:\n{stdout}"
        );
        assert!(
            stdout.contains(expect_line),
            "kind={kind} tls={tls} missing {expect_line:?}:\n{stdout}"
        );
        assert!(
            server.is_running(),
            "server ({kind}, tls={tls}) exited before holder teardown:\n{srv}"
        );
    }
}

#[test]
fn two_process_cli_idle_sweep_exits_zero_when_silent_connections_expire() {
    let temp = TempDir::new("cli-sweep");
    let (mut server, addrs, server_log) =
        spawn_server(temp.path(), "native", None, &["--idle-timeout", "1.5"]);
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args([
            "connections",
            "--to",
            &addrs,
            "--count",
            "4",
            "--threads",
            "2",
            "--settle",
            "0",
            "--busy",
            "1",
            "--busy-seconds",
            "0.05",
            "--idle-sweep",
            "3.0",
            "--start-mb",
            "0",
            "--floor-mb",
            "0",
            "--stop-after",
            "30",
        ])
        .output()
        .expect("run idle-sweep holder");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let srv = fs::read_to_string(&server_log).unwrap_or_default();
    assert!(
        output.status.success(),
        "idle-sweep exited {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}\nserver:\n{srv}",
        output.status
    );
    assert!(
        stdout.contains("idle sweep: 4 of 4 held connections were closed"),
        "expected all 4 connections swept:\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("busy, during the idle sweep: ")
                && line.ends_with("; 0 failed")),
        "expected clean busy summary during sweep:\n{stdout}"
    );
    assert!(server.is_running(), "server stopped early:\n{srv}");
}

#[test]
fn connections_script_enforces_shared_host_guardrail_and_passes_small_smoke_runs() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/connections.sh");
    assert!(script.is_file(), "missing {}", script.display());

    let help = Command::new("sh")
        .arg(&script)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success(), "--help failed: {:?}", help.status);

    for args in [
        &["100001", "plain"][..],
        &["--count", "1000000", "--kind", "tls"][..],
        &["10000000", "plain"][..],
    ] {
        let out = Command::new("sh")
            .arg(&script)
            .args(args)
            .output()
            .expect("run over-limit guardrail check");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}, stderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--unshared-host"),
            "missing --unshared-host hint for {args:?}: {stderr}"
        );
    }

    for bad in [
        &["200000", "plain", "--unshared-host", "--edges"][..],
        &["200000", "plain", "--unshared-host", " -foo"][..],
        &["200000", "plain", "--unshared-host", "   "][..],
        &["08", "plain"][..],
        &["09", "plain"][..],
        &["0100000", "plain"][..],
        &["1000000000", "plain", "--unshared-host", "dedicated"][..],
        &["10", "bogus"][..],
        &["0", "plain"][..],
    ] {
        let out = Command::new("sh")
            .arg(&script)
            .args(bad)
            .output()
            .expect("run invalid-arg check");
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad:?}");
    }

    let temp = TempDir::new("script-smoke");
    for kind in ["plain", "tls", "http1", "ws", "mqtt", "sub"] {
        let logs = temp.path().join(kind);
        let out = Command::new("sh")
            .arg(&script)
            .args([
                "4",
                kind,
                "--threads",
                "2",
                "--settle",
                "0.05",
                "--hold",
                "0.1",
                "--busy-seconds",
                "0.08",
                "--probe-interval",
                "0.04",
                "--start-mb",
                "0",
                "--floor-mb",
                "0",
                "--stop-after",
                "30",
            ])
            .env("CONNECTIONS_BIN", env!("CARGO_BIN_EXE_zr-bench"))
            .env("CONNECTIONS_LOGS", &logs)
            .output()
            .expect("run connections.sh smoke");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "connections.sh smoke failed for {kind} ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        );
        let want = format!("connections: ok, 4 {kind} held (default 1 GiB budget)");
        assert!(
            stdout.contains(&want),
            "missing summary {want:?} for {kind}:\n{stdout}"
        );
    }
}
