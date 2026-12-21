//! Multi-process replication-group chaos, membership, and rolling-upgrade tests.
//!
//! Spawns real `zr-ledger` processes (and, in the ignored rolling-upgrade test,
//! the archived `v0.3.1` node harness built by `scripts/multiprocess.sh`) and
//! drives an exact-once workload oracle over per-node native clients without
//! `.with_cluster(...)` so mixed-version rolling upgrades stay compatible.

#![forbid(unsafe_code)]
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;
use zr_client::{Client, GroupClient, Reply};
use zr_core::{IdemKey, Position, RefusalCode};

const CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;
const TOKEN: &str = "ledger-group-admin-token-0123456789abcdef";
const ACCOUNTS: usize = 8;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(60);
const CLIENT_TIMEOUT: Duration = Duration::from_millis(500);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn zr_ledger_bin() -> PathBuf {
    std::env::var_os("ZR_LEDGER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_zr-ledger")))
}

fn zr_ctl_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("ZR_CTL_BIN") {
        return PathBuf::from(path);
    }
    let ledger = zr_ledger_bin();
    let sibling = ledger.with_file_name("zr-ctl");
    if sibling.is_file() {
        return sibling;
    }
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut cmd = Command::new(cargo);
            cmd.args([
                "build",
                "--locked",
                "-p",
                "zero-rs-client",
                "--bin",
                "zr-ctl",
            ]);
            let profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                cmd.arg("--release");
                "release"
            };
            let status = cmd.status().expect("spawn cargo build for zr-ctl");
            assert!(status.success(), "cargo build zr-ctl failed: {status}");
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../target"));
            let bin = target_dir.join(profile).join("zr-ctl");
            assert!(bin.is_file(), "expected built zr-ctl at {}", bin.display());
            bin
        })
        .clone()
}

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-ledger-group-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_token(&self) -> PathBuf {
        let p = self.0.join("admin.token");
        std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
        p
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn reserve_peer_addrs(count: usize) -> Vec<SocketAddr> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral peer port"))
        .collect();
    listeners.iter().map(|l| l.local_addr().unwrap()).collect()
}

fn peers_csv(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(SocketAddr::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_line_addr(line: &str) -> SocketAddr {
    let after = line
        .split(" on ")
        .nth(1)
        .unwrap_or_else(|| panic!("listener line missing address: {line:?}"));
    let raw = after.split([',', ' ']).next().unwrap();
    raw.parse()
        .unwrap_or_else(|_| panic!("invalid address {raw:?} in line {line:?}"))
}

struct LedgerNode {
    id: u16,
    dir: PathBuf,
    child: Child,
    native_addr: SocketAddr,
    http_addr: SocketAddr,
    admin_addr: SocketAddr,
    lines: Receiver<String>,
    said: Vec<String>,
    errors: Option<JoinHandle<Vec<String>>>,
    stopped: bool,
}

impl LedgerNode {
    fn spawn(bin: &Path, id: u16, dir: PathBuf, args: &[String], expect_lines: usize) -> Self {
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {} for node {id}: {e}", bin.display()));
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let errors = std::thread::spawn(move || {
            BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
                .collect::<Vec<_>>()
        });
        let mut said = Vec::new();
        let deadline = Instant::now() + PATIENCE;
        while said.len() < expect_lines {
            let left = deadline.saturating_duration_since(Instant::now());
            match lines.recv_timeout(left) {
                Ok(line) => {
                    if line.starts_with("Peer on ")
                        || line.starts_with("Native on ")
                        || line.starts_with("Http on ")
                    {
                        said.push(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    let status = child.wait();
                    let err_lines = errors.join().unwrap_or_default();
                    panic!(
                        "node {id} ({}) failed to print {expect_lines} listener lines \
                         (got {:?}, status {status:?}):\nstderr:\n{}",
                        bin.display(),
                        said,
                        err_lines.join("\n")
                    );
                }
            }
        }
        let find = |pred: &dyn Fn(&str) -> bool, label: &str| {
            said.iter()
                .find(|l| pred(l))
                .map(|l| parse_line_addr(l))
                .unwrap_or_else(|| panic!("node {id} missing {label} line in {said:?}"))
        };
        let _peer_addr = find(&|l| l.starts_with("Peer on "), "Peer");
        let native_addr = find(&|l| l.starts_with("Native on "), "Native");
        let admin_addr = find(
            &|l| l.starts_with("Http on ") && l.contains("with /admin"),
            "Admin",
        );
        let http_addr = said
            .iter()
            .find(|l| l.starts_with("Http on ") && !l.contains("with /admin"))
            .map(|l| parse_line_addr(l))
            .unwrap_or(admin_addr);
        Self {
            id,
            dir,
            child,
            native_addr,
            http_addr,
            admin_addr,
            lines,
            said,
            errors: Some(errors),
            stopped: false,
        }
    }

    fn sigstop(&self) {
        let status = Command::new("kill")
            .args(["-STOP", &self.child.id().to_string()])
            .status()
            .expect("invoke kill -STOP");
        assert!(
            status.success(),
            "kill -STOP node {} failed: {status}",
            self.id
        );
    }

    fn sigcont_best_effort(&self) {
        let _ = Command::new("kill")
            .args(["-CONT", &self.child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn sigcont(&self) {
        let status = Command::new("kill")
            .args(["-CONT", &self.child.id().to_string()])
            .status()
            .expect("invoke kill -CONT");
        assert!(
            status.success(),
            "kill -CONT node {} failed: {status}",
            self.id
        );
    }

    fn sigkill(&mut self) {
        if !self.stopped {
            self.sigcont_best_effort();
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.stopped = true;
            if let Some(handle) = self.errors.take() {
                let _ = handle.join();
            }
            while self.lines.try_recv().is_ok() {}
            let _ = &self.said;
        }
    }
}

impl Drop for LedgerNode {
    fn drop(&mut self) {
        self.sigkill();
    }
}

#[allow(clippy::too_many_arguments)]
fn static_node_args(
    id: u16,
    peers: &[SocketAddr],
    formation_clients_admins: Option<(&[SocketAddr], &[SocketAddr])>,
    dir: &Path,
    partitions: u32,
    sync: &str,
    native: SocketAddr,
    http: SocketAddr,
    admin: SocketAddr,
    token_file: &Path,
    new_group: bool,
    seconds: u64,
) -> Vec<String> {
    let mut args = vec![
        "--cluster-id".into(),
        CLUSTER_ID.to_string(),
        "--node-id".into(),
        id.to_string(),
        "--peers".into(),
        peers_csv(peers),
        "--dir".into(),
        dir.to_str().unwrap().into(),
        "--partitions".into(),
        partitions.to_string(),
        "--edges".into(),
        "1".into(),
        "--max-connections".into(),
        "256".into(),
        "--sync".into(),
        sync.into(),
        "--quick".into(),
        "on".into(),
        "--new-group".into(),
        if new_group { "on" } else { "off" }.into(),
        "--native".into(),
        native.to_string(),
        "--http".into(),
        http.to_string(),
        "--admin".into(),
        admin.to_string(),
        "--admin-token-file".into(),
        token_file.to_str().unwrap().into(),
        "--seconds".into(),
        seconds.to_string(),
    ];
    if let Some((clients, admins)) = formation_clients_admins {
        args.push("--clients".into());
        args.push(peers_csv(clients));
        args.push("--admins".into());
        args.push(peers_csv(admins));
    }
    args
}

fn dynamic_node_args(
    id: u16,
    dir: &Path,
    partitions: u32,
    sync: &str,
    token_file: &Path,
    seconds: u64,
) -> Vec<String> {
    vec![
        "--cluster-id".into(),
        CLUSTER_ID.to_string(),
        "--node-id".into(),
        id.to_string(),
        "--peer".into(),
        "127.0.0.1:0".into(),
        "--dir".into(),
        dir.to_str().unwrap().into(),
        "--partitions".into(),
        partitions.to_string(),
        "--edges".into(),
        "1".into(),
        "--max-connections".into(),
        "256".into(),
        "--sync".into(),
        sync.into(),
        "--quick".into(),
        "on".into(),
        "--native".into(),
        "127.0.0.1:0".into(),
        "--http".into(),
        "127.0.0.1:0".into(),
        "--admin".into(),
        "127.0.0.1:0".into(),
        "--admin-token-file".into(),
        token_file.to_str().unwrap().into(),
        "--seconds".into(),
        seconds.to_string(),
    ]
}

fn run_ctl(args: &[String]) -> Output {
    Command::new(zr_ctl_bin())
        .args(args)
        .output()
        .expect("spawn zr-ctl")
}

fn ok_ctl_json(args: &[String]) -> Value {
    let out = run_ctl(args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "zr-ctl {args:?} failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid zr-ctl JSON for {args:?}: {e}\nstdout:\n{stdout}"))
}

fn ctl_health_check(admin_addr: SocketAddr) -> Result<(), String> {
    let args = vec![
        "--addr".into(),
        admin_addr.to_string(),
        "--timeout".into(),
        "2".into(),
        "--json".into(),
        "health".into(),
    ];
    let out = run_ctl(&args);
    if out.status.code() != Some(0) {
        return Err(format!(
            "exit={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let v = serde_json::from_slice::<Value>(&out.stdout)
        .map_err(|e| format!("bad json: {e}: {}", String::from_utf8_lossy(&out.stdout)))?;
    match v.get("status").and_then(Value::as_str) {
        Some("ok") => Ok(()),
        other => Err(format!("status={other:?} body={v}")),
    }
}

fn wait_health_ok(node: &LedgerNode) {
    let deadline = Instant::now() + SETTLE;
    loop {
        match ctl_health_check(node.admin_addr) {
            Ok(()) => return,
            Err(why) => {
                assert!(
                    Instant::now() < deadline,
                    "node {} health did not turn ok at {}: {why}",
                    node.id,
                    node.admin_addr
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn ctl_members(
    admin_addr: SocketAddr,
    token_file: &Path,
    partition: u32,
    timeout: &str,
) -> Option<Value> {
    let args = vec![
        "--addr".into(),
        admin_addr.to_string(),
        "--token-file".into(),
        token_file.to_str().unwrap().into(),
        "--timeout".into(),
        timeout.into(),
        "--json".into(),
        "members".into(),
        partition.to_string(),
    ];
    let out = run_ctl(&args);
    if out.status.code() != Some(0) {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn wait_active(node: &LedgerNode, token_file: &Path, partition: u32) -> Value {
    let deadline = Instant::now() + SETTLE;
    loop {
        if let Some(val) = ctl_members(node.admin_addr, token_file, partition, "2s")
            && val.get("state").and_then(Value::as_str) == Some("active")
        {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "node {} partition {partition} did not become active",
            node.id
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_member(node: &LedgerNode, token_file: &Path, partition: u32) -> Value {
    let deadline = Instant::now() + SETTLE;
    loop {
        if let Some(val) = ctl_members(node.admin_addr, token_file, partition, "2s")
            && val.get("state").and_then(Value::as_str) == Some("active")
            && val.get("role").and_then(Value::as_str) == Some("member")
        {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "node {} partition {partition} did not become member",
            node.id
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_retired(node: &LedgerNode, token_file: &Path, partition: u32) {
    let deadline = Instant::now() + SETTLE;
    loop {
        if let Some(val) = ctl_members(node.admin_addr, token_file, partition, "2s")
            && val.get("state").and_then(Value::as_str) == Some("retired")
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "node {} partition {partition} did not become retired",
            node.id
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn find_primary_among(nodes: &[&LedgerNode], token_file: &Path, partition: u32) -> (u16, Value) {
    let deadline = Instant::now() + SETTLE;
    loop {
        for node in nodes {
            if let Some(val) = ctl_members(node.admin_addr, token_file, partition, "1s")
                && val.get("state").and_then(Value::as_str) == Some("active")
                && val.get("role").and_then(Value::as_str) == Some("member")
                && val.get("consensus_role").and_then(Value::as_str) == Some("primary")
            {
                return (node.id, val);
            }
        }
        assert!(
            Instant::now() < deadline,
            "no primary found for partition {partition} among {:?}",
            nodes.iter().map(|n| n.id).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[derive(Clone, Debug)]
struct AckedCmd {
    acct_idx: usize,
    acct: String,
    amount: u64,
    idem: IdemKey,
    position: Position,
    balance: u64,
}

struct OracleSummary {
    expected: [u64; ACCOUNTS],
    acked: Vec<AckedCmd>,
    count: u64,
}

struct WorkloadOracle {
    addrs: Arc<Mutex<Vec<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    acked_count: Arc<AtomicU64>,
    thread: Option<JoinHandle<OracleSummary>>,
}

impl WorkloadOracle {
    fn start(initial_addrs: Vec<SocketAddr>) -> Self {
        let addrs = Arc::new(Mutex::new(initial_addrs));
        let stop = Arc::new(AtomicBool::new(false));
        let acked_count = Arc::new(AtomicU64::new(0));
        let t_addrs = Arc::clone(&addrs);
        let t_stop = Arc::clone(&stop);
        let t_count = Arc::clone(&acked_count);
        let thread = std::thread::spawn(move || run_oracle(t_addrs, t_stop, t_count));
        Self {
            addrs,
            stop,
            acked_count,
            thread: Some(thread),
        }
    }

    fn set_addrs(&self, next: Vec<SocketAddr>) {
        *self.addrs.lock().unwrap() = next;
    }

    fn count(&self) -> u64 {
        self.acked_count.load(Ordering::Acquire)
    }

    fn wait_for_more(&self, delta: u64, what: &str) -> u64 {
        let target = self.count().saturating_add(delta);
        let deadline = Instant::now() + SETTLE;
        while self.count() < target {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {delta} more acks ({what}); reached {}/{target}",
                self.count()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        self.count()
    }

    fn finish(mut self) -> OracleSummary {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .expect("oracle thread")
            .join()
            .expect("oracle thread panicked")
    }
}

impl Drop for WorkloadOracle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn connect_node(addr: SocketAddr) -> Option<Client> {
    let mut client = Client::connect_timeout(&addr, CLIENT_TIMEOUT).ok()?;
    client.set_read_timeout(Some(CLIENT_TIMEOUT)).ok()?;
    client.set_write_timeout(Some(CLIENT_TIMEOUT)).ok()?;
    Some(client)
}

fn parse_balance(body: &[u8]) -> u64 {
    std::str::from_utf8(body)
        .expect("utf-8 balance")
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("invalid balance {:?}: {e}", String::from_utf8_lossy(body)))
}

fn retryable(code: RefusalCode) -> bool {
    matches!(
        code,
        RefusalCode::NotLeader
            | RefusalCode::Overloaded
            | RefusalCode::Stopped
            | RefusalCode::ShuttingDown
            | RefusalCode::Unavailable
    )
}

fn run_oracle(
    shared_addrs: Arc<Mutex<Vec<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    acked_count: Arc<AtomicU64>,
) -> OracleSummary {
    let mut clients: HashMap<SocketAddr, Client> = HashMap::new();
    let mut expected = [0u64; ACCOUNTS];
    let mut acked = Vec::new();
    let mut seq = 1u64;
    let mut preferred = 0usize;

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let acct_idx = (seq as usize) % ACCOUNTS;
        let acct = format!("acct-{acct_idx}");
        let amount = (seq % 7) + 1;
        let payload = amount.to_string();
        let idem = IdemKey(0x7a72_0000_0000_0000u128 + u128::from(seq));
        let deadline = Instant::now() + SETTLE;

        let (position, reported) = loop {
            let addrs = shared_addrs.lock().unwrap().clone();
            assert!(!addrs.is_empty(), "oracle has no node addresses");
            let mut got = None;
            let mut last_outcome = String::from("no attempts");
            let base = preferred % addrs.len();
            for offset in 0..addrs.len() {
                let idx = (base + offset) % addrs.len();
                let addr = addrs[idx];
                if let std::collections::hash_map::Entry::Vacant(e) = clients.entry(addr) {
                    if let Some(c) = connect_node(addr) {
                        e.insert(c);
                    } else {
                        last_outcome = format!("connect({addr}) failed");
                        continue;
                    }
                }
                let reply = clients.get_mut(&addr).unwrap().command_idem(
                    "deposit",
                    acct.clone(),
                    payload.clone(),
                    idem,
                );
                match reply {
                    Ok(Reply::Accepted { position, body }) => {
                        preferred = idx;
                        got = Some((position, parse_balance(&body)));
                        break;
                    }
                    Ok(Reply::Refused(r)) if retryable(r.code) => {
                        last_outcome = format!("refused({addr}): {r:?}");
                        preferred = (idx + 1) % addrs.len();
                    }
                    Ok(other) => {
                        panic!("unexpected deposit reply for seq={seq} on {addr}: {other:?}");
                    }
                    Err(e) => {
                        last_outcome = format!("err({addr}): {e:?}");
                        clients.remove(&addr);
                        preferred = (idx + 1) % addrs.len();
                    }
                }
            }
            if let Some(result) = got {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "oracle timed out committing seq={seq} ({acct}); last={last_outcome}"
            );
            std::thread::sleep(Duration::from_millis(15));
        };

        expected[acct_idx] += amount;
        assert_eq!(
            reported, expected[acct_idx],
            "linearizability violation on {acct} at seq={seq}: reported={reported}, expected={}",
            expected[acct_idx]
        );
        acked.push(AckedCmd {
            acct_idx,
            acct,
            amount,
            idem,
            position,
            balance: reported,
        });
        seq += 1;
        acked_count.store(acked.len() as u64, Ordering::Release);
    }

    OracleSummary {
        expected,
        acked,
        count: acked_count.load(Ordering::Acquire),
    }
}

fn query_balance_any(addrs: &[SocketAddr], acct: &str) -> u64 {
    let deadline = Instant::now() + SETTLE;
    loop {
        for &addr in addrs {
            let Some(mut client) = connect_node(addr) else {
                continue;
            };
            match client.query("balance", acct.to_owned(), "") {
                Ok(Reply::Answer { body, .. }) => return parse_balance(&body),
                Ok(Reply::Refused(r)) if retryable(r.code) => {}
                Ok(other) => panic!("unexpected query reply for {acct} on {addr}: {other:?}"),
                Err(_) => {}
            }
        }
        assert!(Instant::now() < deadline, "query balance({acct}) timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn replay_command_any(addrs: &[SocketAddr], cmd: &AckedCmd) -> (Position, u64) {
    let deadline = Instant::now() + SETTLE;
    let payload = cmd.amount.to_string();
    loop {
        for &addr in addrs {
            let Some(mut client) = connect_node(addr) else {
                continue;
            };
            match client.command_idem("deposit", cmd.acct.clone(), payload.clone(), cmd.idem) {
                Ok(Reply::Accepted { position, body }) => {
                    return (position, parse_balance(&body));
                }
                Ok(Reply::Refused(r)) if retryable(r.code) => {}
                Ok(other) => {
                    panic!(
                        "unexpected replay reply for {} idem={:?} on {addr}: {other:?}",
                        cmd.acct, cmd.idem
                    );
                }
                Err(_) => {}
            }
        }
        assert!(
            Instant::now() < deadline,
            "replay for {} idem={:?} timed out",
            cmd.acct,
            cmd.idem
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn audit_exact_once(addrs: &[SocketAddr], summary: &OracleSummary) {
    for (i, &expected) in summary.expected.iter().enumerate() {
        let acct = format!("acct-{i}");
        let got = query_balance_any(addrs, &acct);
        assert_eq!(
            got, expected,
            "final balance mismatch for {acct}: got={got}, expected={expected}"
        );
    }
    let sample_count = summary.acked.len().min(16);
    for idx in 0..sample_count {
        let pick = (idx * summary.acked.len()) / sample_count;
        let cmd = &summary.acked[pick];
        let (pos, bal) = replay_command_any(addrs, cmd);
        assert_eq!(
            (pos, bal),
            (cmd.position, cmd.balance),
            "idempotent replay mismatch for {} (acct_idx={})",
            cmd.acct,
            cmd.acct_idx
        );
    }
    for (i, &expected) in summary.expected.iter().enumerate() {
        let acct = format!("acct-{i}");
        let got = query_balance_any(addrs, &acct);
        assert_eq!(
            got, expected,
            "post-replay balance doubled or shifted for {acct}: got={got}, expected={expected}"
        );
    }
}

fn start_static_three(
    bin: &Path,
    root: &Folder,
    token_file: &Path,
    partitions: u32,
    sync: &str,
    seconds: u64,
) -> (Vec<SocketAddr>, Vec<LedgerNode>) {
    let reserved = reserve_peer_addrs(9);
    let peers = reserved[0..3].to_vec();
    let natives = reserved[3..6].to_vec();
    let admins = reserved[6..9].to_vec();
    let nodes = (0..3u16)
        .map(|id| {
            let idx = usize::from(id);
            let dir = root.sub(&format!("n{id}"));
            let args = static_node_args(
                id,
                &peers,
                Some((&natives, &admins)),
                &dir,
                partitions,
                sync,
                natives[idx],
                "127.0.0.1:0".parse().unwrap(),
                admins[idx],
                token_file,
                true,
                seconds,
            );
            LedgerNode::spawn(bin, id, dir, &args, 4)
        })
        .collect();
    (peers, nodes)
}

fn restart_static_node(
    bin: &Path,
    old: &mut LedgerNode,
    peers: &[SocketAddr],
    partitions: u32,
    sync: &str,
    token_file: &Path,
    seconds: u64,
) {
    let id = old.id;
    let dir = old.dir.clone();
    let native = old.native_addr;
    let http = old.http_addr;
    let admin = old.admin_addr;
    old.sigkill();
    let args = static_node_args(
        id, peers, None, &dir, partitions, sync, native, http, admin, token_file, false, seconds,
    );
    *old = LedgerNode::spawn(bin, id, dir, &args, 4);
}

#[test]
fn three_ledger_processes_survive_sigstop_sigkill_restart_and_ctl_replace_without_losing_or_doubling_commands()
 {
    let bin = zr_ledger_bin();
    let root = Folder::new("gate");
    let token_file = root.write_token();
    let partitions = 2u32;
    let (peers, mut nodes) = start_static_three(&bin, &root, &token_file, partitions, "os", 120);

    let oracle = WorkloadOracle::start(nodes.iter().map(|n| n.native_addr).collect());
    oracle.wait_for_more(25, "initial commits");

    // 1. SIGSTOP current primary of partition 0 and confirm failover + continued commits.
    let (p0_id, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
    let p0_idx = usize::from(p0_id);
    nodes[p0_idx].sigstop();
    let others: Vec<&LedgerNode> = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != p0_idx)
        .map(|(_, n)| n)
        .collect();
    oracle.wait_for_more(25, "commits while primary is SIGSTOPped");
    let (new_p0_id, _) = find_primary_among(&others, &token_file, 0);
    assert_ne!(new_p0_id, p0_id, "partition 0 must elect a new primary");
    nodes[p0_idx].sigcont();
    wait_health_ok(&nodes[p0_idx]);

    // 2. SIGKILL current primary, wait for commits, restart on same dir/ports.
    let (kill_id, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
    let kill_idx = usize::from(kill_id);
    nodes[kill_idx].sigkill();
    oracle.wait_for_more(25, "commits while primary is SIGKILLed");
    restart_static_node(
        &bin,
        &mut nodes[kill_idx],
        &peers,
        partitions,
        "os",
        &token_file,
        120,
    );
    wait_health_ok(&nodes[kill_idx]);
    let _ = wait_active(&nodes[kill_idx], &token_file, 0);

    // 3. Spawn node 3 dynamically and replace one member of partition 0 via zr-ctl.
    let (cur_p0, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
    let old_idx = (usize::from(cur_p0) + 1) % 3;
    let old_id = nodes[old_idx].id;
    let n3_dir = root.sub("n3");
    let n3_args = dynamic_node_args(3, &n3_dir, partitions, "os", &token_file, 120);
    let node3 = LedgerNode::spawn(&bin, 3, n3_dir, &n3_args, 4);
    oracle.set_addrs(vec![
        nodes[0].native_addr,
        nodes[1].native_addr,
        nodes[2].native_addr,
        node3.native_addr,
    ]);

    let seed_admin = nodes[usize::from(cur_p0)].admin_addr;
    let _ = ok_ctl_json(&[
        "--addr".into(),
        seed_admin.to_string(),
        "--token-file".into(),
        token_file.to_str().unwrap().into(),
        "--json".into(),
        "replace".into(),
        "0".into(),
        old_id.to_string(),
        "3".into(),
        "--at".into(),
        node3.admin_addr.to_string(),
        "--client".into(),
        node3.native_addr.to_string(),
        "--hold".into(),
        "100ms".into(),
        "--yes".into(),
    ]);
    let n3_members = wait_member(&node3, &token_file, 0);
    let epoch = n3_members.get("epoch").and_then(Value::as_u64).unwrap_or(0);
    assert!(
        epoch >= 1,
        "expected epoch >= 1 after replace, got {n3_members}"
    );
    assert_eq!(
        n3_members.get("role").and_then(Value::as_str),
        Some("member"),
        "{n3_members}"
    );
    oracle.wait_for_more(25, "commits after zr-ctl replace");

    let summary = oracle.finish();
    assert!(summary.count >= 100);
    let active_addrs: Vec<SocketAddr> = nodes
        .iter()
        .filter(|n| n.id != old_id)
        .map(|n| n.native_addr)
        .chain(std::iter::once(node3.native_addr))
        .collect();
    audit_exact_once(&active_addrs, &summary);
    for node in nodes.iter().filter(|n| n.id != old_id) {
        wait_health_ok(node);
    }
    wait_health_ok(&node3);
}

#[test]
#[ignore = "run by scripts/multiprocess.sh / scripts/nightly.sh"]
fn nightly_extended_multiprocess_chaos_and_membership() {
    let rounds: usize = std::env::var("ZR_MULTIPROCESS_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    let bin = zr_ledger_bin();
    let root = Folder::new("nightly-chaos");
    let token_file = root.write_token();
    let partitions = 4u32;
    let (peers, mut nodes) = start_static_three(&bin, &root, &token_file, partitions, "full", 600);
    let mut spares: Vec<LedgerNode> = Vec::new();
    let mut p0_members: Vec<u16> = vec![0, 1, 2];
    let mut next_node_id = 3u16;

    let oracle = WorkloadOracle::start(nodes.iter().map(|n| n.native_addr).collect());
    oracle.wait_for_more(25, "initial nightly commits");

    for round in 0..rounds {
        // Keep SIGSTOP/SIGKILL chaos on partitions 1..partitions (which stay on
        // static nodes 0..3), while membership add/remove/forget/drain/replace
        // evolve partition 0 across static and dynamic nodes.
        let target_p = 1 + ((round as u32) % (partitions - 1));
        let refs: Vec<&LedgerNode> = nodes.iter().collect();
        let (pri_id, _) = find_primary_among(&refs, &token_file, target_p);
        let pri_idx = nodes.iter().position(|n| n.id == pri_id).unwrap();

        if round % 2 == 0 {
            // Freeze primary and force failover.
            nodes[pri_idx].sigstop();
            let others: Vec<&LedgerNode> = nodes
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != pri_idx)
                .map(|(_, n)| n)
                .collect();
            oracle.wait_for_more(20, "commits during SIGSTOP round");
            let (new_pri, _) = find_primary_among(&others, &token_file, target_p);
            assert_ne!(
                new_pri, pri_id,
                "round {round}: primary did not move on SIGSTOP"
            );
            nodes[pri_idx].sigcont();
            wait_health_ok(&nodes[pri_idx]);
        } else {
            // Kill a lagging backup (or primary on every fourth round) and restart.
            let victim_idx = if round % 4 == 1 {
                (pri_idx + 1) % nodes.len()
            } else {
                pri_idx
            };
            nodes[victim_idx].sigkill();
            oracle.wait_for_more(20, "commits during SIGKILL round");
            restart_static_node(
                &bin,
                &mut nodes[victim_idx],
                &peers,
                partitions,
                "full",
                &token_file,
                600,
            );
            wait_health_ok(&nodes[victim_idx]);
            for p in 1..partitions {
                let _ = wait_active(&nodes[victim_idx], &token_file, p);
            }
        }

        // Exercise online membership commands (add/remove/forget/replace/drain) across rounds.
        if round == 0 {
            // Add a spare learner -> member on partition 0, then remove and forget it.
            let spare_id = next_node_id;
            next_node_id += 1;
            let s_dir = root.sub(&format!("spare-{spare_id}"));
            let s_args = dynamic_node_args(spare_id, &s_dir, partitions, "full", &token_file, 600);
            let spare = LedgerNode::spawn(&bin, spare_id, s_dir, &s_args, 4);
            let (p0_pri, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
            let seed_admin = nodes.iter().find(|n| n.id == p0_pri).unwrap().admin_addr;
            let _ = ok_ctl_json(&[
                "--addr".into(),
                seed_admin.to_string(),
                "--token-file".into(),
                token_file.to_str().unwrap().into(),
                "--json".into(),
                "add".into(),
                "0".into(),
                spare_id.to_string(),
                "--at".into(),
                spare.admin_addr.to_string(),
                "--client".into(),
                spare.native_addr.to_string(),
                "--hold".into(),
                "100ms".into(),
                "--yes".into(),
            ]);
            let added = wait_member(&spare, &token_file, 0);
            assert_eq!(added.get("role").and_then(Value::as_str), Some("member"));
            oracle.wait_for_more(15, "commits after zr-ctl add");

            let _ = ok_ctl_json(&[
                "--addr".into(),
                seed_admin.to_string(),
                "--token-file".into(),
                token_file.to_str().unwrap().into(),
                "--json".into(),
                "remove".into(),
                "0".into(),
                spare_id.to_string(),
                "--hold".into(),
                "100ms".into(),
                "--yes".into(),
            ]);
            wait_retired(&spare, &token_file, 0);
            let retired_epoch = ctl_members(spare.admin_addr, &token_file, 0, "2s")
                .and_then(|v| v.get("durable_epoch").and_then(Value::as_u64))
                .unwrap_or(2);
            let quorum_deadline = Instant::now() + SETTLE;
            loop {
                let have = nodes
                    .iter()
                    .filter(|n| {
                        ctl_members(n.admin_addr, &token_file, 0, "2s").is_some_and(|v| {
                            v.get("state").and_then(Value::as_str) == Some("active")
                                && v.get("role").and_then(Value::as_str) == Some("member")
                                && v.get("durable_epoch")
                                    .and_then(Value::as_u64)
                                    .is_some_and(|de| de >= retired_epoch)
                        })
                    })
                    .count();
                if have >= 2 {
                    break;
                }
                assert!(
                    Instant::now() < quorum_deadline,
                    "partition 0 did not reach durable_epoch >= {retired_epoch} on 2 members (have {have})"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = ok_ctl_json(&[
                "--addr".into(),
                spare.admin_addr.to_string(),
                "--token-file".into(),
                token_file.to_str().unwrap().into(),
                "--json".into(),
                "forget".into(),
                "0".into(),
            ]);
            let after_forget = ctl_members(spare.admin_addr, &token_file, 0, "2s")
                .expect("spare partition 0 snapshot after forget");
            let state = after_forget.get("state").and_then(Value::as_str);
            let forgotten = after_forget.get("forgotten").and_then(Value::as_bool);
            assert!(
                state == Some("empty") || (state == Some("retired") && forgotten == Some(true)),
                "expected empty or forgotten tombstone after forget, got {after_forget}"
            );
            spares.push(spare);
        } else if round % 3 == 1 {
            // Drain partition-0 primary and replace one member with a fresh node.
            let p0_refs: Vec<&LedgerNode> = nodes
                .iter()
                .chain(spares.iter())
                .filter(|n| p0_members.contains(&n.id))
                .collect();
            let (p0_pri, _) = find_primary_among(&p0_refs, &token_file, 0);
            let other_admin = p0_refs.iter().find(|n| n.id != p0_pri).unwrap().admin_addr;
            let _ = ok_ctl_json(&[
                "--addr".into(),
                other_admin.to_string(),
                "--token-file".into(),
                token_file.to_str().unwrap().into(),
                "--json".into(),
                "drain".into(),
                p0_pri.to_string(),
            ]);

            let new_id = next_node_id;
            next_node_id += 1;
            let n_dir = root.sub(&format!("dyn-{new_id}"));
            let n_args = dynamic_node_args(new_id, &n_dir, partitions, "full", &token_file, 600);
            let replacement = LedgerNode::spawn(&bin, new_id, n_dir, &n_args, 4);
            let old_id = p0_members[0];
            let seed_admin = p0_refs.iter().find(|n| n.id != old_id).unwrap().admin_addr;
            let _ = ok_ctl_json(&[
                "--addr".into(),
                seed_admin.to_string(),
                "--token-file".into(),
                token_file.to_str().unwrap().into(),
                "--json".into(),
                "replace".into(),
                "0".into(),
                old_id.to_string(),
                new_id.to_string(),
                "--at".into(),
                replacement.admin_addr.to_string(),
                "--client".into(),
                replacement.native_addr.to_string(),
                "--hold".into(),
                "100ms".into(),
                "--yes".into(),
            ]);
            let joined = wait_member(&replacement, &token_file, 0);
            assert_eq!(joined.get("role").and_then(Value::as_str), Some("member"));
            p0_members.retain(|&id| id != old_id);
            p0_members.push(new_id);

            let mut addrs: Vec<SocketAddr> = nodes.iter().map(|n| n.native_addr).collect();
            addrs.push(replacement.native_addr);
            for s in &spares {
                addrs.push(s.native_addr);
            }
            oracle.set_addrs(addrs);
            spares.push(replacement);
            oracle.wait_for_more(20, "commits after nightly replace");
        }
    }

    let summary = oracle.finish();
    let all_addrs: Vec<SocketAddr> = nodes
        .iter()
        .chain(spares.iter())
        .map(|n| n.native_addr)
        .collect();
    audit_exact_once(&all_addrs, &summary);
    for node in nodes.iter().chain(spares.iter()) {
        wait_health_ok(node);
    }
}

#[test]
#[ignore = "run by scripts/multiprocess.sh / scripts/nightly.sh"]
fn nightly_rolling_upgrade_from_v0_3_1_to_head_under_load() {
    let v031_bin = PathBuf::from(
        std::env::var_os("ZR_V031_NODE_BIN")
            .expect("ZR_V031_NODE_BIN must point to the built v0.3.1 group_node binary"),
    );
    let head_bin = zr_ledger_bin();
    let root = Folder::new("rolling-v031");
    let token_file = root.write_token();
    let partitions = 2u32;

    let (peers, mut nodes) =
        start_static_three(&v031_bin, &root, &token_file, partitions, "os", 300);
    let oracle = WorkloadOracle::start(nodes.iter().map(|n| n.native_addr).collect());
    oracle.wait_for_more(25, "initial v0.3.1 commits");

    let (p_id, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
    let p_idx = usize::from(p_id);
    let b1_idx = (p_idx + 1) % 3;
    let b2_idx = (p_idx + 2) % 3;

    // 1. Upgrade backup B1 from v0.3.1 to HEAD.
    restart_static_node(
        &head_bin,
        &mut nodes[b1_idx],
        &peers,
        partitions,
        "os",
        &token_file,
        300,
    );
    wait_health_ok(&nodes[b1_idx]);
    let _ = wait_active(&nodes[b1_idx], &token_file, 0);
    oracle.wait_for_more(25, "commits with B1 on HEAD");

    // 2. Stop v0.3.1 primary P, proving {HEAD (B1), v0.3.1 (B2)} mixed quorum commits >= 50.
    nodes[p_idx].sigkill();
    let mixed_pair = [&nodes[b1_idx], &nodes[b2_idx]];
    let (mixed_pri, _) = find_primary_among(&mixed_pair, &token_file, 0);
    assert!(
        mixed_pri == nodes[b1_idx].id || mixed_pri == nodes[b2_idx].id,
        "mixed quorum must elect a live node"
    );
    oracle.wait_for_more(50, "commits on {HEAD, v0.3.1} 2-node quorum");

    // 3. Bring P back on HEAD and ensure a HEAD node leads partition 0 for >= 100 commits
    // replicating from HEAD primary to v0.3.1 backup B2.
    restart_static_node(
        &head_bin,
        &mut nodes[p_idx],
        &peers,
        partitions,
        "os",
        &token_file,
        300,
    );
    wait_health_ok(&nodes[p_idx]);
    let _ = wait_active(&nodes[p_idx], &token_file, 0);

    let (cur_pri, _) = find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
    if cur_pri == nodes[b2_idx].id {
        let _ = ok_ctl_json(&[
            "--addr".into(),
            nodes[p_idx].admin_addr.to_string(),
            "--token-file".into(),
            token_file.to_str().unwrap().into(),
            "--json".into(),
            "drain".into(),
            nodes[b2_idx].id.to_string(),
        ]);
        let (after_drain, _) =
            find_primary_among(&nodes.iter().collect::<Vec<_>>(), &token_file, 0);
        assert_ne!(
            after_drain, nodes[b2_idx].id,
            "expected a HEAD node to lead partition 0 after draining v0.3.1 backup B2"
        );
    }
    oracle.wait_for_more(100, "commits replicating HEAD primary -> v0.3.1 backup B2");

    // 4. Upgrade B2 from v0.3.1 to HEAD.
    restart_static_node(
        &head_bin,
        &mut nodes[b2_idx],
        &peers,
        partitions,
        "os",
        &token_file,
        300,
    );
    wait_health_ok(&nodes[b2_idx]);
    let _ = wait_active(&nodes[b2_idx], &token_file, 0);
    oracle.wait_for_more(25, "commits after all 3 nodes upgraded to HEAD");

    let summary = oracle.finish();
    let addrs: Vec<SocketAddr> = nodes.iter().map(|n| n.native_addr).collect();
    audit_exact_once(&addrs, &summary);

    // 5. Verify GroupClient::new(addrs).with_cluster(CLUSTER_ID) post-upgrade on a separate key.
    let mut group_client = GroupClient::new(addrs.clone()).with_cluster(CLUSTER_ID);
    group_client.set_read_timeout(Some(PATIENCE)).unwrap();
    let deadline = Instant::now() + SETTLE;
    loop {
        match group_client.command_idem(
            "deposit",
            "post-upgrade-check",
            "42",
            IdemKey(0x7a72_ffff_0000_0001),
        ) {
            Ok(Reply::Accepted { body, .. }) => {
                assert_eq!(parse_balance(&body), 42);
                break;
            }
            Ok(Reply::Refused(r)) if retryable(r.code) => {}
            Ok(other) => panic!("unexpected post-upgrade GroupClient deposit reply: {other:?}"),
            Err(_) => {}
        }
        assert!(
            Instant::now() < deadline,
            "post-upgrade GroupClient deposit timed out"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_balance_any(&addrs, "post-upgrade-check"), 42);
    for node in &nodes {
        wait_health_ok(node);
    }
}
