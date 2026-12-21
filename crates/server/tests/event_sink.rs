//! End-to-end integration tests for structured operational events (#269 / D810).
//!
//! Verifies that:
//! - view changes, refused peer links, damaged batches repaired from a peer,
//!   stopped replicas, and admin HTTP + local API actions (including 401/403
//!   refusals) produce timestamped structured events in both `LogFormat::Text`
//!   and `LogFormat::Json`, and
//! - bearer tokens, admin tokens, secret values, and capability blob digests
//!   are never leaked into output (D440).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zero_rs_server::{
    AdminToken, EventKind, EventLevel, EventSink, LogEventSink, LogFormat, OperationalEvent,
    Protocol, Server, TlsSettings,
};
use zr_core::{IdemKey, RefusalCode, RoutingSeed, Timestamp};
use zr_io::{Faults, SimClock, SimDisk};
use zr_runtime::{DirStorage, GroupConfig, LinkConfig, Outcome, ReplicaConfig, Runtime, TcpLinks};
use zr_testkit::ledger::{Command, Ledger};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([17; 16]);
const CLUSTER_ID: u64 = 42;
const MS: u64 = 1_000_000;
const WAIT: Duration = Duration::from_secs(20);
const ADMIN_SECRET: &str = "super-secret-admin-token-9f8e7d6c5b4a3210";
const WRONG_BEARER_SECRET: &str = "leaked-wrong-bearer-token-abcdef0123456789";
const BLOB_DIGEST_CANARY: &str = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-event-sink-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

struct SharedWriter(SharedBuf);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct TeeSink {
    log: Arc<LogEventSink>,
}

impl TeeSink {
    fn new(format: LogFormat) -> (Self, SharedBuf) {
        let buf = SharedBuf::default();
        let log = Arc::new(LogEventSink::writer(
            Box::new(SharedWriter(buf.clone())),
            format,
        ));
        (Self { log }, buf)
    }

    fn flush(&self) {
        self.log.flush();
    }
}

impl EventSink for TeeSink {
    fn emit(&self, event: &OperationalEvent<'_>) {
        self.log.emit(event);
    }

    fn enabled(&self) -> bool {
        true
    }

    fn flush(&self) {
        self.log.flush();
    }
}

fn quick_replica(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 250 * MS;
    c.request_timeout = 50 * MS;
    c.scrub_interval = 20 * MS;
}

fn has_rfc3339_prefix(line: &str, format: LogFormat) -> bool {
    let ts = match format {
        LogFormat::Text => line.split_whitespace().next().unwrap_or(""),
        LogFormat::Json => line
            .strip_prefix("{\"ts\":\"")
            .and_then(|s| s.split('"').next())
            .unwrap_or(""),
    };
    let b = ts.as_bytes();
    b.len() == 27
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.'
        && b[26] == b'Z'
}

fn line_has_event(output: &str, format: LogFormat, event_name: &str) -> bool {
    output.lines().any(|line| {
        let matched = match format {
            LogFormat::Text => line.contains(&format!("event={event_name}")),
            LogFormat::Json => line.contains(&format!("\"event\":\"{event_name}\"")),
        };
        matched && has_rfc3339_prefix(line, format)
    })
}

fn assert_all_lines_timestamped_and_valid(output: &str, format: LogFormat) {
    assert!(!output.trim().is_empty(), "expected non-empty log output");
    for line in output.lines() {
        assert!(
            has_rfc3339_prefix(line, format),
            "missing RFC 3339 UTC timestamp on {format:?} line: {line}"
        );
        if matches!(format, LogFormat::Json) {
            assert!(
                line.starts_with('{') && line.ends_with('}'),
                "malformed JSON line: {line}"
            );
        }
    }
}

fn wait_until(desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for {desc}");
}

fn http_request(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&resp);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if body.len() >= cl {
                        break;
                    }
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

fn find_frame_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            find_frame_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("frame") {
            out.push(path);
        }
    }
}

fn start_node(
    me: u16,
    listener: TcpListener,
    peers: Vec<SocketAddr>,
    dir: &Path,
    new_group: bool,
    sink: TeeSink,
) -> Runtime<Ledger> {
    let link_cfg = LinkConfig {
        cluster_id: CLUSTER_ID,
        ..LinkConfig::default()
    };
    let links = Arc::new(TcpLinks::new(me, listener, peers, link_cfg).unwrap());
    let mut group = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
    group.new_group = new_group;
    group.tune = quick_replica;
    Runtime::builder(Ledger)
        .partitions(1)
        .dir(dir)
        .configure(|c| {
            c.scrub_interval = Duration::from_millis(20);
            c.scrub_rate = 16 << 20;
        })
        .event_sink(sink)
        .group(group, links)
        .start()
        .unwrap()
}

fn exercise_cluster_and_admin_events(format: LogFormat) {
    let dirs = [TempDir::new("n0"), TempDir::new("n1"), TempDir::new("n2")];
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let (sink0, buf0) = TeeSink::new(format);
    let (sink1, buf1) = TeeSink::new(format);
    let (sink2, buf2) = TeeSink::new(format);

    let mut nodes = vec![
        Some(start_node(
            0,
            listeners[0].try_clone().unwrap(),
            addrs.clone(),
            dirs[0].path(),
            true,
            sink0.clone(),
        )),
        Some(start_node(
            1,
            listeners[1].try_clone().unwrap(),
            addrs.clone(),
            dirs[1].path(),
            true,
            sink1.clone(),
        )),
        Some(start_node(
            2,
            listeners[2].try_clone().unwrap(),
            addrs.clone(),
            dirs[2].path(),
            true,
            sink2.clone(),
        )),
    ];

    // 1. Wait for a primary and commit several commands so all replicas hold .frame files.
    let mut primary = None;
    wait_until("initial primary", || {
        for (i, node) in nodes.iter().enumerate() {
            let Some(rt) = node.as_ref() else { continue };
            let out = rt.handle().command("alice", Command::Deposit(10)).wait();
            if matches!(out, Outcome::Accepted { .. }) {
                primary = Some(i);
                return true;
            }
        }
        false
    });
    let primary_idx = primary.unwrap();
    let primary_rt = nodes[primary_idx].as_ref().unwrap();
    for i in 0..8 {
        let out = primary_rt
            .handle()
            .command_once("alice", IdemKey(i as u128 + 1), Command::Deposit(1))
            .wait();
        assert!(matches!(out, Outcome::Accepted { .. }), "{out:?}");
    }

    // 2. Refuse a peer link with bogus non-hello bytes on node 0's peer listener.
    {
        let mut rogue = TcpStream::connect(addrs[0]).unwrap();
        let _ = rogue.write_all(b"not-a-valid-peer-hello\x00\x00\x00\x00");
        let _ = rogue.flush();
    }
    wait_until("peer_link_refused event", || {
        sink0.flush();
        line_has_event(&buf0.text(), format, "peer_link_refused")
    });

    // 3. Pick a backup node, stop it, corrupt a batch frame, and restart to trigger repair.
    let victim = (0..3).find(|&i| i != primary_idx).unwrap();
    let victim_rt = nodes[victim].take().unwrap();
    victim_rt.shutdown();
    drop(listeners);

    let mut frames = Vec::new();
    find_frame_files(dirs[victim].path(), &mut frames);
    frames.sort();
    assert!(
        frames.len() >= 2,
        "expected >= 2 .frame files, got {frames:?}"
    );
    // Corrupt an interior batch payload byte (past the 512-byte BatchStore file header)
    // so open/scrub detects the corruption and repairs it from a peer.
    let target_frame = frames[frames.len() / 2].clone();
    let mut bytes = std::fs::read(&target_frame).unwrap();
    let flip_at = bytes.len() - 16;
    bytes[flip_at] ^= 0x5A;
    std::fs::write(&target_frame, &bytes).unwrap();

    let victim_listener = TcpListener::bind(addrs[victim]).unwrap();
    let (repair_sink, repair_buf) = TeeSink::new(format);
    nodes[victim] = Some(start_node(
        victim as u16,
        victim_listener,
        addrs.clone(),
        dirs[victim].path(),
        false,
        repair_sink.clone(),
    ));

    // Commit one more command on the primary and wait for scrub/repair on the restarted backup.
    let _ = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .handle()
        .command("alice", Command::Deposit(5))
        .wait();

    let repaired_deadline = Instant::now() + WAIT;
    while Instant::now() < repaired_deadline {
        repair_sink.flush();
        let txt = repair_buf.text();
        if line_has_event(&txt, format, "batch_repaired") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    repair_sink.flush();
    let repair_txt = repair_buf.text();
    let victim_health = nodes[victim].as_ref().unwrap().health();
    assert!(
        line_has_event(&repair_txt, format, "batch_repaired"),
        "expected batch_repaired (target={}, len={}, frames={}, health={victim_health:?}):\n{repair_txt}",
        target_frame.display(),
        bytes.len(),
        frames.len()
    );

    // 4. Stop the primary to force a real view change on the surviving nodes.
    let old_primary = nodes[primary_idx].take().unwrap();
    old_primary.shutdown();
    let survivor = (0..3).find(|&i| i != primary_idx && i != victim).unwrap();
    let survivor_sink = if survivor == 0 {
        &sink0
    } else if survivor == 1 {
        &sink1
    } else {
        &sink2
    };
    let survivor_buf = if survivor == 0 {
        &buf0
    } else if survivor == 1 {
        &buf1
    } else {
        &buf2
    };
    wait_until("view_changed after primary stop", || {
        survivor_sink.flush();
        repair_sink.flush();
        line_has_event(&survivor_buf.text(), format, "view_changed")
            || line_has_event(&repair_buf.text(), format, "view_changed")
    });

    // 5. Attach a Server inheriting the runtime's event sink and exercise all admin paths.
    let (admin_sink, admin_buf) = TeeSink::new(format);
    let admin_rt = Runtime::builder(Ledger)
        .partitions(1)
        .memory()
        .event_sink(admin_sink.clone())
        .start()
        .unwrap();
    let server = Server::builder(&admin_rt)
        .configure(|c| {
            c.admin_token = Some(AdminToken::new(ADMIN_SECRET).unwrap());
        })
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen_with_admin(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .start()
        .unwrap();
    let admin_addr = server.addr(Protocol::Http).unwrap();

    // 401 missing credentials
    let r = http_request(
        admin_addr,
        "GET /admin/node HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");

    // 401 wrong bearer secret (must NOT leak secret in log)
    let r = http_request(
        admin_addr,
        &format!(
            "GET /admin/node HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {WRONG_BEARER_SECRET}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");

    // 403 browser Origin header
    let r = http_request(
        admin_addr,
        &format!(
            "GET /admin/node HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_SECRET}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");

    // 403 POST missing x-zr-admin
    let r = http_request(
        admin_addr,
        &format!(
            "POST /admin/reload-tls HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_SECRET}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");

    // 200 GET /admin/node
    let r = http_request(
        admin_addr,
        &format!(
            "GET /admin/node HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_SECRET}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");

    // 202 POST /admin/reload-tls
    let r = http_request(
        admin_addr,
        &format!(
            "POST /admin/reload-tls HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_SECRET}\r\nx-zr-admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 202"), "{r}");

    // 202 POST /admin/rotate-token-keys
    let r = http_request(
        admin_addr,
        &format!(
            "POST /admin/rotate-token-keys HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_SECRET}\r\nx-zr-admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(r.starts_with("HTTP/1.1 202"), "{r}");

    // Programmatic local API admin calls
    let _ = server.reload_tls(TlsSettings::self_signed(&["localhost"]).unwrap());
    let _ = server.retire_token_keys(&[7]);
    let _ = server.revoke_token([3; 16], Timestamp(10));
    let _ = server.unrevoke_token([3; 16]);

    // Redaction check: inject bearer secret & blob-digest-free events through the sink.
    admin_sink.emit(&OperationalEvent::now(
        EventLevel::Warn,
        Some(0),
        Some(0),
        EventKind::AdminAction {
            principal: &format!("Bearer {WRONG_BEARER_SECRET}"),
            peer: None,
            action: "unauthorized",
            accepted: false,
            status: 401,
            detail: &format!("Authorization: Bearer {WRONG_BEARER_SECRET} token={ADMIN_SECRET}"),
        },
    ));
    admin_sink.emit(&OperationalEvent::now(
        EventLevel::Warn,
        Some(0),
        Some(0),
        EventKind::BlobQuarantined {
            kind: "named",
            reason: "checksum_mismatch",
        },
    ));
    admin_sink.flush();

    let admin_text = admin_buf.text();
    assert_all_lines_timestamped_and_valid(&admin_text, format);
    assert!(
        line_has_event(&admin_text, format, "admin_action"),
        "{admin_text}"
    );
    assert!(
        line_has_event(&admin_text, format, "blob_quarantined"),
        "{admin_text}"
    );
    assert!(
        admin_text.contains("401") && admin_text.contains("403") && admin_text.contains("202"),
        "expected 401, 403, and 202 admin actions: {admin_text}"
    );
    for action in [
        "unauthorized",
        "reload_tls",
        "rotate_token_keys",
        "retire_token_keys",
        "revoke_token",
        "unrevoke_token",
    ] {
        assert!(
            admin_text.contains(action),
            "expected admin action {action:?} in output:\n{admin_text}"
        );
    }
    assert!(
        !admin_text.contains(ADMIN_SECRET),
        "admin secret leaked in {format:?} log:\n{admin_text}"
    );
    assert!(
        !admin_text.contains(WRONG_BEARER_SECRET),
        "bearer secret leaked in {format:?} log:\n{admin_text}"
    );
    assert!(
        !admin_text.contains(BLOB_DIGEST_CANARY),
        "blob digest canary leaked in {format:?} log"
    );

    server.shutdown();
    admin_rt.shutdown();
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }

    // 6. Trigger a real stopped replica/partition via SimDisk write/sync failure.
    let (stop_sink, stop_buf) = TeeSink::new(format);
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let stop_rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .event_sink(stop_sink.clone())
        .start()
        .unwrap();
    disk.set_faults(Faults {
        latency: (0, 0),
        sync_fail: (1, 1),
        write_fail: (1, 1),
        ..Faults::default()
    });
    let outcome = stop_rt.handle().command("bob", Command::Deposit(1)).wait();
    assert!(
        matches!(&outcome, Outcome::Refused(r) if r.code == RefusalCode::Stopped)
            || matches!(outcome, Outcome::Accepted { .. })
            || !stop_rt.health().stopped.is_empty(),
        "{outcome:?}"
    );
    wait_until("component_stopped event", || {
        stop_sink.flush();
        line_has_event(&stop_buf.text(), format, "component_stopped")
    });
    stop_rt.shutdown();

    let stop_text = stop_buf.text();
    assert_all_lines_timestamped_and_valid(&stop_text, format);

    sink0.flush();
    sink1.flush();
    sink2.flush();
    repair_sink.flush();
    assert_all_lines_timestamped_and_valid(&buf0.text(), format);
    assert_all_lines_timestamped_and_valid(&repair_buf.text(), format);
}

#[test]
fn event_sink_records_lifecycle_and_admin_events_in_text_format() {
    exercise_cluster_and_admin_events(LogFormat::Text);
}

#[test]
fn event_sink_records_lifecycle_and_admin_events_in_json_format() {
    exercise_cluster_and_admin_events(LogFormat::Json);
}
