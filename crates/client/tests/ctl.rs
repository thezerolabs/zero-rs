//! The `zr-ctl` binary against a scripted HTTP server on a local socket.
//!
//! Each test starts a thread that takes one connection, reads the request's
//! head and answers with the bytes the test gives it. Against a live
//! server, `zr-ctl` is tested in the server's own tests.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");

/// How long the scripted server waits for `zr-ctl` before it gives the
/// test up.
const PATIENCE: Duration = Duration::from_secs(20);

/// Takes one connection on a socket of its own, reads the request's head,
/// answers with `answer` and closes. The thread returns the head.
fn answer_once(answer: impl Into<Vec<u8>>) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let answer = answer.into();
    let thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let head = read_head(&mut stream);
        stream.write_all(&answer).unwrap();
        head
    });
    (addr, thread)
}

fn read_head(stream: &mut TcpStream) -> String {
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

fn zr_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// An answer with a body of known length.
fn answer(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

const METRICS: &str = "# HELP zr_partition_queued Requests waiting.\n\
    # TYPE zr_partition_queued gauge\n\
    zr_partition_queued{partition=\"0\"} 8\n\
    zr_partition_queued{partition=\"1\"} 0\n\
    # TYPE zr_partition_queue_refused_total counter\n\
    zr_partition_queue_refused_total{partition=\"0\"} 5\n\
    zr_partition_queue_refused_total{partition=\"1\"} 0\n\
    zr_edge_open{edge=\"0\",protocol=\"h1\"} 1\n\
    zr_edge_open{edge=\"0\",protocol=\"zr1\"} 2\n\
    zr_gateway_routed_total{edge=\"0\"} 7\n\
    zr_memory_held_bytes 512\n";

/// [`METRICS`] in two chunks, as a server that does not know the length
/// ahead sends it.
fn chunked_metrics() -> String {
    let (first, second) = METRICS.split_at(100);
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\n\
         transfer-encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
        first.len(),
        second.len()
    )
}

#[test]
fn health_says_ok_and_exits_zero_while_every_partition_serves() {
    let body = r#"{"status":"ok","partitions":4,"stopped":[],"followers":[]}"#;
    let (addr, server) = answer_once(answer("200 OK", "application/json", body));
    let output = zr_ctl(&["--addr", &addr, "health"]);
    let head = server.join().unwrap();
    assert!(head.starts_with("GET /healthz HTTP/1.1\r\n"), "{head}");
    assert!(head.contains(&format!("\r\nhost: {addr}\r\n")), "{head}");
    assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(text(&output.stdout), "ok: 4 partitions\n");
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn health_names_what_has_stopped_and_what_is_failing_and_exits_one() {
    let body = r#"{"status":"stopped","partitions":4,"stopped":[{"partition":2,"reason":"the log said \"no\"\nand stopped"}],"followers":[{"partition":1,"follower":"views","error":"disk full"}]}"#;
    let (addr, server) = answer_once(answer("503 Service Unavailable", "application/json", body));
    let output = zr_ctl(&["--addr", &format!("http://{addr}/"), "health"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "stopped: 4 partitions\n\
         \x20 partition 2 has stopped: the log said \"no\" and stopped\n\
         \x20 partition 1, follower views is failing: disk full\n"
    );
}

/// A report as a server sends it once a shutdown has left threads running:
/// a partition held in its write, which is stalled, a follower thread and a
/// blob worker. The worker is given by number only.
#[test]
fn health_names_the_stalled_partitions_and_the_threads_left_at_shutdown() {
    let body = r#"{"status":"stopped","partitions":2,"stopped":[{"partition":1,"reason":"left running at shutdown: its thread had not ended"}],"stalled":[{"partition":1,"waited_ms":2345}],"left_running":3,"followers":[{"partition":0,"follower":"follower thread","error":"left running at shutdown"}],"missing_blobs":0,"sweep_error":null,"blob_workers":[0,2],"scrub":{"log":[],"blobs":0},"edges":1,"udp":[],"dead_edges":[]}"#;
    let (addr, server) = answer_once(answer("503 Service Unavailable", "application/json", body));
    let output = zr_ctl(&["--addr", &addr, "health"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "stopped: 2 partitions\n\
         \x20 partition 1 has stopped: left running at shutdown: its thread had not ended\n\
         \x20 partition 1 is stalled: its write has waited 2345 ms\n\
         \x20 partition 0, follower follower thread is failing: left running at shutdown\n\
         \x20 blob worker 0 is out of service\n\
         \x20 blob worker 2 is out of service\n\
         \x20 3 threads left running at shutdown still hold the storage\n"
    );
}

/// The watch of stalls, once a shutdown has left it running, is told on a
/// line of its own: while it is not running, no stall is listed.
#[test]
fn health_says_why_the_watch_of_stalls_is_not_running() {
    let body = r#"{"status":"degraded","partitions":1,"stopped":[],"stalled":[],"left_running":1,"followers":[],"missing_blobs":0,"sweep_error":null,"watch_error":"left running at shutdown: it had not ended","blob_workers":[],"scrub":{"log":[],"blobs":0},"edges":1,"udp":[],"dead_edges":[]}"#;
    let (addr, server) = answer_once(answer("200 OK", "application/json", body));
    let output = zr_ctl(&["--addr", &addr, "health"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "degraded: 1 partition\n\
         \x20 the watch of stalls is not running: left running at shutdown: it had not ended\n\
         \x20 1 thread left running at shutdown still holds the storage\n"
    );
}

/// A storage allowed where its locks may not keep out another machine is
/// told on a line of its own, and the server is well all the same.
#[test]
fn health_names_a_storage_allowed_where_its_lock_may_not_keep_out_another_machine() {
    let body = r#"{"status":"ok","partitions":1,"stopped":[],"stalled":[],"left_running":0,"followers":[],"missing_blobs":0,"sweep_error":null,"watch_error":null,"blob_workers":[],"scrub":{"log":[],"blobs":0},"storage_not_local":"fuse","edges":1,"udp":[],"dead_edges":[]}"#;
    let (addr, server) = answer_once(answer("200 OK", "application/json", body));
    let output = zr_ctl(&["--addr", &addr, "health"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "ok: 1 partition\n\
         \x20 the storage is on fuse, whose locks may not keep out a runtime on another machine\n"
    );
}

#[test]
fn health_with_json_writes_the_report_as_it_came() {
    let body = r#"{"status":"degraded","partitions":1,"stopped":[],"followers":[{"partition":0,"follower":"f","error":"e"}]}"#;
    let (addr, server) = answer_once(answer("200 OK", "application/json", body));
    let output = zr_ctl(&["--json", "--addr", &addr, "health"]);
    server.join().unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "a failing follower is not well: {output:?}"
    );
    assert_eq!(text(&output.stdout), format!("{body}\n"));
}

#[test]
fn stats_shows_the_counters_by_partition_and_by_edge() {
    let (addr, server) = answer_once(chunked_metrics());
    let output = zr_ctl(&["--addr", &addr, "stats"]);
    let head = server.join().unwrap();
    assert!(head.starts_with("GET /metrics HTTP/1.1\r\n"), "{head}");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "partition 0\n\
         \x20 queued             8\n\
         \x20 queue_refused      5\n\
         partition 1\n\
         \x20 queued             0\n\
         \x20 queue_refused      0\n\
         edge 0\n\
         \x20 open               h1 1  zr1 2\n\
         \x20 gateway_routed     7\n\
         server\n\
         \x20 memory_held_bytes  512\n"
    );

    let (addr, server) = answer_once(chunked_metrics());
    let output = zr_ctl(&["--addr", &addr, "--json", "stats"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        "{\"partitions\":[{\"partition\":0,\"queued\":8,\"queue_refused\":5},\
         {\"partition\":1,\"queued\":0,\"queue_refused\":0}],\
         \"edges\":[{\"edge\":0,\"open\":{\"h1\":1,\"zr1\":2},\"gateway_routed\":7}],\
         \"server\":{\"memory_held_bytes\":512}}\n"
    );
}

#[test]
fn stats_shows_latency_quantiles_and_max() {
    const BODY: &str = "\
# TYPE zr_partition_command_latency_samples_total counter
zr_partition_command_latency_samples_total{partition=\"0\"} 10
# TYPE zr_partition_command_latency_nanoseconds gauge
zr_partition_command_latency_nanoseconds{partition=\"0\",quantile=\"0.5\"} 1200
zr_partition_command_latency_nanoseconds{partition=\"0\",quantile=\"0.99\"} 4500
zr_partition_command_latency_nanoseconds{partition=\"0\",quantile=\"0.999\"} 8900
# TYPE zr_partition_command_latency_max_nanoseconds gauge
zr_partition_command_latency_max_nanoseconds{partition=\"0\"} 9100
# TYPE zr_command_latency_samples_total counter
zr_command_latency_samples_total 10
# TYPE zr_command_latency_nanoseconds gauge
zr_command_latency_nanoseconds{quantile=\"0.5\"} 1200
zr_command_latency_nanoseconds{quantile=\"0.99\"} 4500
zr_command_latency_nanoseconds{quantile=\"0.999\"} 8900
# TYPE zr_command_latency_max_nanoseconds gauge
zr_command_latency_max_nanoseconds 9100
# TYPE zr_edge_request_latency_samples_total counter
zr_edge_request_latency_samples_total{edge=\"0\"} 12
# TYPE zr_edge_request_latency_nanoseconds gauge
zr_edge_request_latency_nanoseconds{edge=\"0\",quantile=\"0.5\"} 2200
zr_edge_request_latency_nanoseconds{edge=\"0\",quantile=\"0.99\"} 6500
zr_edge_request_latency_nanoseconds{edge=\"0\",quantile=\"0.999\"} 11000
# TYPE zr_edge_request_latency_max_nanoseconds gauge
zr_edge_request_latency_max_nanoseconds{edge=\"0\"} 12500
# TYPE zr_request_latency_samples_total counter
zr_request_latency_samples_total 12
# TYPE zr_request_latency_nanoseconds gauge
zr_request_latency_nanoseconds{quantile=\"0.5\"} 2200
zr_request_latency_nanoseconds{quantile=\"0.99\"} 6500
zr_request_latency_nanoseconds{quantile=\"0.999\"} 11000
# TYPE zr_request_latency_max_nanoseconds gauge
zr_request_latency_max_nanoseconds 12500
";
    let (addr, server) = answer_once(answer("200 OK", "text/plain; version=0.0.4", BODY));
    let output = zr_ctl(&["--addr", &addr, "stats"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let out = text(&output.stdout);
    assert!(
        out.contains("command_latency_nanoseconds      0.5 1200  0.99 4500  0.999 8900"),
        "{out}"
    );
    assert!(
        out.contains("command_latency_max_nanoseconds  9100"),
        "{out}"
    );
    assert!(
        out.contains("request_latency_nanoseconds      0.5 2200  0.99 6500  0.999 11000"),
        "{out}"
    );
    assert!(
        out.contains("request_latency_max_nanoseconds  12500"),
        "{out}"
    );

    let (addr, server) = answer_once(answer("200 OK", "text/plain; version=0.0.4", BODY));
    let output = zr_ctl(&["--addr", &addr, "--json", "stats"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json = text(&output.stdout);
    assert!(
        json.contains(
            "\"command_latency_nanoseconds\":{\"0.5\":1200,\"0.99\":4500,\"0.999\":8900}"
        ),
        "{json}"
    );
    assert!(
        json.contains(
            "\"request_latency_nanoseconds\":{\"0.5\":2200,\"0.99\":6500,\"0.999\":11000}"
        ),
        "{json}"
    );
    assert!(
        json.contains("\"command_latency_max_nanoseconds\":9100"),
        "{json}"
    );
    assert!(
        json.contains("\"request_latency_max_nanoseconds\":12500"),
        "{json}"
    );
}

#[test]
fn stats_says_where_the_counters_are_not_served_and_exits_three() {
    let body = r#"{"error":"notfound","detail":"no such resource"}"#;
    let (addr, server) = answer_once(answer("404 Not Found", "application/json", body));
    let output = zr_ctl(&["--addr", &addr, "stats"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(text(&output.stdout), "");
    assert!(
        text(&output.stderr).contains("metrics_listeners"),
        "{output:?}"
    );
}

#[test]
fn an_answer_that_is_not_http_is_turned_down() {
    let (addr, server) = answer_once("SSH-2.0-OpenSSH_9.9\r\n\r\n");
    let output = zr_ctl(&["--addr", &addr, "health"]);
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(
        text(&output.stderr).contains("not an HTTP/1 answer"),
        "{output:?}"
    );
}

#[test]
fn a_server_that_does_not_answer_in_time_is_given_up() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (done, wait) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_head(&mut stream);
        // Say nothing, and hold the connection open until the test is over.
        let _ = wait.recv_timeout(PATIENCE);
    });
    let started = Instant::now();
    let output = zr_ctl(&["--addr", &addr, "--timeout", "0.2", "health"]);
    let took = started.elapsed();
    let _ = done.send(());
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(
        text(&output.stderr).contains("did not answer"),
        "{output:?}"
    );
    // The bound is loose: it only catches waiting for the server for good.
    assert!(took < PATIENCE / 2, "{took:?}");
}

#[test]
fn a_command_line_it_does_not_understand_is_refused_with_the_usage() {
    for args in [
        &["status"][..],
        &[],
        &["--addr", "https://localhost:8443", "health"],
        &["--timeout", "never", "stats"],
    ] {
        let output = zr_ctl(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            text(&output.stderr).contains("usage: zr-ctl"),
            "{args:?}: {output:?}"
        );
        assert_eq!(text(&output.stdout), "", "{args:?}");
    }
    let output = zr_ctl(&["--help"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output.stdout).contains("usage: zr-ctl"));
}

#[test]
fn token_admin_subcommands_validate_arguments_before_connecting() {
    let valid_hex = "0123456789abcdef0123456789abcdef";
    for args in [
        &["rotate-token-keys", "extra"][..],
        &["retire-token-keys"][..],
        &["retire-token-keys", "notanumber"][..],
        &["retire-token-keys", "4294967296"][..],
        &["revoke-token"][..],
        &["revoke-token", valid_hex][..],
        &["revoke-token", "short", "--until-ns", "10"][..],
        &[
            "revoke-token",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "--until-ns",
            "10",
        ][..],
        &["revoke-token", valid_hex, "--until-ns", "notanumber"][..],
        &["unrevoke-token"][..],
        &["unrevoke-token", "0x0123456789abcdef0123456789abcdef"][..],
        &["unrevoke-token", valid_hex, "--until-ns", "10"][..],
        &["health", "--until-ns", "10"][..],
        &["--client-crls", "/tmp/c.pem", "rotate-token-keys"][..],
    ] {
        let output = zr_ctl(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            text(&output.stderr).contains("usage: zr-ctl"),
            "{args:?}: {output:?}"
        );
    }
}

#[test]
fn token_admin_subcommands_send_expected_requests_and_exit_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        // 1. POST /admin/revoke-token -> 202 {"job":7}
        let (mut s1, _) = listener.accept().unwrap();
        let h1 = read_head(&mut s1);
        let len: usize = h1
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().unwrap())
            })
            .unwrap();
        let mut body = vec![0u8; len];
        s1.read_exact(&mut body).unwrap();
        s1.write_all(answer("202 Accepted", "application/json", r#"{"job":7}"#).as_bytes())
            .unwrap();
        // 2. GET /admin/revoke-token?id=7 -> pending
        let (mut s2, _) = listener.accept().unwrap();
        let h2 = read_head(&mut s2);
        s2.write_all(
            answer(
                "200 OK",
                "application/json",
                r#"{"job":7,"asked":7,"begun":7,"done":6,"result":"pending","detail":""}"#,
            )
            .as_bytes(),
        )
        .unwrap();
        // 3. GET /admin/revoke-token?id=7 -> applied
        let (mut s3, _) = listener.accept().unwrap();
        let h3 = read_head(&mut s3);
        s3.write_all(
            answer(
                "200 OK",
                "application/json",
                r#"{"job":7,"asked":7,"begun":7,"done":7,"result":"applied","edges":2,"checks":2,"dead":0,"detail":""}"#,
            )
            .as_bytes(),
        )
        .unwrap();
        (h1, String::from_utf8(body).unwrap(), h2, h3)
    });

    let tok_path = std::env::temp_dir().join(format!("zr-ctl-test-tok-{}.txt", std::process::id()));
    std::fs::write(&tok_path, "test-operator-token-0123456789\n").unwrap();
    let tok_str = tok_path.to_str().unwrap();
    let output = zr_ctl(&[
        "--addr",
        &addr,
        "--token-file",
        tok_str,
        "revoke-token",
        "0123456789ABCDEF0123456789abcdef",
        "--until-ns",
        "123456789",
    ]);
    let _ = std::fs::remove_file(&tok_path);
    let (h1, b1, h2, h3) = server.join().unwrap();
    assert!(
        h1.starts_with("POST /admin/revoke-token HTTP/1.1\r\n"),
        "{h1}"
    );
    assert!(
        h1.to_ascii_lowercase().contains("x-zr-admin: 1\r\n"),
        "{h1}"
    );
    assert!(
        h1.contains("authorization: Bearer test-operator-token-0123456789\r\n"),
        "{h1}"
    );
    assert!(
        h1.to_ascii_lowercase()
            .contains("content-type: application/json\r\n"),
        "{h1}"
    );
    assert_eq!(
        b1,
        r#"{"id":"0123456789abcdef0123456789abcdef","until_ns":123456789}"#
    );
    assert!(
        h2.starts_with("GET /admin/revoke-token?id=7 HTTP/1.1\r\n"),
        "{h2}"
    );
    assert!(
        h3.starts_with("GET /admin/revoke-token?id=7 HTTP/1.1\r\n"),
        "{h3}"
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output.stdout).contains("job 7"), "{output:?}");
}
