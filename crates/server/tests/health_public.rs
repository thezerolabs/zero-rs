//! Tests for `ServerConfig::health_listeners`, `ServerBuilder::listen_with_health`,
//! and public-listener redaction on `GET /healthz`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use zero_rs_server::{AdminToken, Protocol, Server, ServerError};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, Publish, QueryCtx,
    SnapshotCtx, Timer, TimerPlan,
};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Query, Rejection, State};

const SECRET_MARKER: &str = "zr-panic-secret-marker-395";
const ADMIN_TOKEN: &str = "a-token-for-health-public-tests-0123456789";

/// Wraps `Ledger` and panics with `SECRET_MARKER` on `Command::Memo`.
#[derive(Clone, Copy, Debug, Default)]
struct PanicLedger;

impl App for PanicLedger {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = Balance;
    type Answer = Answer;
    type Rejection = Rejection;
    type State = State;

    fn init(&self, partition: PartitionId) -> State {
        Ledger.init(partition)
    }

    fn decide(
        &self,
        state: &State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<Balance, Rejection> {
        if matches!(command, Command::Memo(_)) {
            panic!("{SECRET_MARKER}");
        }
        Ledger.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        Ledger.apply(state, fact, ctx);
    }

    fn apply_timers(&self, fact: &Fact, key: &[u8], timers: &mut TimerPlan) {
        Ledger.apply_timers(fact, key, timers);
    }

    fn query(&self, state: &State, query: &Query, ctx: &QueryCtx<'_>) -> Answer {
        Ledger.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &Fact, out: &mut Publish<'_>) {
        Ledger.publish(key, fact, out);
    }

    fn on_timer(&self, state: &State, timer: &Timer) -> Option<Command> {
        Ledger.on_timer(state, timer)
    }

    fn encode_fact(&self, fact: &Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        Ledger.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Balance, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_reply(reply, ctx, out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Balance>, CodecError> {
        Ledger.decode_reply(bytes, ctx)
    }

    fn snapshot(&self, state: &State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        Ledger.snapshot(state, ctx, out)
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<State, CodecError> {
        Ledger.restore(bytes, ctx)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Command, CodecError> {
        Ledger.decode_command(name, payload)
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Query, CodecError> {
        Ledger.decode_query(name, payload)
    }

    fn encode_answer(&self, answer: &Answer, out: &mut Vec<u8>) {
        Ledger.encode_answer(answer, out);
    }

    fn encode_rejection(&self, rejection: &Rejection, out: &mut Vec<u8>) {
        Ledger.encode_rejection(rejection, out);
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn http_request(addr: SocketAddr, method: &str, target: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    stream.flush().unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_stopped(runtime: &Runtime<PanicLedger>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime.health().stopped.is_empty() {
        assert!(Instant::now() < deadline, "timed out waiting for panic");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn public_healthz_redacts_panic_text_while_private_listeners_and_apis_keep_it() {
    let runtime = Runtime::builder(PanicLedger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen_with_metrics(Protocol::Http, local())
        .listen_with_admin(Protocol::Http, local())
        .admin_token(AdminToken::new(ADMIN_TOKEN).unwrap())
        .start()
        .unwrap();

    let public_addr = server.addrs()[0].1;
    let metrics_addr = server.addrs()[1].1;
    let admin_addr = server.addrs()[2].1;

    // Trigger an application panic on partition 0.
    let _ = http_request(public_addr, "POST", "/c/memo?key=boom", "trigger");
    wait_stopped(&runtime);

    // Public listener returns 503 with redacted stopped entry.
    let (pub_status, pub_body) = http_request(public_addr, "GET", "/healthz", "");
    assert_eq!(pub_status, 503, "{pub_body}");
    assert!(
        pub_body.contains("\"stopped\":[{\"partition\":0}]"),
        "{pub_body}"
    );
    assert!(
        !pub_body.contains(SECRET_MARKER),
        "public /healthz leaked panic text: {pub_body}"
    );

    // Metrics and admin listeners return full detail with the panic marker.
    for (label, addr) in [("metrics", metrics_addr), ("admin", admin_addr)] {
        let (status, body) = http_request(addr, "GET", "/healthz", "");
        assert_eq!(status, 503, "{label}: {body}");
        assert!(
            body.contains(SECRET_MARKER),
            "{label} /healthz missing panic text: {body}"
        );
    }

    // In-process runtime health keeps the panic text.
    let rt_health = runtime.health();
    assert!(
        rt_health
            .stopped
            .iter()
            .any(|(p, reason)| *p == 0 && reason.contains(SECRET_MARKER)),
        "{rt_health:?}"
    );
    let _ = server.health();

    server.shutdown();

    // A dedicated listen_with_health listener keeps full detail while other listeners return 404.
    let server2 = Server::builder(&runtime)
        .listen_with_health(Protocol::Http, local())
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let health_addr = server2.addrs()[0].1;
    let other_addr = server2.addrs()[1].1;
    let (status, body) = http_request(health_addr, "GET", "/healthz", "");
    assert_eq!(status, 503, "{body}");
    assert!(body.contains(SECRET_MARKER), "{body}");
    let (other_status, _) = http_request(other_addr, "GET", "/healthz", "");
    assert_eq!(other_status, 404);

    server2.shutdown();
    runtime.shutdown();
}

#[test]
fn health_listeners_opt_out_and_selective_mounting_return_404_elsewhere() {
    let runtime = Runtime::builder(PanicLedger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();

    // Empty health_listeners disables /healthz everywhere.
    let disabled = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen_with_metrics(Protocol::Http, local())
        .health_listeners([])
        .start()
        .unwrap();
    for (_, addr) in disabled.addrs() {
        let (status, _) = http_request(*addr, "GET", "/healthz", "");
        assert_eq!(status, 404, "expected 404 on {addr}");
    }
    disabled.shutdown();

    // Selective health_listeners mounts /healthz only on the named listener.
    let selective = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Http, local())
        .health_listeners([1])
        .start()
        .unwrap();
    assert_eq!(
        http_request(selective.addrs()[0].1, "GET", "/healthz", "").0,
        404
    );
    assert_eq!(
        http_request(selective.addrs()[1].1, "GET", "/healthz", "").0,
        200
    );
    selective.shutdown();

    runtime.shutdown();
}

#[test]
fn invalid_health_listeners_fail_to_start() {
    let runtime = Runtime::builder(PanicLedger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();

    // Out-of-range index.
    let err = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .health_listeners([2])
        .start()
        .err()
        .expect("out-of-range health_listeners must fail");
    assert!(matches!(err, ServerError::Config(_)), "{err:?}");

    // Non-HTTP listener protocol.
    let err = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .health_listeners([0])
        .start()
        .err()
        .expect("non-HTTP health_listeners must fail");
    assert!(matches!(err, ServerError::Config(_)), "{err:?}");

    // Duplicate listener index.
    let err = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .health_listeners([0, 0])
        .start()
        .err()
        .expect("duplicate health_listeners must fail");
    assert!(matches!(err, ServerError::Config(_)), "{err:?}");

    runtime.shutdown();
}
