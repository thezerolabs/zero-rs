//! JMAP's event source on a running server that asks the application for
//! each caller's accounts: a change to one account is pushed to the event
//! sources of the callers who can see it and wakes no other, as the engine
//! counts its pushes.
//!
//! The check here takes the bearer token as the principal. The application
//! answers the session query with the one account the principal sees:
//! `ada` sees `A`, `bob` sees `B`, and `u<n>` sees `a<n % 100>`. It records
//! each change under the topic of its account and publishes it there as a
//! StateChange object.

use std::convert::Infallible;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zero_rs_server::{Protocol, Server};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_jmap::{EVENT_SOURCE_PATH, JmapBinding, JmapConfig, SESSION_QUERY};
use zr_runtime::Runtime;

/// The settings of the server: the defaults, with each caller's accounts
/// asked of the application.
fn config() -> JmapConfig {
    JmapConfig {
        session_per_caller: true,
        ..JmapConfig::default()
    }
}

/// The one account `principal` can see.
fn account_of(principal: &str) -> String {
    match principal {
        "ada" => "A".to_string(),
        "bob" => "B".to_string(),
        _ => {
            let n: u64 = principal
                .strip_prefix('u')
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            format!("a{}", n % 100)
        }
    }
}

/// Takes the credential as the principal.
struct Bearer;

impl Check for Bearer {
    fn name(&self) -> &'static str {
        "bearer"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        message.principal = message.credential.clone();
        Verdict::Pass
    }
}

/// A change: the new state of one type of one account.
#[derive(Clone, Debug)]
struct Change {
    account: String,
    kind: String,
    state: String,
}

/// Records each change it is sent and publishes it as a StateChange, and
/// answers the session query with the caller's account.
struct Changes;

impl App for Changes {
    type Command = Change;
    type Query = ();
    type Fact = Change;
    type Reply = ();
    type Answer = String;
    type Rejection = Infallible;
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        change: &Change,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Change>,
    ) -> Result<(), Infallible> {
        facts.push(change.clone());
        Ok(())
    }

    fn apply(&self, _state: &mut (), _change: &Change, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), ctx: &QueryCtx<'_>) -> String {
        let principal = String::from_utf8_lossy(ctx.principal);
        let account = account_of(&principal);
        json!({
            "accounts": { account: { "name": &*principal } },
            "username": &*principal,
        })
        .to_string()
    }

    fn publish(&self, key: &[u8], change: &Change, out: &mut zr_core::Publish<'_>) {
        let body = json!({
            "@type": "StateChange",
            "changed": { &change.account: { &change.kind: &change.state } },
        });
        out.push(key, body.to_string().as_bytes());
    }

    fn encode_fact(&self, change: &Change, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let fact = json!([change.account, change.kind, change.state]);
        out.extend_from_slice(fact.to_string().as_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Change>, CodecError> {
        let (account, kind, state): (String, String, String) =
            serde_json::from_slice(bytes).map_err(|e| CodecError::new(e.to_string()))?;
        Ok(DecodeOutcome::Value(Change {
            account,
            kind,
            state,
        }))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Change, CodecError> {
        if name != "changed" {
            return Err(CodecError::unsupported());
        }
        let arguments: Value =
            serde_json::from_slice(payload).map_err(|e| CodecError::new(e.to_string()))?;
        let field = |name: &str| {
            arguments[name]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| CodecError::new(format!("{name} is not a string")))
        };
        Ok(Change {
            account: field("account")?,
            kind: field("type")?,
            state: field("state")?,
        })
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        if name == SESSION_QUERY {
            Ok(())
        } else {
            Err(CodecError::unsupported())
        }
    }

    fn encode_client_reply(&self, _reply: &(), out: &mut Vec<u8>) {
        out.extend_from_slice(b"{}");
    }

    fn encode_answer(&self, answer: &String, out: &mut Vec<u8>) {
        out.extend_from_slice(answer.as_bytes());
    }

    fn encode_rejection(&self, rejection: &Infallible, _out: &mut Vec<u8>) {
        match *rejection {}
    }
}

fn start() -> (Runtime<Changes>, Server, SocketAddr) {
    let runtime = Runtime::builder(Changes)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .configure(|c| c.max_connections = 2_048)
        .binding(Arc::new(JmapBinding::new(config())))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Bearer)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr)
}

/// The items the engine has queued for subscribers so far, on every
/// partition: one for each subscriber each change is pushed to.
fn pushes(runtime: &Runtime<Changes>) -> u64 {
    let handle = runtime.handle();
    (0..handle.partitions())
        .map(|p| {
            handle
                .stats_snapshot(p)
                .expect("the partition")
                .engine
                .pushes
        })
        .sum()
}

/// The pushes counted once at least `least` more than `from` have been and
/// a while has passed with no more: what a change came to.
fn pushes_settled(runtime: &Runtime<Changes>, from: u64, least: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(20);
    while pushes(runtime) < from + least {
        assert!(
            Instant::now() < deadline,
            "pushes stayed at {}",
            pushes(runtime) - from
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut seen = pushes(runtime);
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let now = pushes(runtime);
        if now == seen {
            return now - from;
        }
        seen = now;
    }
}

/// Records a change on a fresh connection, through the plain binding's
/// command route, under the key of its account's topic.
fn change(addr: SocketAddr, account: &str, kind: &str, state: &str) {
    let body = json!({ "account": account, "type": kind, "state": state }).to_string();
    let topic = config().account_topic(account);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "POST /c/changed?key={topic} HTTP/1.1\r\nhost: test\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 200"), "{line}");
}

/// Sends the request for an event source with `token`, without waiting.
fn ask(addr: SocketAddr, token: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let request = format!(
        "GET {EVENT_SOURCE_PATH}?types=*&closeafter=no&ping=0 HTTP/1.1\r\nhost: test\r\n\
         authorization: Bearer {token}\r\naccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream
}

/// An event source held open: what has been read of it so far.
struct Source {
    reader: BufReader<TcpStream>,
    /// What has been read and not yet taken as an event.
    text: String,
}

impl Source {
    /// Reads the head of the response to the request on `stream`, which
    /// comes once the subscriptions are in place.
    fn begun(stream: TcpStream) -> Source {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim_end().is_empty() {
                break;
            }
        }
        Source {
            reader,
            text: String::new(),
        }
    }

    fn open(addr: SocketAddr, token: &str) -> Source {
        Source::begun(ask(addr, token))
    }

    /// Reads until a whole event has come, and returns its name and data.
    fn next(&mut self) -> (String, String) {
        loop {
            if let Some(event) = self.take() {
                return event;
            }
            let mut buf = [0; 4096];
            let n = self.reader.read(&mut buf).expect("an event in time");
            assert!(n > 0, "the stream ended before an event: {:?}", self.text);
            self.text.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
    }

    /// Takes the first event out of what has been read, if one is whole,
    /// with the chunk of the body it came in: each event comes in a chunk of
    /// its own.
    fn take(&mut self) -> Option<(String, String)> {
        let start = self.text.find("event: ")?;
        let end = start + self.text[start..].find("\n\n")?;
        let block = self.text[start..end].to_string();
        self.text.drain(..end + 2);
        if self.text.starts_with("\r\n") {
            self.text.drain(..2);
        }
        let mut lines = block.lines();
        let name = lines.next()?.strip_prefix("event: ")?.to_string();
        let data: Vec<&str> = lines.filter_map(|l| l.strip_prefix("data: ")).collect();
        Some((name, data.join("\n")))
    }

    /// Asserts that nothing comes for `wait`.
    fn quiet(&mut self, wait: Duration) {
        self.reader.get_ref().set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0; 4096];
        match self.reader.read(&mut buf) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Ok(n) => panic!(
                "nothing was to come, not {:?}",
                String::from_utf8_lossy(&buf[..n])
            ),
            Err(e) => panic!("nothing was to come, not {e}"),
        }
        assert!(self.text.is_empty(), "{:?}", self.text);
        self.reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
    }
}

#[test]
fn a_change_wakes_the_event_sources_of_those_who_can_see_its_account_alone() {
    let (runtime, server, addr) = start();
    let mut ada = Source::open(addr, "ada");
    let mut bob = Source::open(addr, "bob");

    let from = pushes(&runtime);
    change(addr, "A", "Email", "a1");
    let (name, data) = ada.next();
    assert_eq!(name, "state", "{data}");
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        data,
        json!({ "@type": "StateChange", "changed": { "A": { "Email": "a1" } } })
    );
    // One subscriber was pushed the change: Ada's. Bob's connection was not
    // woken, and reads nothing.
    assert_eq!(pushes_settled(&runtime, from, 1), 1);
    bob.quiet(Duration::from_millis(500));

    let from = pushes(&runtime);
    change(addr, "B", "Email", "b1");
    let (name, data) = bob.next();
    assert_eq!(name, "state", "{data}");
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        data,
        json!({ "@type": "StateChange", "changed": { "B": { "Email": "b1" } } })
    );
    assert_eq!(pushes_settled(&runtime, from, 1), 1);
    ada.quiet(Duration::from_millis(500));

    server.shutdown();
    runtime.shutdown();
}

/// Set in the process the next test starts again with a higher limit of
/// open files.
#[cfg(unix)]
const HIGH_LIMIT: &str = "ZR_JMAP_ACCOUNTS_HIGH_LIMIT";

/// The event sources held open, and the accounts they are spread over.
const SOURCES: u64 = 1_000;
const ACCOUNTS: u64 = 100;

/// The changes made, each to an account of its own.
const CHANGES: u64 = 10;

#[cfg(unix)]
#[test]
fn wake_ups_per_change_follow_the_callers_of_its_account_not_every_event_source() {
    const NAME: &str =
        "wake_ups_per_change_follow_the_callers_of_its_account_not_every_event_source";
    if std::env::var_os(HIGH_LIMIT).is_none() {
        // A thousand event sources, each a connection with two ends here,
        // need more open files than a process is let have by default: the
        // limit is raised for that process alone, by the shell that starts
        // it.
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("ulimit -n 8192 && echo \"open files: $(ulimit -n)\" && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
            .env(HIGH_LIMIT, "1")
            .output()
            .unwrap();
        let (out, errors) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        println!("{out}");
        assert!(
            output.status.success() && out.contains("1 passed"),
            "{NAME}, run with a limit of 8192 open files:\n{out}\n{errors}"
        );
        return;
    }

    let (runtime, server, addr) = start();
    // Every request is sent before any response is read, so that the
    // sources open together.
    let asked: Vec<TcpStream> = (0..SOURCES).map(|n| ask(addr, &format!("u{n}"))).collect();
    let _sources: Vec<Source> = asked.into_iter().map(Source::begun).collect();

    let from = pushes(&runtime);
    for n in 0..CHANGES {
        change(addr, &format!("a{n}"), "Email", "s1");
    }
    let woken = pushes_settled(&runtime, from, CHANGES);
    println!(
        "wake-ups per change: {} with {SOURCES} event sources over {ACCOUNTS} accounts",
        woken / CHANGES
    );
    assert_eq!(woken, CHANGES * SOURCES / ACCOUNTS);

    server.shutdown();
    runtime.shutdown();
}
