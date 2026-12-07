//! JMAP's event source on a running server, for a caller who sees as many
//! accounts as one event source follows. After a change to each account, a
//! client that reconnects with the id of the last event it had is let in,
//! not turned away for the size of its request's head, and resumes each
//! account where it was: it is sent what changed while it was away, and
//! nothing it had already.
//!
//! The check here takes the bearer token as the principal. The application
//! answers the session query with every account, records each change under
//! the topic of its account and publishes it there as a StateChange object.

use std::convert::Infallible;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use zero_rs_server::{Protocol, Server};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_jmap::{EVENT_SOURCE_PATH, JmapBinding, JmapConfig, MAX_EVENT_ACCOUNTS, SESSION_QUERY};
use zr_runtime::Runtime;

/// The accounts every caller sees: as many as one event source follows.
const ACCOUNTS: usize = MAX_EVENT_ACCOUNTS;

/// The id of account `i`.
fn account(i: usize) -> String {
    format!("account-{i:04}")
}

/// The settings of the server: the defaults, with each caller's accounts
/// asked of the application.
fn config() -> JmapConfig {
    JmapConfig {
        session_per_caller: true,
        ..JmapConfig::default()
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
/// answers the session query with every account.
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
        let accounts: serde_json::Map<String, Value> = (0..ACCOUNTS)
            .map(|i| (account(i), json!({ "name": account(i) })))
            .collect();
        json!({ "accounts": accounts, "username": &*principal }).to_string()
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
        .binding(Arc::new(JmapBinding::new(config())))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Bearer)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr)
}

/// Records a change on a fresh connection, through the plain binding's
/// command route, under the key of its account's topic.
fn change(addr: SocketAddr, account: &str, state: &str) {
    let body = json!({ "account": account, "type": "Email", "state": state }).to_string();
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

/// An event, as (id, name, data).
type Event = (String, String, String);

/// An event source held open: what has been read of it so far.
struct Source {
    reader: BufReader<TcpStream>,
    /// What has been read and not yet taken as an event.
    text: String,
}

impl Source {
    /// Asks for an event source for `token`, with `last` as the id of the
    /// last event the client had, if any, and reads the status line of the
    /// response and the rest of its head.
    fn open(addr: SocketAddr, token: &str, last: Option<&str>) -> Result<Source, String> {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let last = last.map_or(String::new(), |id| format!("last-event-id: {id}\r\n"));
        let request = format!(
            "GET {EVENT_SOURCE_PATH}?types=*&closeafter=no&ping=0 HTTP/1.1\r\nhost: test\r\n\
             authorization: Bearer {token}\r\naccept: text/event-stream\r\n{last}\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        if !status.starts_with("HTTP/1.1 200") {
            return Err(status);
        }
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim_end().is_empty() {
                break;
            }
        }
        Ok(Source {
            reader,
            text: String::new(),
        })
    }

    /// Reads until a whole event has come, and returns it.
    fn next(&mut self) -> Event {
        loop {
            if let Some(event) = self.take() {
                return event;
            }
            let mut buf = [0; 16384];
            let n = self.reader.read(&mut buf).expect("an event in time");
            assert!(n > 0, "the stream ended before an event: {:?}", self.text);
            self.text.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
    }

    /// Takes the first event out of what has been read, if one is whole.
    /// Each comes in a chunk of the body of its own, and starts with its id.
    fn take(&mut self) -> Option<Event> {
        let start = self.text.find("id: ")?;
        let end = start + self.text[start..].find("\n\n")?;
        let block = self.text[start..end].to_string();
        self.text.drain(..end + 2);
        if self.text.starts_with("\r\n") {
            self.text.drain(..2);
        }
        let (mut id, mut name, mut data) = (String::new(), String::new(), Vec::new());
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("id: ") {
                id = value.to_string();
            } else if let Some(value) = line.strip_prefix("event: ") {
                name = value.to_string();
            } else if let Some(value) = line.strip_prefix("data: ") {
                data.push(value);
            }
        }
        Some((id, name, data.join("\n")))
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
    }
}

/// The account a state event is about, and its new state.
fn changed(event: &Event) -> (String, String) {
    assert_eq!(event.1, "state", "{event:?}");
    let data: Value = serde_json::from_str(&event.2).unwrap();
    let changed = data["changed"].as_object().expect("what changed");
    assert_eq!(changed.len(), 1, "{data}");
    let (account, types) = changed.iter().next().unwrap();
    (
        account.clone(),
        types["Email"].as_str().unwrap().to_string(),
    )
}

#[test]
fn a_client_of_the_most_accounts_reconnects_with_its_last_event_id_and_resumes_each() {
    let (runtime, server, addr) = start();
    let mut source = Source::open(addr, "ada", None).expect("the stream");

    // A change to each account, and its event, read as it comes so that
    // nothing waits unsent.
    let mut had = std::collections::BTreeSet::new();
    let mut last = String::new();
    for i in 0..ACCOUNTS {
        change(addr, &account(i), "s1");
        let event = source.next();
        let (account, state) = changed(&event);
        assert_eq!(state, "s1");
        assert!(had.insert(account), "one event for each account");
        assert!(!event.0.is_empty(), "each event has an id");
        last = event.0;
    }
    assert_eq!(had.len(), ACCOUNTS);
    println!("the last event id: {} bytes", last.len());
    drop(source);

    // While the client is away, some accounts change again.
    let again: Vec<String> = (0..ACCOUNTS).step_by(97).map(account).collect();
    for account in &again {
        change(addr, account, "s2");
    }

    // It reconnects with the id of the last event it had, and is let in.
    let mut source = match Source::open(addr, "ada", Some(&last)) {
        Ok(source) => source,
        Err(status) => panic!(
            "a reconnect with an id of {} bytes is answered {status}",
            last.len()
        ),
    };
    let mut resumed = std::collections::BTreeSet::new();
    for _ in 0..again.len() {
        let (account, state) = changed(&source.next());
        assert_eq!(state, "s2", "{account} is sent nothing it had");
        assert!(resumed.insert(account));
    }
    assert_eq!(resumed, again.iter().cloned().collect());
    source.quiet(Duration::from_millis(500));

    server.shutdown();
    runtime.shutdown();
}
