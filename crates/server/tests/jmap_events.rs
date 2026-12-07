//! JMAP's event source on a running server: a change the application
//! publishes on the state topic reaches a client that holds the event
//! source open as a `state` event, pings come when nothing else has been
//! sent, and with `closeafter=state` the response ends after the change.
//!
//! The server has one account, `A1`, which every caller sees. The
//! application here records each change as a fact under the topic of its
//! account, `jmap.state/A1` with the binding's default settings, and
//! publishes it to the topic's subscribers as a StateChange object: what an
//! application must do for its clients to be told of changes.

use std::convert::Infallible;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zero_rs_server::{Protocol, Server};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_jmap::{Account, EVENT_SOURCE_PATH, JmapBinding, JmapConfig};
use zr_runtime::Runtime;

/// The settings of the server: the defaults and the account `A1`.
fn config() -> JmapConfig {
    let mut config = JmapConfig::default();
    config.accounts.insert("A1".to_string(), Account::default());
    config
}

/// A change: the new state of one type of one account.
#[derive(Clone, Debug)]
struct Change {
    account: String,
    kind: String,
    state: String,
}

/// Records each change it is sent, and publishes it as a StateChange.
struct Changes;

impl App for Changes {
    type Command = Change;
    type Query = ();
    type Fact = Change;
    type Reply = ();
    type Answer = ();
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

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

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

    fn decode_query(&self, _name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        Err(CodecError::unsupported())
    }

    fn encode_client_reply(&self, _reply: &(), out: &mut Vec<u8>) {
        out.extend_from_slice(b"{}");
    }

    fn encode_answer(&self, _answer: &(), out: &mut Vec<u8>) {
        out.extend_from_slice(b"{}");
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
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr)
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

/// An event source held open: what has been read of it so far.
struct Source {
    reader: BufReader<TcpStream>,
    /// What has been read and not yet taken as an event.
    text: String,
}

impl Source {
    /// Opens the event source with `query` and reads the head of the
    /// response, which comes once the subscription is in place.
    fn open(addr: SocketAddr, query: &str) -> Source {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let request = format!(
            "GET {EVENT_SOURCE_PATH}?{query} HTTP/1.1\r\nhost: test\r\n\
             accept: text/event-stream\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        let mut content_type = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-type")
            {
                content_type = value.trim().to_string();
            }
        }
        assert_eq!(content_type, "text/event-stream");
        Source {
            reader,
            text: String::new(),
        }
    }

    /// Reads until a whole event named something other than a comment has
    /// come, and returns its name and its data. The chunks of the body are
    /// read as they come; an event is never split between two.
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

    /// Takes the first event out of what has been read, if one is whole.
    fn take(&mut self) -> Option<(String, String)> {
        loop {
            let start = self.text.find("event: ")?;
            let end = start + self.text[start..].find("\n\n")?;
            let block = self.text[start..end].to_string();
            self.text.drain(..end + 2);
            let mut lines = block.lines();
            let name = lines.next()?.strip_prefix("event: ")?.to_string();
            let data: Vec<&str> = lines.filter_map(|l| l.strip_prefix("data: ")).collect();
            if !name.is_empty() {
                return Some((name, data.join("\n")));
            }
        }
    }

    /// Reads to the end of the response: the last chunk of the body.
    fn read_to_end(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.text.contains("\r\n0\r\n\r\n") && !self.text.starts_with("0\r\n\r\n") {
            assert!(Instant::now() < deadline, "the response did not end");
            let mut buf = [0; 4096];
            let n = self.reader.read(&mut buf).expect("the end of the response");
            assert!(n > 0, "the connection closed before the last chunk");
            self.text.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
    }
}

#[test]
fn a_change_the_application_publishes_reaches_the_event_source_and_pings_follow() {
    let (runtime, server, addr) = start();
    let mut source = Source::open(addr, "types=*&closeafter=no&ping=5");

    change(addr, "A1", "Email", "s1");
    let (name, data) = source.next();
    assert_eq!(name, "state", "{data}");
    let sent = Instant::now();
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        data,
        json!({ "@type": "StateChange", "changed": { "A1": { "Email": "s1" } } })
    );

    // Nothing else is sent, so a ping comes five seconds after the change,
    // with the interval in force.
    let (name, data) = source.next();
    assert_eq!(name, "ping", "{data}");
    let waited = sent.elapsed();
    assert!(waited >= Duration::from_secs(4), "{waited:?}");
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(data, json!({ "interval": 5 }));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn with_closeafter_state_the_response_ends_after_the_first_change() {
    let (runtime, server, addr) = start();
    let mut source = Source::open(addr, "types=Mailbox&closeafter=state&ping=0");

    // A change to a type the client did not ask for is not sent, and does
    // not end the response.
    change(addr, "A1", "Email", "s1");
    change(addr, "A1", "Mailbox", "m1");
    let (name, data) = source.next();
    assert_eq!(name, "state", "{data}");
    let data: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        data,
        json!({ "@type": "StateChange", "changed": { "A1": { "Mailbox": "m1" } } })
    );
    source.read_to_end();

    server.shutdown();
    runtime.shutdown();
}
