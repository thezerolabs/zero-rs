//! JMAP mounted on a running server, in front of an application whose
//! commands and answers are JSON.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use zero_rs_server::{Protocol, Server};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_jmap::{API_PATH, CORE_CAPABILITY, JmapBinding, JmapConfig, WELL_KNOWN_PATH};
use zr_runtime::Runtime;

/// A balance per account. Its commands take JSON arguments and its replies
/// and answers are JSON objects, as a JMAP application's are.
struct Accounts;

enum Command {
    Deposit(u64),
    Withdraw(u64),
}

enum Fact {
    Deposited(u64),
    Withdrew(u64),
}

struct Overdrawn {
    balance: u64,
    wanted: u64,
}

impl App for Accounts {
    type Command = Command;
    type Query = ();
    type Fact = Fact;
    type Reply = u64;
    type Answer = u64;
    type Rejection = Overdrawn;
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, Overdrawn> {
        let balance = state.get(ctx.key).copied().unwrap_or(0);
        match *command {
            Command::Deposit(n) => {
                facts.push(Fact::Deposited(n));
                Ok(balance + n)
            }
            Command::Withdraw(n) if n > balance => Err(Overdrawn { balance, wanted: n }),
            Command::Withdraw(n) => {
                facts.push(Fact::Withdrew(n));
                Ok(balance - n)
            }
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        let balance = state.entry(ctx.key.to_vec()).or_default();
        match *fact {
            Fact::Deposited(n) => *balance += n,
            Fact::Withdrew(n) => *balance -= n,
        }
    }

    fn query(&self, state: &Self::State, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let (tag, n) = match *fact {
            Fact::Deposited(n) => (0, n),
            Fact::Withdrew(n) => (1, n),
        };
        out.push(tag);
        out.extend_from_slice(&n.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let n = |b: &[u8]| b.try_into().map(u64::from_le_bytes);
        match bytes.split_first() {
            Some((0, rest)) => n(rest).map(Fact::Deposited),
            Some((1, rest)) => n(rest).map(Fact::Withdrew),
            _ => return Err(CodecError::new("unknown fact")),
        }
        .map(DecodeOutcome::Value)
        .map_err(|_| CodecError::new("a fact is 9 bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("a reply is 8 bytes"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(bytes)))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Command, CodecError> {
        let make = match name {
            "Balance/deposit" => Command::Deposit,
            "Balance/withdraw" => Command::Withdraw,
            _ => return Err(CodecError::unsupported()),
        };
        let arguments: Value =
            serde_json::from_slice(payload).map_err(|e| CodecError::new(e.to_string()))?;
        let amount = arguments.get("amount").and_then(Value::as_u64);
        amount
            .map(make)
            .ok_or_else(|| CodecError::new("amount is not a whole number"))
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        match name {
            "Balance/get" => Ok(()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_client_reply(&self, reply: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(json!({ "balance": reply }).to_string().as_bytes());
    }

    fn encode_answer(&self, answer: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(json!({ "balance": answer }).to_string().as_bytes());
    }

    fn encode_rejection(&self, rejection: &Overdrawn, out: &mut Vec<u8>) {
        let body = json!({
            "type": "overdrawn",
            "balance": rejection.balance,
            "wanted": rejection.wanted,
        });
        out.extend_from_slice(body.to_string().as_bytes());
    }
}

fn start() -> (Runtime<Accounts>, Server, SocketAddr) {
    let runtime = Runtime::builder(Accounts)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr)
}

/// Sends one request on a fresh connection and reads the response, which
/// must have a `content-length` body.
fn http(addr: SocketAddr, method: &str, target: &str, body: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line.split(' ').nth(1).unwrap().parse().unwrap();
    let (mut length, mut content_type) = (0, String::new());
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().unwrap(),
            "content-type" => content_type = value.trim().to_string(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (status, content_type, body)
}

fn api(addr: SocketAddr, calls: Value) -> Vec<Value> {
    let request = json!({ "using": [CORE_CAPABILITY], "methodCalls": calls });
    let (status, content_type, body) = http(addr, "POST", API_PATH, &request.to_string());
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, 200, "{text}");
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert!(response["sessionState"].is_string(), "{text}");
    response["methodResponses"].as_array().unwrap().clone()
}

#[test]
fn the_session_resource_is_served() {
    let (runtime, server, addr) = start();
    let (status, content_type, body) = http(addr, "GET", WELL_KNOWN_PATH, "");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let session: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        session["capabilities"][CORE_CAPABILITY].is_object(),
        "{session}"
    );
    assert!(
        session["apiUrl"].as_str().unwrap().ends_with(API_PATH),
        "{session}"
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn jmap_calls_reach_the_application_one_after_another() {
    let (runtime, server, addr) = start();
    let responses = api(
        addr,
        json!([
            ["Core/echo", { "hello": true }, "c0"],
            ["Balance/deposit", { "accountId": "alice", "amount": 5 }, "c1"],
            ["Balance/deposit", { "accountId": "alice", "amount": 7 }, "c2"],
            ["Balance/withdraw", { "accountId": "alice", "amount": 100 }, "c3"],
            ["Balance/get", { "accountId": "alice" }, "c4"],
            ["Balance/get", { "accountId": "bob" }, "c5"],
        ]),
    );
    assert_eq!(
        responses,
        vec![
            json!(["Core/echo", { "hello": true }, "c0"]),
            json!(["Balance/deposit", { "balance": 5 }, "c1"]),
            json!(["Balance/deposit", { "balance": 12 }, "c2"]),
            json!(["error", { "type": "overdrawn", "balance": 12, "wanted": 100 }, "c3"]),
            json!(["Balance/get", { "balance": 12 }, "c4"]),
            json!(["Balance/get", { "balance": 0 }, "c5"]),
        ]
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_failed_call_is_answered_with_an_error_and_the_rest_go_on() {
    let (runtime, server, addr) = start();
    let responses = api(
        addr,
        json!([
            ["Balance/deposit", { "accountId": "carol", "amount": "five" }, "c0"],
            ["Balance/close", { "accountId": "carol" }, "c1"],
            ["Balance/deposit", { "amount": 1 }, "c2"],
            ["Balance/deposit", { "accountId": "carol", "amount": 3 }, "c3"],
        ]),
    );
    let kinds: Vec<(&str, &str, &str)> = responses
        .iter()
        .map(|r| {
            let name = r[0].as_str().unwrap();
            let kind = r[1]["type"].as_str().unwrap_or("");
            (name, kind, r[2].as_str().unwrap())
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            // The application could not decode the arguments.
            ("error", "invalidArguments", "c0"),
            // The application has no such method.
            ("error", "unknownMethod", "c1"),
            // There is no account to route the call to.
            ("error", "invalidArguments", "c2"),
            ("Balance/deposit", "", "c3"),
        ],
        "{responses:?}"
    );
    assert_eq!(responses[3][1], json!({ "balance": 3 }));
    server.shutdown();
    runtime.shutdown();
}

/// An authentication check that lets every message through and names
/// nobody, without saying that it means to let anonymous messages in.
struct Unnamed;

impl zr_gateway::Check for Unnamed {
    fn name(&self) -> &'static str {
        "unnamed"
    }

    fn check(
        &mut self,
        _: &mut zr_gateway::Message,
        _: &zr_gateway::CheckCtx<'_>,
    ) -> zr_gateway::Verdict {
        zr_gateway::Verdict::Pass
    }
}

#[test]
fn jmap_over_https_does_not_give_an_anonymous_call_the_tenant_of_its_server_name() {
    use zr_gateway::{Checks, Slot};
    use zr_transport::pki_types::ServerName;
    use zr_transport::rustls::{ClientConnection, StreamOwned};
    let runtime = Runtime::builder(Accounts)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
        .tls(zero_rs_server::TlsSettings::self_signed(&["localhost"]).unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .checks(|_| {
            let tenant = zr_tenancy::TenantCheck::new()
                .server_name("localhost", "acme")
                .unwrap();
            Checks::new()
                .with(Slot::Authenticate, Box::new(Unnamed))
                .with(Slot::Tenant, Box::new(tenant))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let config = zr_transport::insecure_client_config(&[b"http/1.1"]);
    let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, stream);
    let calls = json!([["Balance/deposit", { "accountId": "alice", "amount": 5 }, "c0"]]);
    let body = json!({ "using": [CORE_CAPABILITY], "methodCalls": calls }).to_string();
    let request = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(tls);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    // The caller is judged before its body is read, and refused as one
    // with no credential: the request as a whole, so no call is made under
    // the server name's tenant.
    assert!(line.starts_with("HTTP/1.1 401 "), "{line}");
    let mut length = 0;
    let mut challenge = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
        if name.trim().eq_ignore_ascii_case("www-authenticate") {
            challenge = Some(value.trim().to_string());
        }
    }
    assert_eq!(challenge.as_deref(), Some("Bearer"));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let response: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(response["detail"], "credential required", "{response}");
    assert!(response.get("methodResponses").is_none(), "{response}");
    drop(reader);
    server.shutdown();
    runtime.shutdown();
}
