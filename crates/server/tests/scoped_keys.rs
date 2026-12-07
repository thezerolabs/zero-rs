//! An idempotency key is kept apart by the caller who sent it, end to end
//! over a real socket: two principals who send the same key for the same
//! routing key are each carried out and each answered with their own
//! reply, over the native protocol and over JMAP, and callers without a
//! principal share theirs.
//!
//! The principals here are established by the check [`Bearer`], which takes
//! the credential as the principal, and the tenant by the tenant check's
//! table of principals and its default.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use zero_rs_server::{Protocol, Server};
use zr_client::{Client, IdemKey, Position, Reply};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_jmap::{API_PATH, CORE_CAPABILITY, JmapBinding, JmapConfig};
use zr_runtime::Runtime;
use zr_tenancy::TenantCheck;
use zr_testkit::Ledger;

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Takes the credential as the principal. A message without a credential
/// has no principal.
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

/// The idempotency key every caller here sends.
const IDEM: IdemKey = IdemKey(77);

/// A client that sends `credential`, or none when it is empty.
fn connect_as(addr: SocketAddr, credential: &str) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    if !credential.is_empty() {
        client.set_credential(credential.to_string());
    }
    client
}

/// Deposits `amount` into `acct` with [`IDEM`], and returns the position and
/// the balance after that the deposit is answered with.
fn deposit(client: &mut Client, amount: &str) -> (Position, String) {
    match client
        .command_idem("deposit", "acct", amount.to_string(), IDEM)
        .unwrap()
    {
        Reply::Accepted { position, body, .. } => {
            (position, String::from_utf8(body.to_vec()).unwrap())
        }
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

#[test]
fn two_principals_who_send_one_key_for_one_routing_key_are_each_carried_out_over_the_native_protocol()
 {
    // Once with principals alone, and once with a tenant as well: the
    // tenant check gives Alice and Bob the tenant `t1` from its table, and
    // a caller without a principal `t1` as the default, so that all of them
    // write the same routing key.
    for tenants in [false, true] {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .checks(move |_| {
                let checks = Checks::new().with(Slot::Authenticate, Box::new(Bearer));
                if !tenants {
                    return checks;
                }
                let tenant = TenantCheck::new()
                    .principal("alice", "t1")
                    .unwrap()
                    .principal("bob", "t1")
                    .unwrap()
                    .default_tenant("t1")
                    .unwrap();
                checks.with(Slot::Tenant, Box::new(tenant))
            })
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Native).unwrap();

        let mut alice = connect_as(addr, "alice");
        let mut bob = connect_as(addr, "bob");
        let mut nobody = connect_as(addr, "");
        let first = [
            deposit(&mut alice, "5"),
            deposit(&mut bob, "7"),
            deposit(&mut nobody, "1"),
        ];
        let balances: Vec<&str> = first.iter().map(|(_, b)| b.as_str()).collect();
        assert_eq!(balances, ["5", "12", "13"], "with tenants: {tenants}");
        assert!(
            first
                .windows(2)
                .all(|w| w[0].0.partition == w[1].0.partition && w[0].0.lsn.0 + 1 == w[1].0.lsn.0),
            "with tenants {tenants}: {first:?}"
        );

        // Each retry is answered as its caller's first command was, and
        // carried out no more; another caller without a principal is
        // answered as the first one was.
        for _ in 0..2 {
            assert_eq!(deposit(&mut alice, "5"), first[0], "with tenants {tenants}");
            assert_eq!(deposit(&mut bob, "7"), first[1], "with tenants {tenants}");
            assert_eq!(
                deposit(&mut connect_as(addr, ""), "1"),
                first[2],
                "with tenants {tenants}"
            );
        }
        match nobody.query("balance", "acct", "").unwrap() {
            Reply::Answer { body, .. } => assert_eq!(&body[..], b"13", "with tenants {tenants}"),
            other => panic!("expected the balance, got {other:?}"),
        }
        server.shutdown();
        runtime.shutdown();
    }
}

/// A balance per account, whose commands take JSON arguments and whose
/// replies and answers are JSON objects, as a JMAP application's are.
struct Accounts;

impl App for Accounts {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = Infallible;
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    fn decide(
        &self,
        state: &Self::State,
        amount: &u64,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, Infallible> {
        facts.push(*amount);
        Ok(state.get(ctx.key).copied().unwrap_or(0) + amount)
    }

    fn apply(&self, state: &mut Self::State, amount: &u64, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_default() += amount;
    }

    fn query(&self, state: &Self::State, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn encode_fact(&self, amount: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&amount.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("a fact is 8 bytes"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(bytes)))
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

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<u64, CodecError> {
        if name != "Balance/deposit" {
            return Err(CodecError::unsupported());
        }
        let arguments: Value =
            serde_json::from_slice(payload).map_err(|e| CodecError::new(e.to_string()))?;
        arguments
            .get("amount")
            .and_then(Value::as_u64)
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

    fn encode_rejection(&self, rejection: &Infallible, _out: &mut Vec<u8>) {
        match *rejection {}
    }
}

/// Sends a JMAP request of `calls` with the request id `id`, and the bearer
/// token `credential` unless it is empty, on a fresh connection, and returns
/// its method responses.
fn jmap(addr: SocketAddr, credential: &str, id: &str, calls: Value) -> Vec<Value> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let body = json!({ "using": [CORE_CAPABILITY], "methodCalls": calls }).to_string();
    let authorization = if credential.is_empty() {
        String::new()
    } else {
        format!("authorization: Bearer {credential}\r\n")
    };
    let request = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         {authorization}idempotency-key: {id}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
    let mut length = 0;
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
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let response: Value = serde_json::from_slice(&body).unwrap();
    response["methodResponses"].as_array().unwrap().clone()
}

#[test]
fn two_principals_who_send_one_request_id_for_the_same_account_over_jmap_are_each_carried_out() {
    let runtime = Runtime::builder(Accounts)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Bearer)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let deposit = |credential: &str, amount: u64| {
        let calls = json!([["Balance/deposit", { "accountId": "acct", "amount": amount }, "c0"]]);
        jmap(addr, credential, "request-1", calls)
    };
    let balance = |n: u64| vec![json!(["Balance/deposit", { "balance": n }, "c0"])];

    assert_eq!(deposit("alice", 5), balance(5));
    assert_eq!(deposit("bob", 7), balance(12));
    assert_eq!(deposit("", 1), balance(13));
    // Callers without a principal share the empty scope: the second is
    // answered as the first was, and its deposit is not carried out.
    assert_eq!(deposit("", 1), balance(13));
    // Each retry is answered as its caller's first request was.
    for _ in 0..2 {
        assert_eq!(deposit("alice", 5), balance(5));
        assert_eq!(deposit("bob", 7), balance(12));
    }
    let get = json!([["Balance/get", { "accountId": "acct" }, "c0"]]);
    assert_eq!(
        jmap(addr, "", "request-2", get),
        vec![json!(["Balance/get", { "balance": 13 }, "c0"])]
    );
    server.shutdown();
    runtime.shutdown();
}
