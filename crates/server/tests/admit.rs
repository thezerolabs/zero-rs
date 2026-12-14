//! `App::admit` judges every subscribe that comes over the network, end to
//! end over the native protocol and as server-sent events: one whose checks
//! named no principal is judged as the empty caller, live or resuming after
//! a position, and only the application's own in-process subscribe is not
//! put to it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_server::{Protocol, Server};
use zr_auth::token::TokenId;
use zr_auth::{Claims, Keys, TokenAuth, issue};
use zr_client::{Client, Position, RefusalCode, Reply};
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn, PartitionId,
    Publish, QueryCtx, Refusal, StateRead, Timestamp,
};
use zr_gateway::{Checks, Slot};
use zr_runtime::{Handle, Outcome, Runtime};

const PATIENCE: Duration = Duration::from_secs(10);
const SECRET: [u8; 32] = [0x5A; 32];
const MEMBER: &str = "alice";
/// The room only its member may follow.
const ROOM: &str = "room";
/// A key anyone may follow.
const HALL: &str = "public.hall";
/// The fact that ends the subscriptions of the empty caller on its key.
const KICK_ANONYMOUS: u8 = 0;

/// Notes on keys. Only `MEMBER` may follow a key that is not public, and a
/// note of `KICK_ANONYMOUS` ends what the empty caller follows on its key.
#[derive(Clone, Copy)]
struct Rooms;

impl App for Rooms {
    type Command = u8;
    type Query = ();
    type Fact = u8;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &u8,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<(), ()> {
        facts.push(*command);
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &u8, ctx: &mut ApplyCtx<'_>) {
        *state += 1;
        if *fact == KICK_ANONYMOUS {
            let refusal = Refusal::new(RefusalCode::Forbidden, "anonymous followers are let go");
            let key = ctx.key.to_vec();
            ctx.end_subscriptions_for(&key, b"", refusal);
        }
    }

    fn query(&self, _state: &u64, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, key: &[u8], fact: &u8, out: &mut Publish<'_>) {
        if *fact != KICK_ANONYMOUS {
            out.push(key, format!("note {fact}").as_bytes());
        }
    }

    fn admit(
        &self,
        _state: &u64,
        key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        if key.starts_with(b"public.") || caller == MEMBER.as_bytes() {
            Admit::Yes
        } else {
            Admit::Refuse(Refusal::new(
                RefusalCode::Forbidden,
                "only a member may follow the room",
            ))
        }
    }

    fn encode_fact(&self, fact: &u8, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(*fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u8>, CodecError> {
        match bytes {
            [fact] => Ok(DecodeOutcome::Value(*fact)),
            _ => Err(CodecError::new("a note is one byte")),
        }
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn keys() -> Keys {
    Keys::new(1, &SECRET).unwrap()
}

fn wall() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Timestamp(u64::try_from(since.as_nanos()).unwrap())
}

/// A token for `MEMBER`, good for an hour.
fn member_token() -> String {
    let hour = 3_600 * 1_000_000_000;
    issue(
        &keys(),
        &Claims::new(MEMBER, Timestamp(wall().0 + hour))
            .unwrap()
            .with_id(TokenId::new([0x33; 16]))
            .with_issued_at(wall()),
    )
}

fn runtime() -> Runtime<Rooms> {
    Runtime::builder(Rooms)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

/// A server whose token check lets a message without a credential in, with
/// an empty principal.
fn serve(runtime: &Runtime<Rooms>) -> Server {
    let auth = TokenAuth::new(keys())
        .allow_anonymous(true)
        .failure_limit(None);
    Server::builder(runtime)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Native, local())
        .listen(Protocol::Http, local())
        .start()
        .unwrap()
}

fn note(handle: &Handle<Rooms>, key: &str, n: u8) -> Position {
    match handle.command(key, n).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected the note to be accepted, got {other:?}"),
    }
}

fn native(addr: SocketAddr, credential: Option<&str>) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    if let Some(credential) = credential {
        client.set_credential(credential.to_owned());
    }
    client
}

fn assert_refused_by_admit(reply: &Reply, how: &str) {
    match reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Forbidden, "{how}: {refusal:?}");
            assert_eq!(
                refusal.detail, "only a member may follow the room",
                "{how}: {refusal:?}"
            );
        }
        other => panic!("{how}: expected the application's refusal, got {other:?}"),
    }
}

/// Reads from `stream` until `until` is in what was read.
fn read_until(stream: &mut TcpStream, until: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + PATIENCE;
    while !String::from_utf8_lossy(&seen).contains(until) {
        assert!(
            Instant::now() < deadline,
            "got {:?}",
            String::from_utf8_lossy(&seen)
        );
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "closed; got {:?}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(seen).unwrap()
}

/// Opens an event stream on `/sub?{query}` and reads it until `until`.
/// Returns the stream and what was read.
fn events(
    addr: SocketAddr,
    query: &str,
    credential: Option<&str>,
    until: &str,
) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let authorization = credential
        .map(|token| format!("authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "GET /sub?{query} HTTP/1.1\r\nhost: test\r\naccept: text/event-stream\r\n\
         {authorization}\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let text = read_until(&mut stream, until);
    (stream, text)
}

#[test]
fn a_native_subscribe_without_a_credential_is_judged_as_the_empty_caller() {
    let runtime = runtime();
    let server = serve(&runtime);
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();
    let first = note(&handle, ROOM, 1);
    note(&handle, ROOM, 2);

    let mut anonymous = native(addr, None);
    let (_, live) = anonymous.subscribe(ROOM).unwrap();
    assert_refused_by_admit(&live, "a live subscribe with no credential");
    let (_, resumed) = anonymous.subscribe_after(ROOM, first).unwrap();
    assert_refused_by_admit(&resumed, "a resume with no credential");

    // The member's token is admitted, live and resuming.
    let token = member_token();
    let mut member = native(addr, Some(&token));
    let (sub, live) = member.subscribe(ROOM).unwrap();
    assert!(matches!(live, Reply::Subscribed { .. }), "{live:?}");
    let (resume, resumed) = member.subscribe_after(ROOM, first).unwrap();
    assert!(matches!(resumed, Reply::Subscribed { .. }), "{resumed:?}");
    let pushed = member.recv().unwrap();
    assert_eq!(pushed.request, resume);
    assert!(
        matches!(&pushed.reply, Reply::Push { body, .. } if &body[..] == b"note 2"),
        "{:?}",
        pushed.reply
    );
    note(&handle, ROOM, 3);
    let mut live_pushes = Vec::new();
    while live_pushes.len() < 2 {
        let pushed = member.recv().unwrap();
        match pushed.reply {
            Reply::Push { body, .. } => {
                assert_eq!(&body[..], b"note 3");
                live_pushes.push(pushed.request);
            }
            other => panic!("expected a push, got {other:?}"),
        }
    }
    live_pushes.sort_unstable();
    let mut both = vec![sub, resume];
    both.sort_unstable();
    assert_eq!(live_pushes, both);

    drop((anonymous, member));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_event_stream_without_a_credential_is_judged_as_the_empty_caller() {
    let runtime = runtime();
    let server = serve(&runtime);
    let addr = server.addr(Protocol::Http).unwrap();
    let handle = runtime.handle();
    let first = note(&handle, ROOM, 1);
    note(&handle, ROOM, 2);
    let after = format!("{}:{}", first.partition, first.lsn.0);

    for query in [format!("key={ROOM}"), format!("key={ROOM}&after={after}")] {
        let (_, text) = events(addr, &query, None, "\r\n\r\n");
        assert!(
            text.starts_with("HTTP/1.1 403"),
            "/sub?{query} with no credential: {text}"
        );
    }

    // The member's token is admitted, live and resuming.
    let token = member_token();
    let (live, text) = events(addr, &format!("key={ROOM}"), Some(&token), "\r\n\r\n");
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let query = format!("key={ROOM}&after={after}");
    let (resumed, text) = events(addr, &query, Some(&token), "data: note 2\n");
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    drop((live, resumed));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn ending_the_empty_callers_subscriptions_ends_anonymous_network_ones_only() {
    let runtime = runtime();
    let server = serve(&runtime);
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();

    // On a key anyone may follow: a client with no credential, the member,
    // and the application's own subscription, which is not judged.
    let mut anonymous = native(addr, None);
    let (anonymous_sub, reply) = anonymous.subscribe(HALL).unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    let token = member_token();
    let mut member = native(addr, Some(&token));
    let (member_sub, reply) = member.subscribe(HALL).unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    let mut own = handle.subscribe(HALL);
    assert!(matches!(
        own.recv_timeout(PATIENCE),
        Ok(Some(Outcome::Subscribed { .. }))
    ));

    note(&handle, HALL, KICK_ANONYMOUS);
    note(&handle, HALL, 4);

    let ended = anonymous.recv().unwrap();
    assert_eq!(ended.request, anonymous_sub);
    match ended.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Forbidden, "{refusal:?}");
            assert_eq!(refusal.detail, "anonymous followers are let go");
        }
        other => panic!("expected the anonymous subscription to end, got {other:?}"),
    }
    let pushed = member.recv().unwrap();
    assert_eq!(pushed.request, member_sub);
    assert!(
        matches!(&pushed.reply, Reply::Push { body, .. } if &body[..] == b"note 4"),
        "{:?}",
        pushed.reply
    );
    match own.recv_timeout(PATIENCE) {
        Ok(Some(Outcome::Push { body, .. })) => assert_eq!(body, b"note 4"[..]),
        other => panic!("expected the in-process subscription to go on, got {other:?}"),
    }

    drop((anonymous, member, own));
    server.shutdown();
    runtime.shutdown();
}
