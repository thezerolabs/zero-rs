//! Subscriptions that resume after a position, end to end over real sockets:
//! through the native protocol and as server-sent events.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, Position, RefusalCode, Reply};
use zr_runtime::{Handle, Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::ledger::Command;

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn key_on(handle: &Handle<Ledger>, partition: u32) -> String {
    (0..)
        .map(|i| format!("key-{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == partition)
        .unwrap()
}

fn deposit(handle: &Handle<Ledger>, key: &str, amount: u64) -> Position {
    match handle.command(key, Command::Deposit(amount)).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

#[test]
fn a_native_client_resumes_after_the_last_position_it_saw() {
    let runtime = runtime(2);
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();
    let key = key_on(&handle, 1);
    let positions: Vec<Position> = (1..=50).map(|n| deposit(&handle, &key, n)).collect();

    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let from = positions[9];
    let (sub, reply) = client.subscribe_after(key.clone(), from).unwrap();
    assert_eq!(
        reply,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(from)
        }
    );
    let live = deposit(&handle, &key, 51);
    for (n, position) in (11..=51).zip(positions[10..].iter().chain([&live])) {
        let pushed = client.recv().unwrap();
        assert_eq!(pushed.request, sub);
        match pushed.reply {
            Reply::Push { place, body, .. } => {
                let at = place.position();
                assert_eq!(at, *position);
                assert_eq!(body, format!("deposited {n}").into_bytes());
            }
            other => panic!("expected an item, got {other:?}"),
        }
    }
    assert!(matches!(
        client.unsubscribe(sub, key.clone()).unwrap(),
        Reply::Unsubscribed
    ));

    // The gateway refuses a position of another partition than the key's.
    let elsewhere = Position {
        partition: 0,
        lsn: from.lsn,
    };
    match client.subscribe_after(key.clone(), elsewhere).unwrap() {
        (_, Reply::Refused(refusal)) => assert_eq!(refusal.code, RefusalCode::BadMessage),
        other => panic!("expected a refusal, got {other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

/// Reads from `stream` until `until` is in what was read.
fn read_until(stream: &mut TcpStream, until: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(10);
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

/// Opens an event stream with `request` and reads it until `until` is in
/// it. Returns the `id` and `data` fields of its events.
fn events(addr: SocketAddr, request: &str, until: &str) -> (TcpStream, Vec<String>, Vec<String>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let text = read_until(&mut stream, until);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let field = |name: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix(name))
            .map(str::to_string)
            .collect()
    };
    (stream, field("id: "), field("data: "))
}

#[test]
fn an_event_stream_resumes_after_the_last_event_id_or_the_position_asked_for() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let handle = runtime.handle();
    let positions: Vec<Position> = (1..=20).map(|n| deposit(&handle, "erin", n)).collect();
    let id = |position: &Position| format!("{}:{}", position.partition, position.lsn.0);
    let fact_id = |position: &Position| format!("{}:{}:0", position.partition, position.lsn.0);

    // A browser that reconnects sends the address it first opened and the
    // id of the last event it got, which wins.
    let request = format!(
        "GET /sub?key=erin&after={} HTTP/1.1\r\nhost: test\r\naccept: text/event-stream\r\n\
         last-event-id: {}\r\n\r\n",
        id(&positions[0]),
        id(&positions[4]),
    );
    let (stream, ids, data) = events(addr, &request, "deposited 20\n");
    let mut want_ids = vec![id(&positions[4])];
    want_ids.extend(positions[5..].iter().map(fact_id));
    assert_eq!(ids, want_ids);
    assert_eq!(
        data,
        (6..=20)
            .map(|n| format!("deposited {n}"))
            .collect::<Vec<_>>()
    );
    drop(stream);

    // Without the header the parameter says where to start.
    let request = format!(
        "GET /sub?key=erin&after={} HTTP/1.1\r\nhost: test\r\naccept: text/event-stream\r\n\r\n",
        id(&positions[17]),
    );
    let (mut stream, ids, data) = events(addr, &request, "deposited 20\n");
    let mut want_ids = vec![id(&positions[17])];
    want_ids.extend(positions[18..].iter().map(fact_id));
    assert_eq!(ids, want_ids);
    assert_eq!(data, ["deposited 19", "deposited 20"]);

    // Then what is published from now on.
    let live = deposit(&handle, "erin", 21);
    let text = read_until(&mut stream, "deposited 21\n");
    assert!(
        text.contains(&format!(
            "id: {}\nevent: push\ndata: deposited 21\n",
            fact_id(&live)
        )),
        "{text}"
    );
    drop(stream);
    wait_for_no_subscriptions(&handle);
    server.shutdown();
    runtime.shutdown();
}

fn wait_for_no_subscriptions(handle: &Handle<Ledger>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while handle.stats(0).wait().unwrap().subscriptions != 0 {
        assert!(Instant::now() < deadline, "the subscriptions did not end");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[derive(Clone, Copy)]
struct MultiFacts;

impl zr_core::App for MultiFacts {
    type Command = (u8, u8);
    type Query = ();
    type Fact = (u8, u8);
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: zr_core::PartitionId) -> Self::State {
        0
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &Self::Command,
        _ctx: &zr_core::DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        for i in 0..command.1 {
            facts.push((command.0, i));
        }
        Ok(())
    }

    fn apply(&self, state: &mut Self::State, _fact: &Self::Fact, _ctx: &mut zr_core::ApplyCtx<'_>) {
        *state += 1;
    }

    fn query(
        &self,
        _state: &Self::State,
        _query: &Self::Query,
        _ctx: &zr_core::QueryCtx<'_>,
    ) -> Self::Answer {
    }

    fn publish(&self, fact: &Self::Fact, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&[fact.0, fact.1]);
        true
    }

    fn encode_fact(&self, fact: &Self::Fact, out: &mut Vec<u8>) {
        out.extend_from_slice(&[fact.0, fact.1]);
    }

    fn decode_fact(&self, bytes: &[u8]) -> Result<Self::Fact, zr_core::CodecError> {
        if bytes.len() != 2 {
            return Err(zr_core::CodecError::new("expected 2 bytes"));
        }
        Ok((bytes[0], bytes[1]))
    }

    fn encode_reply(&self, _reply: &Self::Reply, _out: &mut Vec<u8>) {}

    fn decode_reply(&self, _bytes: &[u8]) -> Result<Self::Reply, zr_core::CodecError> {
        Ok(())
    }
}

#[test]
fn a_subscriber_that_lagged_inside_a_record_resumes_after_its_last_push() {
    let runtime = Runtime::builder(MultiFacts)
        .memory()
        .partitions(1)
        .configure(|cfg| {
            cfg.engine.max_pushes = 2;
        })
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();

    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut follow = zr_core::Follow::new();
    let (sub, reply) = client.subscribe("k").unwrap();
    assert_eq!(reply.follow(&mut follow), None);

    // A 4-fact command exceeds max_pushes = 2: facts 0 and 1 are queued, then
    // fact 2 triggers Lagged right inside record 1.
    let p1 = match handle.command("k", (1, 4)).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted, got {other:?}"),
    };
    let mut got = Vec::new();
    let resume_mark = loop {
        let out = client.recv().unwrap();
        assert_eq!(out.request, sub);
        if let Some(next) = out.reply.follow(&mut follow) {
            match next {
                zr_core::Next::ResumeAfter(mark) => break mark,
                other => panic!("expected ResumeAfter after pushes, got {other:?}"),
            }
        }
        match out.reply {
            Reply::Push { body, .. } => got.push([body[0], body[1]]),
            other => panic!("unexpected reply: {other:?}"),
        }
    };
    assert_eq!(got, vec![[1, 0], [1, 1]]);
    assert_eq!(resume_mark, zr_core::Mark::index(p1, 1));

    // Write a second 2-fact record while unsubscribed, then resume after (p1, 1).
    assert!(matches!(
        handle.command("k", (2, 2)).wait(),
        Outcome::Accepted { .. }
    ));
    let (sub2, reply2) = client.subscribe_after("k", resume_mark).unwrap();
    assert_eq!(reply2, Reply::Subscribed { mark: resume_mark });
    while got.len() < 6 {
        let out = client.recv().unwrap();
        assert_eq!(out.request, sub2);
        match out.reply {
            Reply::Push { body, .. } => got.push([body[0], body[1]]),
            other => panic!("unexpected reply: {other:?}"),
        }
    }
    assert_eq!(got, vec![[1, 0], [1, 1], [1, 2], [1, 3], [2, 0], [2, 1]]);
    server.shutdown();
    runtime.shutdown();
}
