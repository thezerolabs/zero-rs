//! What the JMAP binding allocates: for each request to the API endpoint,
//! from its arrival on a connection to its answer, and for each change
//! pushed to an event source.
//!
//! This binary counts allocations through its global allocator, on the test's
//! own thread alone: the test harness's thread may allocate while the test
//! runs, once it has started it. The counter is still one for the whole
//! process, so this binary holds a single test.

use std::sync::Arc;

use bytes::Bytes;
use zr_base::alloc::Counting;
use zr_core::{Lsn, Nanos, Position};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{Carrier, ConnInfo, Connection, Outbound, Read, Reply, StreamId};
use zr_h1::{H1Carrier, H1Config};
use zr_http::{HttpHandler, HttpOut, HttpRequest, Version};
use zr_jmap::{Account, JmapBinding, JmapConfig};
use zr_web::{GatewayHandler, Router, WebLimits};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

const SECOND: Nanos = 1_000_000_000;

/// How many requests, and how many pushes, are counted.
const COUNTED: usize = 1000;

/// How many go first, so that every buffer on the way has grown.
const WARM_UP: usize = 50;

/// A request of one call, which the binding answers itself.
const API_BODY: &str =
    r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"a":1},"c0"]]}"#;

/// A change to two types of one account.
const CHANGE: &str = r#"{"@type":"StateChange","changed":{"A1":{"Email":"e7","Mailbox":"m3"}}}"#;

/// A handler for a connection to a server with the accounts `A1` and `A2`.
fn handler() -> GatewayHandler {
    let mut config = JmapConfig::default();
    for id in ["A1", "A2"] {
        config.accounts.insert(id.to_string(), Account::default());
    }
    let router = Arc::new(Router::new().mount(Arc::new(JmapBinding::new(config))));
    let limits = WebLimits {
        keep_alive: 0,
        ..WebLimits::default()
    };
    GatewayHandler::new(router, limits, ConnInfo::memory(1))
}

/// Allocations for each request to the API endpoint over HTTP/1.1, the
/// client's writes and reads included.
fn per_request() -> f64 {
    let (mut client, mut server) = MemConn::pair_single();
    let mut gateway = Recorder::new();
    let mut carrier = H1Carrier::new(handler(), H1Config::default());
    let request = format!(
        "POST /jmap/api HTTP/1.1\r\nhost: h\r\nauthorization: Bearer t0ken\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{API_BODY}",
        API_BODY.len()
    );
    let mut buf = [0u8; 16 * 1024];
    let mut exchange = |client: &mut MemConn, server: &mut MemConn, gateway: &mut Recorder| {
        client.write_all(StreamId::SINGLE, request.as_bytes());
        carrier.drive(server, gateway, SECOND);
        let mut answered = false;
        let mut first = true;
        while let Ok(Read::Data(n)) = client.read(StreamId::SINGLE, &mut buf) {
            if first {
                answered = buf[..n].starts_with(b"HTTP/1.1 200 ");
                first = false;
            }
        }
        carrier.drive(server, gateway, SECOND);
        answered
    };
    for _ in 0..WARM_UP {
        assert!(exchange(&mut client, &mut server, &mut gateway));
    }
    let mut answered = 0;
    ALLOCATOR.start_here();
    for _ in 0..COUNTED {
        answered += usize::from(exchange(&mut client, &mut server, &mut gateway));
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(answered, COUNTED, "every request is answered 200");
    allocations as f64 / COUNTED as f64
}

/// Allocations for each change pushed to an event source that asks for
/// `types`.
fn per_push(types: &str) -> f64 {
    let mut handler = handler();
    let mut gateway = Recorder::new();
    let mut out = Vec::new();
    let mut request = HttpRequest::new(
        Version::H2,
        "GET",
        &format!("/jmap/eventsource/?types={types}&closeafter=no&ping=0"),
    );
    request.headers.push("authorization", "Bearer t0ken");
    handler.request(1, request, &mut gateway, &mut out);
    let subscribes = gateway.take();
    assert!(!subscribes.is_empty(), "the event source subscribes");
    let at = |lsn: u64| Position {
        partition: 0,
        lsn: Lsn(lsn),
    };
    for subscribe in &subscribes {
        let reply = Reply::Subscribed {
            mark: zr_core::Mark::whole(at(1)),
        };
        let outbound = Outbound::new(subscribe.request, reply);
        handler.outbound(outbound, &mut gateway, &mut out);
    }
    assert!(
        matches!(out.as_slice(), [HttpOut::Head { .. }]),
        "the stream begins: {out:?}"
    );
    let first = subscribes[0].request;
    let pushes: Vec<Outbound> = (0..WARM_UP + COUNTED)
        .map(|i| {
            Outbound::new(
                first,
                Reply::Push {
                    topic: Bytes::new(),
                    place: zr_core::Place::whole(at(2 + i as u64)),
                    body: Bytes::from_static(CHANGE.as_bytes()),
                },
            )
        })
        .collect();
    let mut pushes = pushes.into_iter();
    for push in pushes.by_ref().take(WARM_UP) {
        out.clear();
        handler.outbound(push, &mut gateway, &mut out);
    }
    let mut sent = 0;
    ALLOCATOR.start_here();
    for push in pushes {
        out.clear();
        handler.outbound(push, &mut gateway, &mut out);
        sent += usize::from(matches!(out.as_slice(), [HttpOut::Data { .. }]));
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(sent, COUNTED, "every change is sent as an event");
    allocations as f64 / COUNTED as f64
}

#[test]
fn a_request_and_a_push_allocate_little() {
    let request = per_request();
    println!("allocations per API request: {request:.2}");
    let every = per_push("*");
    let some = per_push("Email");
    println!("allocations per push: {every:.2} with every type, {some:.2} with some types");
    // A change is copied once, into the buffer the event goes out in, as it
    // came or as it is written anew: what it is written into is kept from
    // one push to the next.
    assert!(every <= 1.0, "{every} allocations for each push");
    assert!(some <= 1.0, "{some} allocations for each push");
}
