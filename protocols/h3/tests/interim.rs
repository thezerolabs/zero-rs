//! `100 Continue`. A client that asks for it is sent it before the carrier
//! waits for its body, unless the body will not be taken, or there is none.

mod support;

use support::*;
use zero_rs_h3::frame;
use zr_gateway::Connection;

/// The interim response, as the client reads it.
fn interim() -> (u64, Vec<(String, String)>) {
    (
        frame::HEADERS,
        vec![(":status".to_string(), "100".to_string())],
    )
}

/// The frames on a stream, with field sections decoded and DATA left as
/// text.
fn sent(bytes: &[u8]) -> Vec<(u64, Vec<(String, String)>)> {
    frames(bytes)
        .into_iter()
        .map(|(ty, payload)| match ty {
            frame::HEADERS => (ty, fields(&payload)),
            _ => (
                ty,
                vec![(String::new(), String::from_utf8_lossy(&payload).into())],
            ),
        })
        .collect()
}

/// The fields of a POST to `target` that waits for 100 Continue before it
/// sends `length` bytes.
fn waiting(target: &str, length: &'static str) -> Vec<u8> {
    request(
        "POST",
        target,
        &[("expect", "100-continue"), ("content-length", length)],
    )
}

#[test]
fn a_client_that_waits_for_100_continue_gets_it_before_its_body_is_read() {
    let mut h = Harness::new();
    let stream = h.begin(&waiting("/echo", "4"));
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Open);
    assert_eq!(sent(&inbox.bytes), [interim()]);
    assert!(h.script().requests.is_empty());

    h.write(stream, &data(b"body"));
    h.finish(stream);
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    let all = sent(&inbox.bytes);
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(all[0], interim());
    assert_eq!(all[1].0, frame::HEADERS);
    assert_eq!(all[1].1[0], (":status".to_string(), "200".to_string()));
    assert_eq!(all[2], (frame::DATA, vec![(String::new(), "body".into())]));
    assert_eq!(h.script().paths(), ["/echo"]);
    h.expect_open();
}

#[test]
fn the_interim_response_is_sent_once_however_the_body_arrives() {
    let mut h = Harness::new();
    let stream = h.begin(&request("POST", "/echo", &[("expect", "100-continue")]));
    assert_eq!(sent(&h.read(stream).bytes), [interim()]);
    for piece in [&b"a"[..], b"bc", b"d"] {
        h.write(stream, &data(piece));
        assert_eq!(sent(&h.read(stream).bytes), [interim()]);
    }
    h.finish(stream);
    let all = sent(&h.read(stream).bytes);
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(all[0], interim());
    assert_eq!(all[2], (frame::DATA, vec![(String::new(), "abcd".into())]));
}

#[test]
fn a_request_that_is_whole_already_gets_no_interim_response() {
    // The head and the end of the stream arrive together, so the carrier
    // never waits for anything.
    let mut h = Harness::new();
    let reply = all_at_once(
        &mut h,
        &request("GET", "/hello", &[("expect", "100-continue")]),
    );
    assert_eq!((reply.status, reply.text().as_str()), (200, "hello"));

    let mut wire = waiting("/echo", "4");
    wire.extend(data(b"body"));
    let reply = all_at_once(&mut h, &wire);
    assert_eq!((reply.status, reply.text().as_str()), (200, "body"));
}

/// Sends a whole request in one go, the end of the stream with it, drives
/// the carrier once and reads the response.
fn all_at_once(h: &mut Harness, bytes: &[u8]) -> Message {
    let stream = h.open();
    h.client.write_all(stream, bytes);
    h.client.finish(stream).expect("a client finish");
    h.drive();
    h.reply(stream)
}

#[test]
fn a_body_that_will_not_be_taken_is_not_asked_for() {
    let mut h = Harness::new();
    let stream = h.begin(&waiting("/small", "100"));
    let reply = h.reply(stream);
    assert_eq!(reply.status, 413);
    assert_eq!(reply.frames, [frame::HEADERS]);
    assert!(h.script().requests.is_empty());
}

#[test]
fn a_connect_gets_no_interim_response() {
    // The answer to a CONNECT is the handler's, as soon as the head is in.
    let mut h = Harness::new();
    let stream = h.begin(&headers(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/later"),
        ("sec-websocket-version", "13"),
        ("expect", "100-continue"),
    ]));
    assert!(h.read(stream).bytes.is_empty());
    assert_eq!(h.script().paths(), ["/later"]);
}

#[test]
fn other_expectations_are_ignored() {
    let mut h = Harness::new();
    let stream = h.begin(&request(
        "POST",
        "/echo",
        &[("expect", "something-else"), ("content-length", "2")],
    ));
    assert!(h.read(stream).bytes.is_empty());
    h.write(stream, &data(b"ok"));
    h.finish(stream);
    assert_eq!(h.reply(stream).text(), "ok");
}
