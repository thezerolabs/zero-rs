//! A request the handler turns down at its head: the answer comes before
//! any of the body is looked at, with no `100 Continue`, and the client is
//! asked to stop sending the rest.

mod support;

use support::*;
use zero_rs_h3::error::H3_NO_ERROR;
use zero_rs_h3::frame;
use zr_gateway::{Connection, StreamId};

/// Sends a request with its end, as one packet brings a request with no
/// content, and only then drives the carrier.
fn whole(h: &mut Harness, bytes: &[u8]) -> StreamId {
    let stream = h.open();
    assert_eq!(h.client.write(stream, bytes), Ok(bytes.len()));
    h.client.finish(stream).unwrap();
    h.drive();
    stream
}

#[test]
fn a_request_turned_down_at_its_head_is_answered_and_the_client_asked_to_stop() {
    let mut h = Harness::new();
    let mut bytes = request(
        "POST",
        "/private",
        &[("content-length", "1000000"), ("expect", "100-continue")],
    );
    bytes.extend_from_slice(&data(&[b'x'; 40_000]));
    let stream = h.begin(&bytes);
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    let got = message(&inbox.bytes);
    assert_eq!(got.status, 401);
    assert_eq!(got.header("www-authenticate"), Some("Bearer"));
    assert_eq!(got.text(), "who are you?\n");
    // One head: no interim response came first.
    assert_eq!(
        got.frames
            .iter()
            .filter(|ty| **ty == frame::HEADERS)
            .count(),
        1
    );
    assert_eq!(h.stops(stream), vec![H3_NO_ERROR]);
    assert_eq!(h.script().heads, vec![stream.0]);
    assert!(h.script().requests.is_empty());
    assert_eq!(h.gateway.budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_request_let_through_at_its_head_is_handed_over() {
    let mut h = Harness::new();
    let got = h.roundtrip(&request("GET", "/hello", &[]));
    assert_eq!(got.status, 200);
    assert_eq!(h.script().heads.len(), 1);
    assert_eq!(h.script().requests.len(), 1);
}

#[test]
fn a_request_with_no_body_turned_down_at_its_head_is_answered() {
    let mut h = Harness::new();
    let stream = whole(&mut h, &request("GET", "/private", &[]));
    let got = h.reply(stream);
    assert_eq!(got.status, 401);
    assert_eq!(got.text(), "who are you?\n");
    assert_eq!(h.script().heads, vec![stream.0]);
    assert!(h.script().requests.is_empty());
    h.expect_open();
}

#[test]
fn a_head_request_turned_down_at_its_head_is_answered_with_no_content() {
    let mut h = Harness::new();
    let stream = whole(&mut h, &request("HEAD", "/private", &[]));
    let got = h.reply(stream);
    assert_eq!(got.status, 401);
    assert_eq!(got.text(), "");
    h.expect_open();
}
