//! A request the handler turns down at its head: the answer comes before
//! any of the body is looked at, with no `100 Continue`, and the carrier
//! reads no more of the body than came with the head.

mod support;

use support::{Harness, Tail, ok};
use zr_gateway::{Carrier, Connection, StreamId};

/// The most the carrier reads at once, and so the most of a body that can
/// have come in with a head.
const READ_CHUNK: usize = 8 * 1024;

/// How many unread bytes the connection holds for the carrier.
const WINDOW: usize = 64 * 1024;

#[test]
fn a_request_turned_down_at_its_head_is_answered_with_no_100_continue_and_its_body_is_left_unread()
{
    let mut h = Harness::new();
    let head = "POST /private HTTP/1.1\r\nHost: h\r\ncontent-length: 1000000\r\n\
                expect: 100-continue\r\n\r\n";
    // The head, and as much of the body as the connection holds.
    let mut sent = head.as_bytes().to_vec();
    sent.resize(WINDOW, b'x');
    h.send(&sent);
    let (got, tail) = h.recv_tail();
    let got = String::from_utf8(got).unwrap();
    assert!(got.starts_with("HTTP/1.1 401 "), "{got}");
    assert!(got.contains("\r\nwww-authenticate: Bearer\r\n"), "{got}");
    assert!(got.contains("\r\nconnection: close\r\n"), "{got}");
    assert!(got.ends_with("\r\n\r\nwho are you?\n"), "{got}");
    assert!(!got.contains(" 100 "), "{got}");
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.script().heads.len(), 1);
    assert!(h.script().requests.is_empty());
    assert_eq!(h.gateway.budget.used(), 0);
    // The client can now add only what the carrier took off the
    // connection: the head and at most one read past it.
    let more = h.client.write(StreamId::SINGLE, &[b'x'; WINDOW]).unwrap();
    assert!(more <= head.len() + READ_CHUNK, "{more}");
}

#[test]
fn a_request_with_no_body_turned_down_at_its_head_leaves_the_connection_open() {
    let mut h = Harness::new();
    let got = h.roundtrip("GET /private HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(got.starts_with("HTTP/1.1 401 "), "{got}");
    assert!(!got.contains("connection: close"), "{got}");
    assert!(got.ends_with("\r\n\r\nwho are you?\n"), "{got}");
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    assert_eq!(h.script().heads.len(), 2);
}

#[test]
fn a_head_request_turned_down_at_its_head_is_answered_with_no_content() {
    let mut h = Harness::new();
    let got = h.roundtrip("HEAD /private HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(got.starts_with("HTTP/1.1 401 "), "{got}");
    assert!(got.ends_with("\r\n\r\n"), "{got}");
    assert!(!got.contains("who are you?"), "{got}");
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
}

#[test]
fn a_request_let_through_at_its_head_is_told_to_continue_and_handed_over() {
    let mut h = Harness::new();
    h.send(
        "POST /echo HTTP/1.1\r\nHost: h\r\ncontent-length: 5\r\n\
         expect: 100-continue\r\n\r\n",
    );
    assert_eq!(h.recv(), b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(h.roundtrip("hello"), ok("hello"));
    assert_eq!(h.script().heads.len(), 1);
    assert_eq!(h.script().requests.len(), 1);
}
