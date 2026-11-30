//! Extended CONNECT (RFC 9220): tunnels on request streams.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_h3::H3Config;
use zero_rs_h3::error::*;
use zero_rs_h3::frame;
use zr_gateway::{Carrier, Connection};
use zr_http::{HttpOut, HttpResponse, Version};

/// The payloads of the DATA frames after the response head.
fn tunnel_bytes(inbox: &Inbox) -> Vec<Vec<u8>> {
    let all = frames(&inbox.bytes);
    assert_eq!(all[0].0, frame::HEADERS);
    all[1..]
        .iter()
        .map(|(ty, payload)| {
            assert_eq!(*ty, frame::DATA);
            payload.clone()
        })
        .collect()
}

fn accept(stream: u64) -> HttpOut {
    HttpOut::Tunnel {
        stream,
        response: HttpResponse::new(200),
    }
}

#[test]
fn an_extended_connect_opens_a_tunnel_that_carries_bytes_both_ways() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel?room=1"));

    // The request is complete with its head: the stream stays open.
    let (id, request) = &h.script().requests[0];
    assert_eq!(*id, stream.0);
    assert_eq!(request.version, Version::H3);
    assert_eq!(request.method, "CONNECT");
    assert_eq!(request.protocol, "websocket");
    assert!(request.wants_websocket());
    assert_eq!(request.scheme, "https");
    assert_eq!(request.authority, "example.com");
    assert_eq!(request.path, "/tunnel");
    assert_eq!(request.query, "room=1");
    assert_eq!(request.headers.get_str("sec-websocket-version"), Some("13"));
    assert!(request.body.is_empty());

    // The response is sent as given, with no length, and the stream is open.
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Open);
    let head = message(&inbox.bytes);
    assert_eq!(head.status, 200);
    assert_eq!(
        head.headers,
        [
            ("sec-websocket-protocol".to_string(), "test".to_string()),
            ("date".to_string(), DATE.to_string()),
        ]
    );

    h.write(stream, &data(b"hello"));
    assert_eq!(h.script().tunnel[&stream.0], b"hello");
    assert_eq!(tunnel_bytes(&h.read(stream)), [b"HELLO"]);

    h.write(stream, &data(b"again"));
    h.write(stream, &data(b"and again"));
    assert_eq!(
        tunnel_bytes(&h.read(stream)),
        [&b"HELLO"[..], b"AGAIN", b"AND AGAIN"]
    );

    // The handler ends the tunnel: its side is finished cleanly and the
    // client is asked, without an error, to send no more.
    h.write(stream, &data(b"bye"));
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    assert_eq!(tunnel_bytes(&inbox).last().unwrap(), b"closing");
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.resets(stream).is_empty());
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn tunnel_bytes_sent_along_with_the_request_are_delivered() {
    let mut h = Harness::new();
    let mut wire = connect("/tunnel");
    wire.extend(data(b"first"));
    wire.extend(data(b"second"));
    let stream = h.begin(&wire);
    assert_eq!(h.script().tunnel[&stream.0], b"firstsecond");
    assert_eq!(tunnel_bytes(&h.read(stream)), [&b"FIRST"[..], b"SECOND"]);
}

#[test]
fn a_tunnel_accepted_later_gets_what_the_client_sent_meanwhile() {
    let mut h = Harness::new();
    // The head and some tunnel bytes in one write, then more on their own.
    let mut wire = connect("/later");
    wire.extend(data(b"one"));
    let stream = h.open();
    h.client.write_all(stream, &wire);
    h.drive();
    h.client.write_all(stream, &data(b"two"));
    h.drive();
    h.client.write_all(stream, &data(b"three"));
    h.drive();

    // The handler has the request and has not answered: nothing is
    // delivered, and nothing was sent.
    assert_eq!(h.script().requests.len(), 1);
    assert!(h.script().tunnel.is_empty());
    assert!(h.read(stream).bytes.is_empty());
    // No timer runs for a request that is with the handler.
    assert_eq!(h.carrier.next_timeout(), None);

    h.deliver(vec![accept(stream.0)]);
    assert_eq!(h.script().tunnel[&stream.0], b"onetwothree");
    let inbox = h.read(stream);
    assert_eq!(status_of(&inbox.bytes), 200);
    assert_eq!(tunnel_bytes(&inbox), [&b"ONE"[..], b"TWO", b"THREE"]);
    // And it keeps working.
    h.write(stream, &data(b"four"));
    assert_eq!(tunnel_bytes(&h.read(stream)).last().unwrap(), b"FOUR");
    h.expect_open();
}

#[test]
fn a_tunnel_accepted_later_sees_a_client_that_already_left() {
    let mut h = Harness::new();
    let stream = h.open();
    let mut wire = connect("/later");
    wire.extend(data(b"only this"));
    h.client.write_all(stream, &wire);
    h.client.finish(stream).unwrap();
    h.drive();
    assert!(h.script().closed.is_empty());

    h.deliver(vec![accept(stream.0)]);
    // The bytes arrive, then the handler hears that the client is gone.
    assert_eq!(h.script().tunnel[&stream.0], b"only this");
    assert_eq!(h.script().closed, [stream.0]);
    // What the handler sent before that still goes out, and the stream is
    // finished cleanly.
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    assert_eq!(tunnel_bytes(&inbox), [b"ONLY THIS"]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn a_connect_that_is_refused_gets_an_ordinary_response() {
    let mut h = Harness::new();
    let mut wire = connect("/refuse");
    wire.extend(data(b"never read"));
    let stream = h.begin(&wire);
    let reply = h.reply(stream);
    assert_eq!(reply.status, 403);
    assert_eq!(reply.header("content-length"), Some("14"));
    assert_eq!(reply.text(), "no tunnel here");
    // The client is asked to stop sending; that is not an error.
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.resets(stream).is_empty());
    assert!(h.script().tunnel.is_empty());
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn a_connect_may_be_answered_with_a_streamed_response() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/stream"));
    let reply = h.reply(stream);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), None);
    assert_eq!(reply.text(), "first;second;third");
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_successful_response_to_connect_never_has_a_length() {
    let mut h = Harness::new();
    // The handler answers 200 with a whole response instead of a tunnel.
    let stream = h.begin(&connect("/hello"));
    let reply = h.reply(stream);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), None);
    assert_eq!(reply.text(), "hello");
}

#[test]
fn a_connect_without_a_protocol_is_handed_over_as_it_is() {
    let mut h = Harness::new();
    let stream = h.begin(&headers(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
    ]));
    let (_, request) = &h.script().requests[0];
    assert_eq!(request.method, "CONNECT");
    assert_eq!(request.protocol, "");
    assert_eq!(request.authority, "example.com:443");
    assert_eq!(request.path, "");
    // The script knows no such path.
    assert_eq!(h.reply(stream).status, 404);
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
}

#[test]
fn the_client_closing_its_side_ends_the_tunnel() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.write(stream, &data(b"last words"));
    h.finish(stream);
    assert_eq!(h.script().closed, [stream.0]);
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    assert_eq!(tunnel_bytes(&inbox), [b"LAST WORDS"]);
    assert!(h.resets(stream).is_empty() && h.stops(stream).is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    // The handler was told once, and what it says afterwards is ignored.
    h.deliver(vec![HttpOut::Data {
        stream: stream.0,
        data: Bytes::from_static(b"too late"),
    }]);
    assert_eq!(h.script().closed, [stream.0]);
    h.expect_open();
}

#[test]
fn output_still_waiting_when_the_client_closes_its_side_is_sent_first() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    assert_eq!(h.read(stream).tail, Tail::Open);
    h.client.set_window(100);
    h.write(stream, &data(b"flood 5000"));
    h.finish(stream);
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(h.carrier.open_requests(), 1);
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Finished);
    assert_eq!(tunnel_bytes(&inbox).concat(), pattern(5000));
    assert_eq!(h.carrier.open_requests(), 0);
}

#[test]
fn the_client_resetting_a_tunnel_closes_the_exchange() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.write(stream, &data(b"hello"));
    h.client.reset(stream, H3_REQUEST_CANCELLED);
    h.drive();
    assert_eq!(h.script().closed, [stream.0]);
    // The other direction is reset too.
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
    // Once only.
    h.drive();
    assert_eq!(h.script().closed, [stream.0]);
}

#[test]
fn the_client_refusing_to_read_a_tunnel_closes_the_exchange() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.client.stop(stream, H3_REQUEST_CANCELLED);
    h.drive();
    assert_eq!(h.script().closed, [stream.0]);
    // The code the client gave is the code of the reset, and the client is
    // asked to stop sending as well.
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.stops(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn a_handler_can_abandon_a_tunnel() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.write(stream, &data(b"abort"));
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.stops(stream), [H3_REQUEST_CANCELLED]);
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn tunnel_bytes_arrive_whatever_way_the_frames_are_cut() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    let mut wire = data(b"hello");
    wire.extend(frame_of(0x21, b"grease"));
    wire.extend(data(&pattern(300)));
    wire.extend(data(b""));
    for byte in &wire {
        h.write(stream, std::slice::from_ref(byte));
    }
    let mut expected = b"hello".to_vec();
    expected.extend(pattern(300));
    assert_eq!(h.script().tunnel[&stream.0], expected);
    // Each piece was answered as it came.
    let inbox = h.read(stream);
    assert_eq!(tunnel_bytes(&inbox).concat(), expected.to_ascii_uppercase());
    h.expect_open();
}

#[test]
fn a_tunnel_carries_more_than_a_window_in_both_directions() {
    let mut h = Harness::new();
    h.client.set_window(700);
    let stream = h.begin(&connect("/tunnel"));
    assert_eq!(h.read(stream).tail, Tail::Open);
    // Towards the server, the client writes as the carrier makes room. The
    // script sends every piece back, and none of that is read meanwhile.
    let big = pattern(20_000);
    h.write(stream, &data(&big));
    assert_eq!(h.script().tunnel[&stream.0], big);
    // Then far more than the window in one piece.
    h.write(stream, &data(b"flood 30000"));
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Open);
    let mut expected = big.to_ascii_uppercase();
    expected.extend(pattern(30_000));
    assert_eq!(tunnel_bytes(&inbox).concat(), expected);
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn a_tunnel_whose_client_stops_reading_is_cut_off() {
    let config = H3Config {
        max_pending_output: 10_000,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    h.client.set_window(1000);
    let stream = h.begin(&connect("/tunnel"));
    assert_eq!(h.read(stream).tail, Tail::Open);

    // Within the limit: it waits for the client.
    h.write(stream, &data(b"flood 9000"));
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 1);
    assert!(h.resets(stream).is_empty());

    // Beyond it: the exchange is abandoned and the handler told.
    h.write(stream, &data(b"flood 9000"));
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.stops(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
    // The connection is fine.
    h.client.set_window(64 * 1024);
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn a_streamed_body_whose_client_stops_reading_is_cut_off() {
    let config = H3Config {
        max_pending_output: 4096,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    h.client.set_window(100);
    let stream = h.send(&get("/events"));
    let mut sent = 0;
    while h.script().closed.is_empty() {
        h.deliver(vec![HttpOut::Data {
            stream: stream.0,
            data: Bytes::from(vec![b'e'; 500]),
        }]);
        sent += 500;
        assert!(sent <= 6000, "nothing bounded the output");
    }
    assert!(sent > 4096);
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    // More for the same stream is ignored.
    h.deliver(vec![HttpOut::Data {
        stream: stream.0,
        data: Bytes::from_static(b"more"),
    }]);
    assert_eq!(h.script().closed, [stream.0]);
    h.expect_open();
}

#[test]
fn only_data_frames_are_allowed_in_a_tunnel() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.write(stream, &headers(&[("x-trailer", "1")]));
    h.expect_connection_error(H3_FRAME_UNEXPECTED);
    // The connection went away under the tunnel.
    assert_eq!(h.script().closed, [stream.0]);
}

#[test]
fn a_tunnel_that_ends_inside_a_frame_is_a_frame_error() {
    let mut h = Harness::new();
    let stream = h.begin(&connect("/tunnel"));
    h.write(stream, &data(b"whole")[..4]);
    h.finish(stream);
    h.expect_connection_error(H3_FRAME_ERROR);
    assert_eq!(h.script().closed, [stream.0]);
}

#[test]
fn a_request_for_a_protocol_that_is_not_a_connect_is_malformed() {
    let mut h = Harness::new();
    let stream = h.begin(&headers(&[
        (":method", "GET"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/tunnel"),
    ]));
    assert_eq!(h.resets(stream), [H3_MESSAGE_ERROR]);
    assert_eq!(h.stops(stream), [H3_MESSAGE_ERROR]);
    assert!(h.script().requests.is_empty());
    h.expect_open();
}
