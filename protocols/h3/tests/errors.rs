//! What a client can do wrong, and the error code each mistake gets.
//!
//! A connection error closes the connection: the client sees `Closed` with
//! the code. A stream error resets the response side of one stream and, if
//! the client may still be sending, asks it to stop: the client sees `Reset`
//! and `Stopped` with the code, and the connection goes on.

mod support;

use support::*;
use zero_rs_h3::H3Config;
use zero_rs_h3::error::*;
use zero_rs_h3::frame::{self, stream_type};
use zr_gateway::{Carrier, Connection, StreamId, StreamKind};

/// A connection on which the carrier has opened its control stream and the
/// client has opened nothing.
fn fresh() -> Harness {
    let mut h = Harness::bare(H3Config::default());
    h.drive();
    h
}

/// Sends `wire` on a new request stream of a connection that is set up,
/// finishing the stream or leaving it open.
fn after(wire: &[u8], finish: bool) -> (Harness, StreamId) {
    let mut h = Harness::new();
    let stream = h.open();
    h.write(stream, wire);
    if finish {
        h.finish(stream);
    }
    (h, stream)
}

/// Checks that one stream was abandoned with `code` and that the connection
/// is none the worse for it.
fn expect_stream_error(h: &mut Harness, stream: StreamId, code: u64, stopped: bool) {
    assert_eq!(
        h.resets(stream)
            .iter()
            .map(|&code| name(code))
            .collect::<Vec<_>>(),
        [name(code)]
    );
    assert_eq!(h.resets(stream), [code]);
    if stopped {
        assert_eq!(h.stops(stream), [code]);
    } else {
        assert!(h.stops(stream).is_empty());
    }
    assert_eq!(h.read(stream).tail, Tail::Reset(code));
    assert_eq!(h.carrier.open_requests(), 0);
    assert!(h.script().closed.is_empty());
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

// The control stream.

#[test]
fn a_control_stream_that_does_not_start_with_settings() {
    let firsts = [
        frame_of(frame::GOAWAY, &int(0)),
        frame_of(frame::MAX_PUSH_ID, &int(4)),
        frame_of(frame::CANCEL_PUSH, &int(0)),
        frame_of(0x21, b"grease"),
        data(b"x"),
        headers(&[(":method", "GET")]),
        // The frame header is enough to tell.
        vec![0x07, 0x01],
        vec![0x21, 0x00],
    ];
    for first in firsts {
        let mut h = fresh();
        let control = h.open_uni(stream_type::CONTROL);
        h.expect_open();
        h.write(control, &first);
        h.expect_connection_error(H3_MISSING_SETTINGS);
    }
}

#[test]
fn a_second_settings_frame() {
    let mut h = Harness::new();
    let control = h.control.unwrap();
    h.write(control, &settings(&[]));
    h.expect_connection_error(H3_FRAME_UNEXPECTED);
}

#[test]
fn frames_that_do_not_belong_on_the_control_stream() {
    let wrong = [
        data(b"x"),
        headers(&[(":method", "GET")]),
        frame_of(frame::PUSH_PROMISE, &int(0)),
        // The frame types HTTP/2 had and HTTP/3 does not.
        frame_of(0x02, b"\0\0\0\0\0"),
        frame_of(0x06, b"\0\0\0\0\0\0\0\0"),
        frame_of(0x08, b"\0\0\0\0"),
        frame_of(0x09, b""),
    ];
    for frame in wrong {
        let mut h = Harness::new();
        let control = h.control.unwrap();
        h.write(control, &frame);
        h.expect_connection_error(H3_FRAME_UNEXPECTED);
    }
}

#[test]
fn settings_that_http2_had_and_http3_does_not() {
    for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
        let mut h = fresh();
        let control = h.open_uni(stream_type::CONTROL);
        h.write(control, &settings(&[(0x06, 1000), (id, 1)]));
        h.expect_connection_error(H3_SETTINGS_ERROR);
        assert_eq!(h.carrier.peer_settings(), None);
    }
}

#[test]
fn settings_that_are_repeated_or_out_of_range() {
    let wrong = [
        settings(&[(0x06, 1000), (0x06, 1000)]),
        settings(&[(0x01, 0), (0x07, 0), (0x01, 0)]),
        settings(&[(0x08, 2)]),
    ];
    for frame in wrong {
        let mut h = fresh();
        let control = h.open_uni(stream_type::CONTROL);
        h.write(control, &frame);
        h.expect_connection_error(H3_SETTINGS_ERROR);
    }
}

#[test]
fn a_settings_frame_that_ends_inside_a_setting() {
    let wrong = [
        // An identifier without a value.
        frame_of(frame::SETTINGS, &[0x06]),
        // A value cut in the middle.
        frame_of(frame::SETTINGS, &[0x06, 0x80, 0x01]),
        // An identifier cut in the middle.
        frame_of(frame::SETTINGS, &[0x01, 0x00, 0x40]),
    ];
    for frame in wrong {
        let mut h = fresh();
        let control = h.open_uni(stream_type::CONTROL);
        h.write(control, &frame);
        h.expect_connection_error(H3_FRAME_ERROR);
    }
}

#[test]
fn a_second_control_stream() {
    let mut h = Harness::new();
    h.open_uni(stream_type::CONTROL);
    h.expect_connection_error(H3_STREAM_CREATION_ERROR);
}

#[test]
fn closing_the_control_stream() {
    let mut h = Harness::new();
    let control = h.control.unwrap();
    h.finish(control);
    h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);

    let mut h = Harness::new();
    let control = h.control.unwrap();
    h.client.reset(control, H3_NO_ERROR);
    h.drive();
    h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);

    // Before its settings have arrived, too.
    let mut h = fresh();
    let control = h.open_uni(stream_type::CONTROL);
    h.finish(control);
    h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn refusing_to_read_the_servers_control_stream() {
    let mut h = Harness::new();
    h.client.stop(StreamId(3), H3_NO_ERROR);
    h.drive();
    h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn the_push_frames_a_client_may_send_to_a_server_that_never_pushes() {
    // MAX_PUSH_ID is accepted and may only go up.
    let mut h = Harness::new();
    let control = h.control.unwrap();
    h.write(control, &frame_of(frame::MAX_PUSH_ID, &int(10)));
    h.write(control, &frame_of(frame::MAX_PUSH_ID, &int(10)));
    h.write(control, &frame_of(frame::MAX_PUSH_ID, &int(300)));
    h.expect_open();
    h.write(control, &frame_of(frame::MAX_PUSH_ID, &int(299)));
    h.expect_connection_error(H3_ID_ERROR);

    // No push was ever promised, so there is none to cancel.
    for id in [0, 5, 11] {
        let mut h = Harness::new();
        let control = h.control.unwrap();
        h.write(control, &frame_of(frame::MAX_PUSH_ID, &int(10)));
        h.write(control, &frame_of(frame::CANCEL_PUSH, &int(id)));
        h.expect_connection_error(H3_ID_ERROR);
    }
}

#[test]
fn a_goaway_from_the_client_is_noted_and_may_only_go_down() {
    let mut h = Harness::new();
    let control = h.control.unwrap();
    assert_eq!(h.carrier.peer_goaway(), None);
    h.write(control, &frame_of(frame::GOAWAY, &int(8)));
    assert_eq!(h.carrier.peer_goaway(), Some(8));
    h.write(control, &frame_of(frame::GOAWAY, &int(8)));
    h.write(control, &frame_of(frame::GOAWAY, &int(0)));
    assert_eq!(h.carrier.peer_goaway(), Some(0));
    h.expect_open();
    // The client may go on making requests; it only promised to take no
    // pushes.
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
    h.write(control, &frame_of(frame::GOAWAY, &int(1)));
    h.expect_connection_error(H3_ID_ERROR);
}

#[test]
fn control_frames_whose_length_is_not_that_of_their_one_integer() {
    let wrong = [
        frame_of(frame::GOAWAY, b""),
        frame_of(frame::GOAWAY, &[0x00, 0x00]),
        // A two-byte integer in a frame of three bytes.
        frame_of(frame::GOAWAY, &[0x40, 0x00, 0x00]),
        // A two-byte integer in a frame of one byte.
        frame_of(frame::MAX_PUSH_ID, &[0x40]),
        frame_of(frame::MAX_PUSH_ID, b""),
        frame_of(frame::CANCEL_PUSH, b""),
        frame_of(frame::CANCEL_PUSH, &[0x01, 0x02, 0x03]),
    ];
    for frame in wrong {
        let mut h = Harness::new();
        let control = h.control.unwrap();
        h.write(control, &frame);
        h.expect_connection_error(H3_FRAME_ERROR);
    }
}

// The QPACK streams.

#[test]
fn the_only_encoder_instruction_allowed_is_a_capacity_of_zero() {
    let mut h = Harness::bare(H3Config::default());
    h.drive();
    let encoder = h.open_uni(stream_type::QPACK_ENCODER);
    // Set Dynamic Table Capacity, 0, as often as the client likes.
    h.write(encoder, &[0x20]);
    h.write(encoder, &[0x20, 0x20]);
    h.expect_open();

    let wrong: [&[u8]; 6] = [
        // Set Dynamic Table Capacity, 1.
        &[0x21],
        // Set Dynamic Table Capacity, 4096.
        &[0x3f, 0xe1, 0x1f],
        // Insert With Name Reference: static entry 0, value "a".
        &[0xc0, 0x01, b'a'],
        // Insert With Name Reference: dynamic entry 0.
        &[0x80, 0x00],
        // Insert With Literal Name: "a", "b".
        &[0x41, b'a', 0x01, b'b'],
        // Duplicate, entry 0.
        &[0x00],
    ];
    for instruction in wrong {
        let mut h = Harness::bare(H3Config::default());
        h.drive();
        let encoder = h.open_uni(stream_type::QPACK_ENCODER);
        h.write(encoder, instruction);
        h.expect_connection_error(QPACK_ENCODER_STREAM_ERROR);
    }
}

#[test]
fn decoder_instructions_about_a_table_that_was_never_used() {
    let mut h = Harness::new();
    let decoder = StreamId(10);
    // Stream Cancellation says only that a stream's fields were dropped.
    h.write(decoder, &[0x40]);
    h.write(decoder, &[0x7f, 0x80, 0x01]);
    h.expect_open();

    let wrong: [&[u8]; 4] = [
        // Section Acknowledgment for stream 0, and for stream 4.
        &[0x80],
        &[0x84],
        // Insert Count Increment by 1, and by 0.
        &[0x01],
        &[0x00],
    ];
    for instruction in wrong {
        let mut h = Harness::new();
        h.write(StreamId(10), instruction);
        h.expect_connection_error(QPACK_DECODER_STREAM_ERROR);
    }
}

#[test]
fn closing_a_qpack_stream() {
    for stream in [StreamId(6), StreamId(10)] {
        let mut h = Harness::new();
        h.finish(stream);
        h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);

        let mut h = Harness::new();
        h.client.reset(stream, H3_NO_ERROR);
        h.drive();
        h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);
    }
}

#[test]
fn a_second_qpack_stream_of_either_kind() {
    for ty in [stream_type::QPACK_ENCODER, stream_type::QPACK_DECODER] {
        let mut h = Harness::new();
        h.open_uni(ty);
        h.expect_connection_error(H3_STREAM_CREATION_ERROR);
    }
}

// Other one-way streams.

#[test]
fn a_push_stream_from_a_client() {
    let mut h = Harness::new();
    h.open_uni(stream_type::PUSH);
    h.expect_connection_error(H3_STREAM_CREATION_ERROR);
}

#[test]
fn many_streams_that_never_say_what_they_are() {
    let mut h = Harness::new();
    for _ in 0..16 {
        h.client.open(StreamKind::Uni).unwrap();
        h.drive();
    }
    h.expect_open();
    h.client.open(StreamKind::Uni).unwrap();
    h.drive();
    h.expect_connection_error(H3_EXCESSIVE_LOAD);
}

#[test]
fn streams_that_say_what_they_are_do_not_count_towards_that() {
    let mut h = Harness::new();
    for _ in 0..200 {
        let stream = h.open_uni(0x21);
        assert_eq!(h.stops(stream), [H3_STREAM_CREATION_ERROR]);
        let silent = h.client.open(StreamKind::Uni).unwrap();
        h.client.finish(silent).unwrap();
        h.drive();
    }
    h.expect_open();
}

// Frames on request streams.

#[test]
fn http2_frame_types_on_a_request_stream() {
    for ty in [0x02, 0x06, 0x08, 0x09] {
        // Before the head, after it, and after the body.
        let mut placed = vec![frame_of(ty, b"")];
        let mut wire = get("/later");
        wire.extend(frame_of(ty, b"\0\0\0\0\0"));
        placed.push(wire);
        let mut wire = request("POST", "/later", &[]);
        wire.extend(data(b"body"));
        wire.extend(frame_of(ty, b""));
        placed.push(wire);
        for wire in placed {
            let (mut h, _) = after(&wire, false);
            h.expect_connection_error(H3_FRAME_UNEXPECTED);
            assert!(h.script().requests.is_empty());
        }
    }
}

#[test]
fn control_frames_on_a_request_stream() {
    let wrong = [
        frame_of(frame::CANCEL_PUSH, &int(0)),
        settings(&[]),
        frame_of(frame::GOAWAY, &int(0)),
        frame_of(frame::MAX_PUSH_ID, &int(0)),
        frame_of(frame::PUSH_PROMISE, &int(0)),
    ];
    for frame in wrong {
        let (mut h, _) = after(&frame, false);
        h.expect_connection_error(H3_FRAME_UNEXPECTED);

        let mut wire = get("/later");
        wire.extend(&frame);
        let (mut h, _) = after(&wire, false);
        h.expect_connection_error(H3_FRAME_UNEXPECTED);
    }
}

#[test]
fn frames_out_of_order_on_a_request_stream() {
    // DATA before the head.
    let (mut h, _) = after(&data(b"x"), false);
    h.expect_connection_error(H3_FRAME_UNEXPECTED);
    // The same with nothing in it: the header is enough.
    let (mut h, _) = after(&data(b""), false);
    h.expect_connection_error(H3_FRAME_UNEXPECTED);

    // DATA after the trailers.
    let mut wire = request("POST", "/later", &[]);
    wire.extend(data(b"body"));
    wire.extend(headers(&[("x-trailer", "1")]));
    let mut bad = wire.clone();
    bad.extend(data(b"more"));
    let (mut h, _) = after(&bad, false);
    h.expect_connection_error(H3_FRAME_UNEXPECTED);

    // HEADERS after the trailers.
    let mut bad = wire.clone();
    bad.extend(headers(&[("x-more", "1")]));
    let (mut h, _) = after(&bad, false);
    h.expect_connection_error(H3_FRAME_UNEXPECTED);
    assert!(h.script().requests.is_empty());
}

#[test]
fn a_request_stream_that_ends_inside_a_frame() {
    let mut whole = request("POST", "/later", &[]);
    let head = whole.len();
    whole.extend(data(b"some body"));
    whole.extend(frame_of(0x21, b"grease"));
    whole.extend(headers(&[("x-trailer", "1")]));
    // The lengths at which the stream ends between two frames.
    let boundaries = [0, head, head + 11, head + 19, whole.len()];
    for cut in 1..whole.len() {
        if boundaries.contains(&cut) {
            continue;
        }
        let (mut h, _) = after(&whole[..cut], true);
        h.expect_connection_error(H3_FRAME_ERROR);
        assert!(h.script().requests.is_empty(), "cut at {cut}");
    }
    // A frame type alone, and half of a two-byte type.
    for wire in [&[0x01u8][..], &[0x40], &[0x21, 0x40]] {
        let (mut h, _) = after(wire, true);
        h.expect_connection_error(H3_FRAME_ERROR);
    }
}

#[test]
fn a_request_stream_that_ends_without_a_request() {
    // Nothing at all, and nothing but frames that are ignored.
    for wire in [Vec::new(), frame_of(0x21, b"grease")] {
        let mut h = Harness::new();
        let stream = h.open();
        h.client.write_all(stream, &wire);
        h.finish(stream);
        expect_stream_error(&mut h, stream, H3_REQUEST_INCOMPLETE, false);
        assert!(h.script().requests.iter().all(|(id, _)| *id != stream.0));
    }
}

// Requests that are not well formed.

#[test]
fn malformed_requests_are_stream_errors() {
    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/hello"),
    ];
    let with = |extra: &[(&'static str, &'static str)]| {
        let mut fields = base.to_vec();
        fields.extend_from_slice(extra);
        fields
    };
    let without = |name: &str| -> Vec<(&'static str, &'static str)> {
        base.iter().copied().filter(|(n, _)| *n != name).collect()
    };
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("no fields at all", vec![]),
        ("no method", without(":method")),
        ("no scheme", without(":scheme")),
        ("no path", without(":path")),
        ("no authority", without(":authority")),
        ("an empty path", {
            let mut fields = without(":path");
            fields.push((":path", ""));
            fields
        }),
        ("a path that is not one", {
            let mut fields = without(":path");
            fields.push((":path", "hello"));
            fields
        }),
        ("a method twice", {
            let mut fields = base.to_vec();
            fields.insert(1, (":method", "GET"));
            fields
        }),
        ("a response pseudo-header field", {
            let mut fields = base.to_vec();
            fields.push((":status", "200"));
            fields
        }),
        ("an unknown pseudo-header field", {
            let mut fields = base.to_vec();
            fields.push((":version", "3"));
            fields
        }),
        (
            "a pseudo-header field after a field",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                ("accept", "*/*"),
                (":authority", "example.com"),
                (":path", "/hello"),
            ],
        ),
        ("an uppercase name", with(&[("Accept", "*/*")])),
        ("a name with a space", with(&[("x y", "1")])),
        ("an empty name", with(&[("", "1")])),
        ("a line feed in a value", with(&[("x-a", "1\n2")])),
        ("a NUL in a value", with(&[("x-a", "1\u{0}2")])),
        ("connection", with(&[("connection", "close")])),
        ("keep-alive", with(&[("keep-alive", "timeout=5")])),
        ("proxy-connection", with(&[("proxy-connection", "close")])),
        (
            "transfer-encoding",
            with(&[("transfer-encoding", "chunked")]),
        ),
        ("upgrade", with(&[("upgrade", "websocket")])),
        ("te other than trailers", with(&[("te", "gzip")])),
        ("a host that disagrees", with(&[("host", "example.org")])),
        (
            "a length that is no number",
            with(&[("content-length", "ten")]),
        ),
        ("a negative length", with(&[("content-length", "-1")])),
        (
            "lengths that disagree",
            with(&[("content-length", "1"), ("content-length", "2")]),
        ),
        (
            "a length too large to count",
            with(&[("content-length", "99999999999999999999999")]),
        ),
        (
            "a protocol without CONNECT",
            vec![
                (":method", "GET"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/hello"),
            ],
        ),
        (
            "a CONNECT with a path and no protocol",
            vec![
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/hello"),
            ],
        ),
        (
            "a CONNECT without an authority",
            vec![(":method", "CONNECT")],
        ),
        (
            "an extended CONNECT without a path",
            vec![
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ],
        ),
    ];
    for (what, fields) in cases {
        let mut h = Harness::new();
        let stream = h.begin(&headers(&fields));
        assert_eq!(h.resets(stream), [H3_MESSAGE_ERROR], "{what}");
        assert_eq!(h.stops(stream), [H3_MESSAGE_ERROR], "{what}");
        assert!(h.script().requests.is_empty(), "{what}");
        assert!(h.script().closed.is_empty(), "{what}");
        assert_eq!(h.carrier.open_requests(), 0, "{what}");
        h.expect_open();
        // The connection goes on.
        assert_eq!(h.roundtrip(&get("/hello")).text(), "hello", "{what}");
    }
}

#[test]
fn te_trailers_is_the_one_te_allowed() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&request("GET", "/hello", &[("te", "trailers")]));
    assert_eq!(reply.status, 200);
}

#[test]
fn a_body_shorter_than_its_declared_length() {
    let mut wire = request("POST", "/echo", &[("content-length", "10")]);
    wire.extend(data(b"only 6"));
    let (mut h, stream) = after(&wire, true);
    // The client has finished, so there is nothing to ask it to stop.
    expect_stream_error(&mut h, stream, H3_MESSAGE_ERROR, false);
    assert_eq!(h.script().paths(), ["/hello"]);
}

#[test]
fn a_body_longer_than_its_declared_length() {
    let mut wire = request("POST", "/echo", &[("content-length", "4")]);
    wire.extend(data(b"four"));
    wire.extend(data(b"!"));
    let (mut h, stream) = after(&wire, false);
    expect_stream_error(&mut h, stream, H3_MESSAGE_ERROR, true);
    assert_eq!(h.script().paths(), ["/hello"]);
}

#[test]
fn a_declared_length_with_no_body_at_all() {
    let (mut h, stream) = after(&request("POST", "/echo", &[("content-length", "1")]), true);
    expect_stream_error(&mut h, stream, H3_MESSAGE_ERROR, false);
}

#[test]
fn trailers_that_are_not_well_formed() {
    let wrong: [&[(&str, &str)]; 4] = [
        &[(":path", "/again")],
        &[("X-Upper", "1")],
        &[("connection", "close")],
        &[("x-a", "1\r\n2")],
    ];
    for trailers in wrong {
        let mut wire = request("POST", "/echo", &[]);
        wire.extend(data(b"body"));
        wire.extend(headers(trailers));
        let (mut h, stream) = after(&wire, false);
        expect_stream_error(&mut h, stream, H3_MESSAGE_ERROR, true);
        assert_eq!(h.script().paths(), ["/hello"]);
    }
}

// Field sections that cannot be decoded.

#[test]
fn field_sections_that_need_a_dynamic_table() {
    let sections: [(&str, &[u8]); 7] = [
        ("a Required Insert Count of one", &[0x01, 0x00, 0xd1]),
        ("a negative Base", &[0x00, 0x80, 0xd1]),
        ("an indexed line in the dynamic table", &[0x00, 0x00, 0x80]),
        ("an indexed line past the Base", &[0x00, 0x00, 0x10]),
        (
            "a name in the dynamic table",
            &[0x00, 0x00, 0x40, 0x01, b'x'],
        ),
        ("a name past the Base", &[0x00, 0x00, 0x00, 0x01, b'x']),
        (
            "a dynamic line after valid ones",
            &[0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x81],
        ),
    ];
    for (what, section) in sections {
        let (mut h, _) = after(&frame_of(frame::HEADERS, section), false);
        assert_eq!(
            h.closed().map(|(code, _)| name(code)),
            Some("QPACK_DECOMPRESSION_FAILED"),
            "{what}"
        );
        h.expect_connection_error(QPACK_DECOMPRESSION_FAILED);
        assert!(h.script().requests.is_empty());
    }
}

#[test]
fn field_sections_that_are_not_valid() {
    let sections: [(&str, &[u8]); 8] = [
        ("an empty section", &[]),
        ("half a prefix", &[0x00]),
        ("a static index past the table", &[0x00, 0x00, 0xff, 36]),
        (
            "a static name past the table",
            &[0x00, 0x00, 0x5f, 84, 0x01, b'x'],
        ),
        ("a line without its value", &[0x00, 0x00, 0x51]),
        ("a value cut short", &[0x00, 0x00, 0x51, 0x05, b'/']),
        (
            "a name whose Huffman padding is zeros",
            &[0x00, 0x00, 0x29, 0x00, 0x01, b'x'],
        ),
        (
            "a value of Huffman padding alone",
            &[0x00, 0x00, 0x51, 0x82, 0xff, 0xff],
        ),
    ];
    for (what, section) in sections {
        let (mut h, _) = after(&frame_of(frame::HEADERS, section), false);
        assert_eq!(
            h.closed().map(|(code, _)| name(code)),
            Some("QPACK_DECOMPRESSION_FAILED"),
            "{what}"
        );
        h.expect_connection_error(QPACK_DECOMPRESSION_FAILED);
    }
}

#[test]
fn a_number_too_large_to_decode_fails_only_its_stream() {
    // An index, and the length of a string, of more than 62 bits.
    let sections: [&[u8]; 2] = [
        &[
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ],
        &[
            0x00, 0x00, 0x51, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    for section in sections {
        let (mut h, stream) = after(&frame_of(frame::HEADERS, section), false);
        expect_stream_error(&mut h, stream, QPACK_DECOMPRESSION_FAILED, true);
    }
}

#[test]
fn trailers_that_cannot_be_decoded_are_as_fatal_as_a_head() {
    let mut wire = request("POST", "/echo", &[]);
    wire.extend(frame_of(frame::HEADERS, &[0x02, 0x00, 0x80]));
    let (mut h, _) = after(&wire, false);
    h.expect_connection_error(QPACK_DECOMPRESSION_FAILED);
}

// Requests that are too large.

#[test]
fn a_body_over_the_handlers_limit_is_answered_413() {
    // Declared too large: answered before any of it arrives.
    let mut h = Harness::new();
    let stream = h.begin(&request("POST", "/small", &[("content-length", "9")]));
    let reply = h.reply(stream);
    assert_eq!(reply.status, 413);
    assert_eq!(
        reply.headers,
        [
            ("content-length".to_string(), "0".to_string()),
            ("date".to_string(), DATE.to_string()),
        ]
    );
    assert_eq!(reply.frames, [frame::HEADERS]);
    // The client is asked to stop sending, which is not an error.
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.resets(stream).is_empty());
    assert!(h.script().requests.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();

    // Not declared: answered when the limit is passed.
    let mut wire = request("POST", "/small", &[]);
    wire.extend(data(b"12345678"));
    let stream = h.begin(&wire);
    assert_eq!(h.read(stream).tail, Tail::Open);
    assert_eq!(h.carrier.open_requests(), 1);
    h.write(stream, &data(b"9"));
    assert_eq!(h.reply(stream).status, 413);
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.script().requests.is_empty());

    // Exactly the limit is fine.
    let mut wire = request("POST", "/small", &[("content-length", "8")]);
    wire.extend(data(b"12345678"));
    assert_eq!(h.roundtrip(&wire).text(), "12345678");
    h.expect_open();
}

#[test]
fn a_field_section_over_the_limit_is_answered_431() {
    let config = H3Config {
        max_field_section_size: 1000,
        ..H3Config::default()
    };
    // A HEADERS frame longer than the limit is refused on its length alone,
    // before its payload has arrived.
    let mut h = Harness::with(config.clone());
    let stream = h.begin(&[0x01, 0x43, 0xe9]);
    let reply = h.reply(stream);
    assert_eq!(reply.status, 431);
    assert_eq!(reply.header("content-length"), Some("0"));
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.resets(stream).is_empty());
    assert!(h.script().requests.is_empty());
    h.expect_open();

    // A frame within the limit whose fields, once decoded, are not: each of
    // 40 fields takes one byte on the wire and counts as 41.
    let mut section = section(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/hello"),
    ]);
    section.extend(std::iter::repeat_n(0xc0 | 29, 40));
    assert!(section.len() < 100);
    let stream = h.begin(&frame_of(frame::HEADERS, &section));
    assert_eq!(h.reply(stream).status, 431);
    assert!(h.script().requests.is_empty());

    // Just inside the limit: 4 pseudo-header fields and one long one.
    let fits = "v".repeat(700);
    let reply = h.roundtrip(&request("GET", "/hello", &[("x-long", &fits)]));
    assert_eq!(reply.status, 200);

    // Trailers are held to the same limit.
    let mut wire = request("POST", "/echo", &[]);
    wire.extend(data(b"body"));
    wire.extend(headers(&[("x-long", &"v".repeat(1000))]));
    let stream = h.begin(&wire);
    assert_eq!(h.reply(stream).status, 431);
    assert_eq!(h.script().paths(), ["/hello"]);
    h.expect_open();
}

// The client giving up.

#[test]
fn the_client_resetting_a_request_it_has_not_finished() {
    let mut h = Harness::new();
    let mut wire = request("POST", "/echo", &[]);
    wire.extend(data(b"part of the body"));
    let stream = h.begin(&wire);
    h.client.reset(stream, H3_REQUEST_CANCELLED);
    h.drive();
    // The handler never saw it, so it is not told, and the response side is
    // closed as for a request that was never looked at.
    assert!(h.script().requests.is_empty());
    assert!(h.script().closed.is_empty());
    assert_eq!(h.resets(stream), [H3_REQUEST_REJECTED]);
    assert!(h.stops(stream).is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn the_client_giving_up_on_a_request_the_handler_holds() {
    let mut h = Harness::new();
    let stream = h.send(&get("/later"));
    assert_eq!(h.carrier.open_requests(), 1);
    // A client cancels by refusing the response.
    h.client.stop(stream, H3_REQUEST_CANCELLED);
    h.drive();
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    // What the handler says afterwards goes nowhere.
    h.deliver(vec![zr_http::HttpOut::Response {
        stream: stream.0,
        response: zr_http::HttpResponse::new(200),
    }]);
    assert_eq!(h.script().closed, [stream.0]);
    h.expect_open();
}

#[test]
fn the_client_giving_up_while_a_response_is_being_written() {
    let mut h = Harness::new();
    h.client.set_window(100);
    let stream = h.send(&get("/big?n=10000"));
    assert_eq!(h.carrier.open_requests(), 1);
    h.client.stop(stream, H3_REQUEST_CANCELLED);
    h.drive();
    // The handler ended this exchange itself when it responded.
    assert!(h.script().closed.is_empty());
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

#[test]
fn the_client_giving_up_on_a_streamed_response() {
    let mut h = Harness::new();
    let stream = h.send(&get("/events"));
    assert_eq!(h.read(stream).tail, Tail::Open);
    h.client.stop(stream, H3_REQUEST_CANCELLED);
    h.drive();
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    h.expect_open();
}

// The connection going away.

#[test]
fn a_closed_connection_closes_every_exchange_the_handler_holds() {
    let mut h = Harness::new();
    let waiting = h.send(&get("/later"));
    let streaming = h.send(&get("/events"));
    let tunnel = h.begin(&connect("/tunnel"));
    let held = h.begin(&connect("/later"));
    // These the handler does not hold: one it has answered, one it has not
    // been given yet.
    h.client.set_window(10);
    let answered = h.send(&get("/big?n=1000"));
    let partial = h.begin(&request("POST", "/echo", &[]));
    assert_eq!(h.carrier.open_requests(), 6);
    assert!(h.script().closed.is_empty());

    h.client.close(H3_NO_ERROR, b"");
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(
        h.script().closed,
        [waiting.0, streaming.0, tunnel.0, held.0]
    );
    assert!(!h.script().closed.contains(&answered.0));
    assert!(!h.script().closed.contains(&partial.0));
    assert_eq!(h.carrier.open_requests(), 0);
    assert_eq!(h.carrier.next_timeout(), None);
    // Nothing more happens, whatever is delivered or driven.
    h.deliver(vec![zr_http::HttpOut::Response {
        stream: waiting.0,
        response: zr_http::HttpResponse::new(200),
    }]);
    h.drive();
    assert_eq!(h.script().closed.len(), 4);
}

#[test]
fn a_connection_error_closes_every_exchange_the_handler_holds() {
    let mut h = Harness::new();
    let waiting = h.send(&get("/later"));
    let streaming = h.send(&get("/events"));
    // A frame that ends the connection, on a third stream.
    let bad = h.begin(&settings(&[]));
    h.expect_connection_error(H3_FRAME_UNEXPECTED);
    assert_eq!(h.script().closed, [waiting.0, streaming.0]);
    assert!(!h.script().closed.contains(&bad.0));
}

#[test]
fn an_authority_holds_only_what_a_uri_allows_there() {
    // RFC 3986 section 3.2: a host is letters, digits, a few marks, percent
    // escapes and an IP literal in brackets; then a port. HTTP/1.1 refuses
    // every other byte in `host`, and the comma as well, and so does this
    // carrier.
    for bad in [
        "exa\"mple.com",
        "example.com{1}",
        "a|b.example",
        "a\\b.example",
        "a^b.example",
        "<example.com>",
        "a`b.example",
        "ex\u{e4}mple.com",
        // A comma is what joins two fields into one.
        "a.example,b.example",
    ] {
        for fields in [
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", bad),
                (":path", "/hello"),
            ],
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/hello"),
                ("host", bad),
            ],
        ] {
            let mut h = Harness::new();
            let stream = h.begin(&headers(&fields));
            assert_eq!(h.resets(stream), [H3_MESSAGE_ERROR], "{bad:?}");
            assert!(h.script().requests.is_empty(), "{bad:?}");
            h.expect_open();
            assert_eq!(h.roundtrip(&get("/hello")).text(), "hello", "{bad:?}");
        }
    }
    for good in [
        "example.com",
        "EXAMPLE.com:8443",
        "[2001:db8::1]:443",
        "192.0.2.1",
        "xn--exmple-cua.com",
        "a-b_c~d.example",
        "sub!$&'()*+;=.example",
        "%65xample.com",
    ] {
        let mut h = Harness::new();
        let reply = h.roundtrip(&headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", good),
            (":path", "/hello"),
        ]));
        assert_eq!(reply.text(), "hello", "{good:?}");
    }
}
