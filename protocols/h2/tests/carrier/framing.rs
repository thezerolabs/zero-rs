//! Frames: their sizes, their flags, where they may appear, and how header
//! blocks are put together from them.

use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{Session, get_fields};
use crate::wire::{self, Event, PREFACE, code, flag, kind, setting};

/// Sends `bytes` on a connection that has just been opened and checks that
/// the server ends it with `code`. Returns the reason the server gave.
fn ends_with(bytes: &[u8], code: u32) -> String {
    let mut s = Session::open(H2Config::default());
    s.send(bytes);
    let (last, debug) = s.expect_goaway(code);
    assert_eq!(last, 0);
    assert!(s.script().requests.is_empty());
    assert!(!debug.is_empty());
    debug
}

/// The same with a request open that the handler holds, which has to be
/// reported closed.
fn ends_an_open_stream_with(bytes: &[u8], code: u32) {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.send(bytes);
    let (last, _) = s.expect_goaway(code);
    assert_eq!(last, 1);
    assert_eq!(s.script().closed, [1]);
    assert!(s.script().held().is_empty());
}

#[test]
fn a_header_block_may_come_in_continuation_frames() {
    let mut s = Session::open(H2Config::default());
    let value = "v".repeat(3_000);
    let names = ["x-a", "x-b", "x-c", "x-d", "x-e", "x-f", "x-g", "x-h"];
    let mut fields = get_fields("/pieces").to_vec();
    fields.extend(names.iter().map(|name| (*name, value.as_str())));
    let block = s.block(&fields);
    assert!(block.len() > 16_384, "{}", block.len());
    let (first, rest) = block.split_at(5_000);
    let (second, third) = rest.split_at(10_000);
    s.send(&wire::headers_start(1, first, true));
    s.send(&wire::continuation(1, second, false));
    // Nothing is known of the request until its block is whole.
    assert!(s.script().requests.is_empty());
    assert!(s.events.is_empty());
    s.send(&wire::continuation(1, third, true));
    let request = s.script().request(1);
    assert_eq!(&request.path[..], b"/pieces");
    for name in names {
        assert_eq!(request.headers.get_str(name), Some(value.as_str()));
    }
    assert_eq!(s.exchange(1).status(), 200);

    // A piece may be empty, the first and the last included.
    let block = s.block(&get_fields("/empty-pieces"));
    s.send(&wire::headers_start(3, &[], true));
    s.send(&wire::continuation(3, &block, false));
    s.send(&wire::continuation(3, &[], true));
    assert_eq!(&s.script().request(3).path[..], b"/empty-pieces");
    assert_eq!(s.exchange(3).status(), 200);

    // END_STREAM is said on the HEADERS frame; without it a body follows.
    let block = s.block(&get_fields("/with-body"));
    let (first, rest) = block.split_at(1);
    s.send(&wire::headers_start(5, first, false));
    s.send(&wire::continuation(5, rest, true));
    assert_eq!(s.script().requests.len(), 2);
    s.send(&wire::data(5, b"body", true));
    assert_eq!(&s.script().request(5).body[..], b"body");
    assert_eq!(s.exchange(5).body, b"body");
}

#[test]
fn a_response_head_too_large_for_one_frame_is_continued() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, request| {
            // Bytes that Huffman coding would make longer, so that the
            // size of the block is known.
            let value = "~^".repeat(6_000);
            let body = if &request.path[..] == b"/body" {
                "body"
            } else {
                ""
            };
            vec![HttpOut::Response {
                stream,
                response: HttpResponse::text(200, body)
                    .header("x-one", value.clone())
                    .header("x-two", value.clone())
                    .header("x-three", value),
            }]
        }),
        &[],
    );
    s.get(1, "/body");
    let response = s.exchange(1);
    assert_eq!(response.head_frames, [3]);
    for name in ["x-one", "x-two", "x-three"] {
        assert_eq!(response.header(name).map(str::len), Some(12_000));
    }
    assert_eq!(response.body, b"body");
    let on = |s: &Session, stream: u32| -> Vec<(u8, u8, u32, usize)> {
        s.wire
            .kinds
            .iter()
            .filter(|frame| frame.2 == stream)
            .copied()
            .collect()
    };
    let frames = on(&s, 1);
    assert_eq!(frames.len(), 4, "{frames:?}");
    assert_eq!(frames[0], (kind::HEADERS, 0, 1, 16_384));
    assert_eq!(frames[1], (kind::CONTINUATION, 0, 1, 16_384));
    assert_eq!(
        (frames[2].0, frames[2].1),
        (kind::CONTINUATION, flag::END_HEADERS)
    );
    assert_eq!(frames[3], (kind::DATA, flag::END_STREAM, 1, 4));

    // Without a body the HEADERS frame says that the stream ends, and the
    // block still goes on after it.
    s.get(3, "/");
    let response = s.exchange(3);
    assert_eq!(response.head_frames, [3]);
    assert!(response.ended && response.data_frames.is_empty());
    let frames = on(&s, 3);
    assert_eq!(frames.len(), 3, "{frames:?}");
    assert_eq!(frames[0], (kind::HEADERS, flag::END_STREAM, 3, 16_384));
    assert_eq!(frames[1], (kind::CONTINUATION, 0, 3, 16_384));
    assert_eq!(
        (frames[2].0, frames[2].1),
        (kind::CONTINUATION, flag::END_HEADERS)
    );
}

#[test]
fn padding_and_priority_fields_in_headers_are_skipped() {
    let mut s = Session::open(H2Config::default());
    // The pad length, the priority fields, the block, the padding.
    let block = s.block(&get_fields("/both"));
    let mut payload = vec![200u8];
    payload.extend_from_slice(&(0x8000_0000u32 | 7).to_be_bytes());
    payload.push(255);
    payload.extend_from_slice(&block);
    payload.extend_from_slice(&[0; 200]);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::PRIORITY | flag::END_HEADERS | flag::END_STREAM,
        1,
        &payload,
    ));
    assert_eq!(&s.script().request(1).path[..], b"/both");
    assert_eq!(s.exchange(1).status(), 200);

    // Padding alone, on a block that is continued. The padding belongs to
    // the frame, not to the block.
    let block = s.block(&get_fields("/padded"));
    let (first, rest) = block.split_at(3);
    let mut payload = vec![9u8];
    payload.extend_from_slice(first);
    payload.extend_from_slice(&[0xff; 9]);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::END_STREAM,
        3,
        &payload,
    ));
    s.send(&wire::continuation(3, rest, true));
    assert_eq!(&s.script().request(3).path[..], b"/padded");
    assert_eq!(s.exchange(3).status(), 200);

    // Priority alone.
    let block = s.block(&get_fields("/priority"));
    let mut payload = 0u32.to_be_bytes().to_vec();
    payload.push(0);
    payload.extend_from_slice(&block);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PRIORITY | flag::END_HEADERS | flag::END_STREAM,
        5,
        &payload,
    ));
    assert_eq!(&s.script().request(5).path[..], b"/priority");
    assert_eq!(s.exchange(5).status(), 200);

    // Padding of no length, and padding that is all there is after an
    // empty fragment.
    let block = s.block(&get_fields("/none"));
    let mut payload = vec![0u8];
    payload.extend_from_slice(&block);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::END_HEADERS | flag::END_STREAM,
        7,
        &payload,
    ));
    assert_eq!(&s.script().request(7).path[..], b"/none");
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::END_STREAM,
        9,
        &[3, 0, 0, 0],
    ));
    let block = s.block(&get_fields("/all"));
    s.send(&wire::continuation(9, &block, true));
    assert_eq!(&s.script().request(9).path[..], b"/all");
}

#[test]
fn padding_may_not_be_longer_than_its_frame() {
    // In DATA. The frame is checked whatever the state of its stream.
    let mut s = Session::open(H2Config::default());
    s.request(1, &get_fields("/"), false);
    // Four bytes of padding and nothing else is fine.
    s.send(&wire::frame(kind::DATA, flag::PADDED, 1, &[4, 0, 0, 0, 0]));
    assert!(s.events.is_empty());
    s.send(&wire::frame(kind::DATA, flag::PADDED, 1, &[5, 0, 0, 0, 0]));
    s.expect_goaway(code::PROTOCOL_ERROR);

    // In HEADERS.
    let mut s = Session::open(H2Config::default());
    let block = s.block(&get_fields("/"));
    let mut payload = vec![block.len() as u8 + 1];
    payload.extend_from_slice(&block);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::END_HEADERS | flag::END_STREAM,
        1,
        &payload,
    ));
    s.expect_goaway(code::PROTOCOL_ERROR);
    assert!(s.script().requests.is_empty());

    // In HEADERS with priority fields, which are not padding.
    let mut s = Session::open(H2Config::default());
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PADDED | flag::PRIORITY | flag::END_HEADERS | flag::END_STREAM,
        1,
        &[1, 0, 0, 0, 0, 16],
    ));
    s.expect_goaway(code::PROTOCOL_ERROR);
}

#[test]
fn a_frame_too_short_for_the_fields_its_flags_announce_ends_the_connection() {
    ends_with(
        &wire::frame(kind::HEADERS, flag::PADDED | flag::END_HEADERS, 1, &[]),
        code::FRAME_SIZE_ERROR,
    );
    ends_with(
        &wire::frame(
            kind::HEADERS,
            flag::PRIORITY | flag::END_HEADERS,
            1,
            &[0, 0, 0, 0],
        ),
        code::FRAME_SIZE_ERROR,
    );
    ends_with(
        &wire::frame(
            kind::HEADERS,
            flag::PADDED | flag::PRIORITY | flag::END_HEADERS,
            1,
            &[0, 0, 0, 0, 0],
        ),
        code::FRAME_SIZE_ERROR,
    );
    ends_an_open_stream_with(
        &wire::frame(kind::DATA, flag::PADDED, 1, &[]),
        code::FRAME_SIZE_ERROR,
    );
}

#[test]
fn priority_frames_change_nothing() {
    let mut s = Session::open_held();
    // For a stream that is not open yet, one that is, and one that is over.
    s.send(&wire::priority(5, 0, 16));
    s.send(&wire::priority(4, 1, 16));
    s.get(1, "/");
    s.send(&wire::priority(1, 3, 255));
    s.send(&wire::frame(kind::PRIORITY, 0xff, 1, &[0x80, 0, 0, 0, 0]));
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(200),
    }]);
    assert!(s.exchange(1).ended);
    s.send(&wire::priority(1, 0, 0));
    assert!(s.events.is_empty());
    // Naming a stream in a PRIORITY frame did not open it, or close the
    // ones below it.
    s.get(3, "/");
    s.get(5, "/");
    assert_eq!(s.script().held(), [3, 5]);
    assert!(s.script().closed.is_empty());
    s.expect_alive();
}

#[test]
fn a_priority_frame_that_is_wrong_in_itself_is_an_error() {
    ends_with(&wire::priority(0, 1, 16), code::PROTOCOL_ERROR);
    // A stream that was never opened cannot be reset, so there the
    // connection has to answer for it.
    ends_with(
        &wire::frame(kind::PRIORITY, 0, 1, &[0, 0, 0, 0]),
        code::FRAME_SIZE_ERROR,
    );
    ends_with(
        &wire::frame(kind::PRIORITY, 0, 1, &[0; 6]),
        code::FRAME_SIZE_ERROR,
    );
    ends_with(&wire::priority(1, 1, 16), code::PROTOCOL_ERROR);

    let mut s = Session::open_held();
    s.get(1, "/");
    s.send(&wire::frame(kind::PRIORITY, 0, 1, &[0; 4]));
    s.expect_reset(1, code::FRAME_SIZE_ERROR);
    assert_eq!(s.script().closed, [1]);
    // A stream cannot depend on itself.
    s.get(3, "/");
    s.send(&wire::priority(3, 3, 16));
    s.expect_reset(3, code::PROTOCOL_ERROR);
    assert_eq!(s.script().closed, [1, 3]);
    // The same said in a HEADERS frame: the request is never seen.
    let block = s.block(&get_fields("/self"));
    let mut payload = (0x8000_0000u32 | 5).to_be_bytes().to_vec();
    payload.push(16);
    payload.extend_from_slice(&block);
    s.send(&wire::frame(
        kind::HEADERS,
        flag::PRIORITY | flag::END_HEADERS | flag::END_STREAM,
        5,
        &payload,
    ));
    s.expect_reset(5, code::PROTOCOL_ERROR);
    assert_eq!(s.script().requests.len(), 2);
    // Once a stream is over and the server said so, it lets these pass.
    s.send(&wire::frame(kind::PRIORITY, 0, 1, &[0; 4]));
    s.send(&wire::priority(3, 3, 16));
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn what_is_not_known_is_ignored() {
    let mut s = Session::open(H2Config::default());
    // Frame types that no one has defined, on the connection and on
    // streams in any state.
    s.send(&wire::frame(0x0a, 0xff, 0, b"anything"));
    s.send(&wire::frame(0xff, 0, 1, &[]));
    s.send(&wire::frame(0x7f, 0x55, 2, &[1; 16_384]));
    // Settings that no one has defined.
    s.send(&wire::settings(&[
        (0, 1),
        (7, 7),
        (9, 0),
        (0xffff, u32::MAX),
    ]));
    assert_eq!(s.next(), Event::SettingsAck);
    // Flags that mean nothing on the frame they are on.
    s.send(&wire::frame(kind::PING, 0xfe, 0, b"12345678"));
    assert_eq!(s.next(), Event::PingAck(*b"12345678"));
    s.send(&wire::frame(kind::SETTINGS, 0xfe, 0, &[]));
    assert_eq!(s.next(), Event::SettingsAck);
    let block = s.block(&get_fields("/flags"));
    s.send(&wire::frame(
        kind::HEADERS,
        0xd2 | flag::END_HEADERS,
        1,
        &block,
    ));
    s.send(&wire::frame(
        kind::DATA,
        0xf6 | flag::END_STREAM,
        1,
        b"body",
    ));
    assert_eq!(&s.script().request(1).body[..], b"body");
    assert_eq!(s.exchange(1).body, b"body");
    s.send(&wire::frame(kind::RST_STREAM, 0xff, 1, &[0, 0, 0, 8]));
    // The bit before a stream id.
    s.send(&wire::frame(kind::PING, 0, 0x8000_0000, b"reserved"));
    assert_eq!(s.next(), Event::PingAck(*b"reserved"));
    let block = s.block(&get_fields("/reserved"));
    s.send(&wire::headers(0x8000_0003, &block, true));
    assert_eq!(&s.script().request(3).path[..], b"/reserved");
    assert_eq!(s.exchange(3).status(), 200);
    assert!(s.events.is_empty());
}

#[test]
fn a_frame_larger_than_allowed_ends_the_connection() {
    for kind in [
        kind::DATA,
        kind::HEADERS,
        kind::PRIORITY,
        kind::RST_STREAM,
        kind::SETTINGS,
        kind::PING,
        kind::GOAWAY,
        kind::WINDOW_UPDATE,
        kind::CONTINUATION,
        0xee,
    ] {
        // The header is enough to know. The server does not wait for the
        // rest.
        ends_with(&wire::header(kind, 0, 1, 16_385), code::FRAME_SIZE_ERROR);
    }
    ends_with(
        &wire::header(kind::DATA, 0, 0, 0xff_ffff),
        code::FRAME_SIZE_ERROR,
    );
    // A frame of exactly the size is fine, of every kind that can be that
    // large.
    let mut s = Session::open(H2Config::default());
    s.request(1, &get_fields("/"), false);
    s.send(&wire::data(1, &[7; 16_384], true));
    assert_eq!(s.script().request(1).body.len(), 16_384);
    assert_eq!(s.exchange(1).body.len(), 16_384);
    s.send(&wire::frame(0xee, 0, 0, &[0; 16_384]));
    let mut debug = vec![0u8; 16_384];
    debug[..8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    s.send(&wire::frame(kind::GOAWAY, 0, 0, &debug));
    s.expect_goaway(code::NO_ERROR);
}

#[test]
fn frames_on_the_wrong_kind_of_stream_end_the_connection() {
    for bytes in [
        wire::data(0, b"x", false),
        wire::headers(0, &[0x82], true),
        wire::rst_stream(0, code::CANCEL),
        wire::frame(kind::SETTINGS, 0, 1, &[]),
        wire::frame(kind::SETTINGS, flag::ACK, 1, &[]),
        wire::frame(kind::PING, 0, 1, &[0; 8]),
        wire::frame(kind::PING, flag::ACK, 3, &[0; 8]),
        wire::frame(kind::GOAWAY, 0, 1, &[0; 8]),
        wire::continuation(0, &[], true),
        wire::frame(
            kind::PUSH_PROMISE,
            flag::END_HEADERS,
            1,
            &[0, 0, 0, 2, 0x82],
        ),
    ] {
        ends_with(&bytes, code::PROTOCOL_ERROR);
    }
}

#[test]
fn frames_of_the_wrong_size_end_the_connection() {
    for bytes in [
        wire::frame(kind::RST_STREAM, 0, 1, &[0, 0, 0]),
        wire::frame(kind::RST_STREAM, 0, 1, &[0, 0, 0, 0, 8]),
        wire::frame(kind::RST_STREAM, 0, 1, &[]),
        wire::frame(kind::SETTINGS, 0, 0, &[0, 4, 0, 0, 0]),
        wire::frame(kind::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1, 0]),
        wire::frame(kind::SETTINGS, flag::ACK, 0, &[0, 4, 0, 0, 0, 1]),
        wire::frame(kind::PING, 0, 0, &[0; 7]),
        wire::frame(kind::PING, 0, 0, &[0; 9]),
        wire::frame(kind::PING, flag::ACK, 0, &[]),
        wire::frame(kind::GOAWAY, 0, 0, &[0; 7]),
        wire::frame(kind::GOAWAY, 0, 0, &[]),
    ] {
        ends_an_open_stream_with(&bytes, code::FRAME_SIZE_ERROR);
    }
}

#[test]
fn nothing_may_come_between_the_frames_of_a_header_block() {
    for bytes in [
        wire::data(1, b"x", false),
        wire::ping(*b"12345678"),
        wire::settings(&[]),
        wire::window_update(0, 1),
        wire::priority(1, 0, 1),
        wire::rst_stream(1, code::CANCEL),
        wire::headers(3, &[0x82], true),
        wire::headers(1, &[0x82], true),
        wire::continuation(3, &[], true),
        wire::frame(0x55, 0, 0, &[]),
    ] {
        let mut s = Session::open(H2Config::default());
        let block = s.block(&get_fields("/"));
        s.send(&wire::headers_start(1, &block, true));
        assert!(s.events.is_empty());
        s.send(&bytes);
        s.expect_goaway(code::PROTOCOL_ERROR);
        assert!(s.script().requests.is_empty());
    }
}

#[test]
fn a_continuation_frame_needs_a_header_block_to_continue() {
    ends_with(&wire::continuation(1, &[0x82], true), code::PROTOCOL_ERROR);
    // A block that was complete cannot be continued.
    ends_an_open_stream_with(&wire::continuation(1, &[], true), code::PROTOCOL_ERROR);
    // Neither can a body.
    let mut s = Session::open(H2Config::default());
    s.request(1, &get_fields("/"), false);
    s.send(&wire::data(1, b"x", false));
    s.send(&wire::continuation(1, &[], true));
    s.expect_goaway(code::PROTOCOL_ERROR);
}

#[test]
fn the_preface_has_to_be_what_a_client_sends() {
    let wrong: [&[u8]; 6] = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\r",
        b"PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n",
        b"pri * http/2.0\r\n\r\nsm\r\n\r\n",
        // A SETTINGS frame, with nothing before it.
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        b"\x00",
    ];
    for bytes in wrong {
        let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
        s.send(bytes);
        // The server's own start is not held back by the client's.
        assert!(matches!(s.next(), Event::Settings(_)));
        assert!(matches!(s.next(), Event::WindowUpdate { stream: 0, .. }));
        let (last, debug) = s.expect_goaway(code::PROTOCOL_ERROR);
        assert_eq!(last, 0);
        assert_eq!(debug, "not an HTTP/2 connection preface");
    }
    // One wrong byte anywhere, and the server does not wait for the rest.
    for at in 0..PREFACE.len() {
        let mut bytes = PREFACE.to_vec();
        bytes[at] ^= 0x01;
        let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
        s.send(&bytes[..=at]);
        s.events.drain(..2);
        s.expect_goaway(code::PROTOCOL_ERROR);
    }
}

#[test]
fn the_start_of_a_connection_may_arrive_in_any_pieces() {
    let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
    for byte in PREFACE {
        s.send(&[*byte]);
        assert!(!s.is_done());
    }
    for byte in wire::settings(&[(setting::ENABLE_PUSH, 0)]) {
        s.send(&[byte]);
    }
    assert!(matches!(s.next(), Event::Settings(_)));
    assert!(matches!(s.next(), Event::WindowUpdate { stream: 0, .. }));
    assert_eq!(s.next(), Event::SettingsAck);
    for byte in wire::settings_ack() {
        s.send(&[byte]);
    }
    let mut request = wire::headers(1, &s.block(&get_fields("/slowly")), false);
    request.extend_from_slice(&wire::data(1, b"one byte at a time", true));
    for byte in request {
        s.send(&[byte]);
    }
    assert_eq!(&s.script().request(1).body[..], b"one byte at a time");
    assert_eq!(s.exchange(1).body, b"one byte at a time");
    assert!(s.events.is_empty());
}

#[test]
fn the_first_frame_has_to_be_settings() {
    for bytes in [
        wire::ping(*b"12345678"),
        wire::settings_ack(),
        wire::headers(1, &[0x82, 0x84, 0x87], true),
        wire::window_update(0, 1),
        wire::goaway(0, code::NO_ERROR),
        wire::frame(0x77, 0, 0, &[]),
    ] {
        let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
        s.write(PREFACE);
        s.send(&bytes);
        s.events.drain(..2);
        let (_, debug) = s.expect_goaway(code::PROTOCOL_ERROR);
        assert_eq!(debug, "the first frame was not SETTINGS");
        assert!(s.script().requests.is_empty());
    }
}

#[test]
fn settings_values_are_checked() {
    let wrong: [(&[(u16, u32)], u32); 8] = [
        (&[(setting::ENABLE_PUSH, 2)], code::PROTOCOL_ERROR),
        (&[(setting::ENABLE_PUSH, u32::MAX)], code::PROTOCOL_ERROR),
        (
            &[(setting::INITIAL_WINDOW_SIZE, 0x8000_0000)],
            code::FLOW_CONTROL_ERROR,
        ),
        (
            &[(setting::INITIAL_WINDOW_SIZE, u32::MAX)],
            code::FLOW_CONTROL_ERROR,
        ),
        (&[(setting::MAX_FRAME_SIZE, 16_383)], code::PROTOCOL_ERROR),
        (&[(setting::MAX_FRAME_SIZE, 0)], code::PROTOCOL_ERROR),
        (&[(setting::MAX_FRAME_SIZE, 1 << 24)], code::PROTOCOL_ERROR),
        // A good value before the bad one does not save the frame.
        (
            &[(setting::HEADER_TABLE_SIZE, 0), (setting::ENABLE_PUSH, 7)],
            code::PROTOCOL_ERROR,
        ),
    ];
    for (values, code) in wrong {
        ends_with(&wire::settings(values), code);
    }
    // The ends of what is allowed, and a setting said twice.
    let mut s = Session::open(H2Config::default());
    s.settings(&[
        (setting::HEADER_TABLE_SIZE, u32::MAX),
        (setting::ENABLE_PUSH, 1),
        (setting::ENABLE_PUSH, 0),
        (setting::MAX_CONCURRENT_STREAMS, 0),
        (setting::INITIAL_WINDOW_SIZE, 0),
        (setting::INITIAL_WINDOW_SIZE, 0x7fff_ffff),
        (setting::MAX_FRAME_SIZE, 0xff_ffff),
        (setting::MAX_FRAME_SIZE, 16_384),
        (setting::MAX_HEADER_LIST_SIZE, 0),
        (setting::ENABLE_CONNECT_PROTOCOL, 1),
    ]);
    assert_eq!(s.next(), Event::SettingsAck);
    s.get(1, "/");
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn a_header_block_that_does_not_decode_ends_the_connection() {
    let wrong: [&[u8]; 8] = [
        // Index 0.
        &[0x80],
        // An index beyond both tables.
        &[0xbe],
        // A number too large to mean anything.
        &[
            0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ],
        // A change of table size after a field.
        &[0x82, 0x20],
        // A table larger than was allowed.
        &[0x3f, 0xe2, 0x1f],
        // A string that says it is longer than the block.
        &[0x40, 0x0a, b'a'],
        // A Huffman-coded string with the end-of-string symbol in it.
        &[0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x01, b'v'],
        // A Huffman-coded string that ends with more than seven bits of
        // padding.
        &[0x00, 0x82, 0x1f, 0xff, 0x01, b'v'],
    ];
    for block in wrong {
        let debug = ends_with(&wire::headers(1, block, true), code::COMPRESSION_ERROR);
        assert_eq!(debug, "header block could not be decoded");
    }
    // The same in a block of trailers, and in one that came in pieces.
    let mut s = Session::open(H2Config::default());
    s.request(1, &get_fields("/"), false);
    s.send(&wire::headers_start(1, &[0x82], true));
    s.send(&wire::continuation(1, &[0x80], true));
    let (last, _) = s.expect_goaway(code::COMPRESSION_ERROR);
    assert_eq!(last, 1);
    assert!(s.script().requests.is_empty());
}
