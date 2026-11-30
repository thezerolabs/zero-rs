//! Requests and responses over an in-memory connection.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_h3::error::*;
use zero_rs_h3::frame::{self, Settings};
use zero_rs_h3::{H3Config, qpack};
use zr_gateway::{Carrier, ConnEvent, Connection, StreamId, StreamKind};
use zr_http::{HttpOut, HttpResponse, Version};

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

#[test]
fn the_control_stream_opens_with_settings() {
    let mut h = Harness::bare(H3Config::default());
    // Before the first call the carrier asks to be driven at once.
    assert_eq!(h.carrier.next_timeout(), Some(0));
    h.drive();
    assert_eq!(h.carrier.next_timeout(), None);
    // One one-way stream, and no others: the QPACK streams are not needed
    // without a dynamic table.
    let opened: Vec<&ConnEvent> = h
        .events()
        .iter()
        .filter(|event| matches!(event, ConnEvent::Opened { .. }))
        .collect();
    assert_eq!(
        opened,
        [&ConnEvent::Opened {
            stream: StreamId(3),
            kind: StreamKind::Uni
        }]
    );
    let inbox = h.read(StreamId(3));
    assert_eq!(inbox.tail, Tail::Open);
    assert_eq!(inbox.bytes, SERVER_PREFACE);
    // The same thing, read as a client reads it.
    assert_eq!(inbox.bytes[0], 0x00);
    let all = frames(&inbox.bytes[1..]);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].0, frame::SETTINGS);
    assert_eq!(
        all[0].1,
        [
            0x01, 0, // QPACK_MAX_TABLE_CAPACITY = 0
            0x07, 0, // QPACK_BLOCKED_STREAMS = 0
            0x06, 0x80, 0x01, 0x00, 0x00, // MAX_FIELD_SECTION_SIZE = 65536
            0x08, 1, // ENABLE_CONNECT_PROTOCOL = 1
            0x21, 0, // an identifier set aside to be ignored
        ]
    );
    h.expect_open();
    assert_eq!(h.carrier.peer_settings(), None);
}

#[test]
fn the_field_section_limit_in_settings_follows_the_configuration() {
    let config = H3Config {
        max_field_section_size: 1000,
        ..H3Config::default()
    };
    let mut h = Harness::bare(config);
    h.drive();
    let inbox = h.read(StreamId(3));
    let all = frames(&inbox.bytes[1..]);
    assert_eq!(
        all[0].1,
        [0x01, 0, 0x07, 0, 0x06, 0x43, 0xe8, 0x08, 1, 0x21, 0]
    );
}

#[test]
fn the_clients_settings_are_recorded() {
    let mut h = Harness::bare(H3Config::default());
    h.drive();
    let control = h.open_uni(frame::stream_type::CONTROL);
    assert_eq!(h.carrier.peer_settings(), None);
    // A grease setting and one this endpoint has no use for are ignored.
    let wire = settings(&[
        (0x01, 4096),
        (0x06, 262_144),
        (0x07, 100),
        (0x08, 1),
        (0x33, 1),
        (0x1f * 7 + 0x21, 99),
    ]);
    // All but the last byte: the settings are not known yet.
    h.write(control, &wire[..wire.len() - 1]);
    assert_eq!(h.carrier.peer_settings(), None);
    h.write(control, &wire[wire.len() - 1..]);
    assert_eq!(
        h.carrier.peer_settings(),
        Some(&Settings {
            qpack_max_table_capacity: 4096,
            max_field_section_size: Some(262_144),
            qpack_blocked_streams: 100,
            enable_connect_protocol: true,
        })
    );
    h.expect_open();
}

#[test]
fn an_empty_settings_frame_means_the_defaults() {
    let mut h = Harness::bare(H3Config::default());
    h.drive();
    let control = h.open_uni(frame::stream_type::CONTROL);
    h.write(control, &settings(&[]));
    assert_eq!(h.carrier.peer_settings(), Some(&Settings::default()));
    h.expect_open();
}

#[test]
fn the_control_stream_is_opened_when_the_client_allows_one() {
    let mut h = Harness::bare(H3Config::default());
    h.server.set_max_streams(0);
    h.drive();
    h.drive();
    assert!(h.events().is_empty());
    h.expect_open();
    // Nothing announces that the limit was raised: the next call finds out.
    h.server.set_max_streams(100);
    h.drive();
    assert_eq!(h.read(StreamId(3)).bytes, SERVER_PREFACE);
}

#[test]
fn requests_are_served_before_the_control_stream_can_be_opened() {
    let mut h = Harness::bare(H3Config::default());
    h.server.set_max_streams(0);
    h.drive();
    h.client.set_max_streams(100);
    let stream = h.send(&get("/hello"));
    assert_eq!(h.reply(stream).text(), "hello");
    assert_eq!(h.read(StreamId(3)).bytes, SERVER_PREFACE);
}

#[test]
fn settings_are_written_through_a_window_of_one_byte() {
    let mut h = Harness::bare(H3Config::default());
    h.client.set_window(1);
    h.drive();
    // One byte went out; each read makes room for one more.
    let mut reads = 0;
    while h.inbox.get(&3).map_or(0, |inbox| inbox.bytes.len()) < SERVER_PREFACE.len() {
        assert_eq!(h.pull(StreamId(3)), 1);
        h.drive();
        reads += 1;
    }
    assert_eq!(reads, SERVER_PREFACE.len());
    assert_eq!(h.inbox[&3].bytes, SERVER_PREFACE);
    // The client's side works through the same window.
    let control = h.open_uni(frame::stream_type::CONTROL);
    h.write(control, &settings(&[(0x06, 5000)]));
    assert_eq!(
        h.carrier.peer_settings().unwrap().max_field_section_size,
        Some(5000)
    );
    let stream = h.send(&get("/hello"));
    assert_eq!(h.reply(stream).text(), "hello");
    h.expect_open();
}

#[test]
fn a_get_is_handed_over_and_answered() {
    let mut h = Harness::new();
    let stream = h.send(&request(
        "GET",
        "/hello?name=a%20b&x",
        &[("accept", "*/*"), ("user-agent", "test")],
    ));
    assert_eq!(stream, StreamId(0));

    let (id, request) = &h.script().requests[0];
    assert_eq!(*id, 0);
    assert_eq!(request.version, Version::H3);
    assert_eq!(request.method, "GET");
    assert_eq!(request.scheme, "https");
    assert_eq!(request.authority, "example.com");
    assert_eq!(request.path, "/hello");
    assert_eq!(request.query, "name=a%20b&x");
    assert_eq!(request.protocol, "");
    assert_eq!(request.headers.len(), 2);
    assert_eq!(request.headers.get_str("accept"), Some("*/*"));
    assert_eq!(request.headers.get_str("user-agent"), Some("test"));
    assert!(request.body.is_empty());
    assert!(!request.early);

    let reply = h.reply(stream);
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.headers,
        pairs(&[
            ("content-type", "text/plain"),
            ("content-length", "5"),
            ("date", DATE),
        ])
    );
    assert_eq!(reply.text(), "hello");
    assert_eq!(reply.frames, [frame::HEADERS, frame::DATA]);
    // The exchange is over and nothing was reset or stopped.
    assert_eq!(h.carrier.open_requests(), 0);
    assert!(h.resets(stream).is_empty() && h.stops(stream).is_empty());
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn the_response_bytes_are_exactly_a_headers_frame_and_a_data_frame() {
    let mut h = Harness::new();
    let stream = h.send(&get("/hello"));
    let inbox = h.read(stream);
    let mut section = vec![0, 0];
    qpack::encode_field(b":status", b"200", &mut section);
    qpack::encode_field(b"content-type", b"text/plain", &mut section);
    qpack::encode_field(b"content-length", b"5", &mut section);
    qpack::encode_field(b"date", DATE.as_bytes(), &mut section);
    // The status is one byte: an index into the static table.
    assert_eq!(section[2], 0xc0 | 25);
    let mut expected = frame_of(frame::HEADERS, &section);
    expected.extend_from_slice(&[0x00, 0x05]);
    expected.extend_from_slice(b"hello");
    assert_eq!(inbox.bytes, expected);
    assert_eq!(inbox.tail, Tail::Finished);
}

#[test]
fn a_post_arrives_with_its_body() {
    let mut h = Harness::new();
    let mut wire = request(
        "POST",
        "/echo",
        &[("content-type", "text/plain"), ("content-length", "11")],
    );
    wire.extend(data(b"hello "));
    wire.extend(data(b""));
    wire.extend(data(b"world"));
    let reply = h.roundtrip(&wire);

    let (_, request) = &h.script().requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.body, "hello world");
    assert_eq!(request.headers.get_str("content-length"), Some("11"));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), Some("11"));
    assert_eq!(reply.text(), "hello world");
}

#[test]
fn a_post_without_a_length_and_without_a_body_is_complete() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&request("POST", "/echo", &[]));
    assert_eq!(h.script().requests[0].1.body, "");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), Some("0"));
    // An empty body is no DATA frame at all.
    assert_eq!(reply.frames, [frame::HEADERS]);
}

#[test]
fn a_large_body_arrives_whole() {
    let mut h = Harness::new();
    let body = pattern(300_000);
    let mut wire = request("POST", "/echo", &[]);
    // Frames of uneven sizes, larger than what is read at a time.
    for piece in body.chunks(70_001) {
        wire.extend(data(piece));
    }
    let stream = h.begin(&wire);
    h.finish(stream);
    assert_eq!(h.script().requests[0].1.body, body);
    let reply = h.reply(stream);
    assert_eq!(reply.body, body);
    assert_eq!(reply.header("content-length"), Some("300000"));
}

#[test]
fn a_request_delivered_one_byte_at_a_time_is_the_same_request() {
    let mut h = Harness::new();
    let mut wire = request(
        "POST",
        "/echo?q=1",
        &[("content-length", "300"), ("x-long", &"v".repeat(200))],
    );
    // A length that needs two bytes, so the frame header itself is split.
    let body = pattern(300);
    wire.extend(data(&body[..290]));
    wire.extend(frame_of(0x21, b"an unknown frame"));
    wire.extend(data(&body[290..]));
    wire.extend(headers(&[("x-checksum", "abc")]));
    let stream = h.open();
    for byte in &wire {
        h.write(stream, std::slice::from_ref(byte));
        assert!(h.script().requests.is_empty());
    }
    h.finish(stream);
    let (_, request) = &h.script().requests[0];
    assert_eq!(request.path, "/echo");
    assert_eq!(request.query, "q=1");
    assert_eq!(request.body, body);
    assert_eq!(request.headers.get_str("x-long"), Some(&*"v".repeat(200)));
    assert_eq!(h.reply(stream).body, body);
    h.expect_open();
}

#[test]
fn many_requests_at_once_are_answered_in_any_order() {
    let mut h = Harness::new();
    let mut streams = Vec::new();
    for i in 0..40 {
        let stream = h.send(&get(&format!("/later?i={i}")));
        streams.push(stream);
    }
    assert_eq!(h.script().requests.len(), 40);
    assert_eq!(h.carrier.open_requests(), 40);
    // Answer them in an order that has nothing to do with their arrival.
    let mut order: Vec<usize> = (0..40).collect();
    order.reverse();
    order.swap(3, 30);
    order.swap(7, 11);
    for (done, &i) in order.iter().enumerate() {
        let stream = streams[i];
        h.deliver(vec![HttpOut::Response {
            stream: stream.0,
            response: HttpResponse::new(200).body(format!("answer {i}")),
        }]);
        let reply = h.reply(stream);
        assert_eq!(reply.text(), format!("answer {i}"));
        assert_eq!(h.carrier.open_requests(), 39 - done);
    }
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn requests_interleaved_byte_by_byte_do_not_mix() {
    let mut h = Harness::new();
    let bodies: Vec<Vec<u8>> = (0..5).map(|i| vec![b'a' + i as u8; 50 + i * 13]).collect();
    let wires: Vec<Vec<u8>> = bodies
        .iter()
        .map(|body| {
            let mut wire = request("POST", "/echo", &[]);
            wire.extend(data(body));
            wire
        })
        .collect();
    let streams: Vec<StreamId> = wires.iter().map(|_| h.open()).collect();
    let longest = wires.iter().map(Vec::len).max().unwrap();
    for at in 0..longest {
        for (wire, &stream) in wires.iter().zip(&streams) {
            if let Some(byte) = wire.get(at) {
                h.write(stream, std::slice::from_ref(byte));
            }
        }
    }
    // Finish them last to first.
    for (body, &stream) in bodies.iter().zip(&streams).rev() {
        h.finish(stream);
        assert_eq!(&h.reply(stream).body, body);
    }
    let seen: Vec<u64> = h.script().requests.iter().map(|(id, _)| *id).collect();
    assert_eq!(seen, [16, 12, 8, 4, 0]);
}

#[test]
fn a_response_larger_than_the_window_goes_out_as_the_client_reads() {
    let mut h = Harness::new();
    h.client.set_window(1000);
    let stream = h.send(&get("/big?n=100000"));
    // The carrier wrote what fits and waits.
    assert_eq!(h.carrier.open_requests(), 1);
    let mut rounds = 0;
    loop {
        let got = h.pull(stream);
        assert!(got <= 1000, "{got} bytes passed a window of 1000");
        // Driving without an event changes nothing; the event of the read
        // lets the carrier write again.
        h.drive();
        rounds += 1;
        if h.inbox[&stream.0].tail == Tail::Finished {
            break;
        }
        assert!(got > 0, "the response stalled");
    }
    assert!(rounds >= 100, "{rounds} rounds");
    let reply = message(&h.inbox[&stream.0].bytes);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), Some("100000"));
    assert_eq!(reply.body, pattern(100_000));
    assert_eq!(reply.frames, [frame::HEADERS, frame::DATA]);
    assert_eq!(h.carrier.open_requests(), 0);
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_whole_response_is_not_held_to_the_limit_on_pending_output() {
    let config = H3Config {
        max_pending_output: 1000,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let stream = h.send(&get("/big?n=500000"));
    assert_eq!(h.reply(stream).body, pattern(500_000));
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_streamed_response_is_a_head_then_data_then_the_end() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&get("/stream"));
    assert_eq!(reply.status, 200);
    // No length is known for a body that comes in pieces.
    assert_eq!(
        reply.headers,
        pairs(&[("content-type", "text/plain"), ("date", DATE)])
    );
    assert_eq!(reply.text(), "first;second;third");
    // One DATA frame for each piece that had bytes.
    assert_eq!(
        reply.frames,
        [frame::HEADERS, frame::DATA, frame::DATA, frame::DATA]
    );
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
}

#[test]
fn a_streamed_response_can_be_fed_over_time() {
    let mut h = Harness::new();
    let stream = h.send(&get("/events"));
    let inbox = h.read(stream);
    assert_eq!(inbox.tail, Tail::Open);
    assert_eq!(frames(&inbox.bytes).len(), 1);
    for i in 0..3 {
        h.deliver(vec![HttpOut::Data {
            stream: stream.0,
            data: Bytes::from(format!("data: {i}\n\n")),
        }]);
        let inbox = h.read(stream);
        assert_eq!(inbox.tail, Tail::Open);
        assert_eq!(frames(&inbox.bytes).len(), 2 + i);
    }
    h.deliver(vec![HttpOut::End { stream: stream.0 }]);
    let reply = h.reply(stream);
    assert_eq!(reply.header("content-type"), Some("text/event-stream"));
    assert_eq!(reply.header("content-length"), None);
    assert_eq!(reply.text(), "data: 0\n\ndata: 1\n\ndata: 2\n\n");
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
}

#[test]
fn a_streamed_body_larger_than_the_window_goes_out_as_the_client_reads() {
    let mut h = Harness::new();
    h.client.set_window(512);
    let stream = h.send(&get("/flood?n=50000"));
    h.deliver(vec![
        HttpOut::Data {
            stream: stream.0,
            data: Bytes::from_static(b"tail"),
        },
        HttpOut::End { stream: stream.0 },
    ]);
    let reply = h.reply(stream);
    let mut expected = pattern(50_000);
    expected.extend_from_slice(b"tail");
    assert_eq!(reply.body, expected);
    assert!(h.script().closed.is_empty());
}

#[test]
fn trailers_are_accepted_and_dropped() {
    let mut h = Harness::new();
    let mut wire = request("POST", "/echo", &[("trailer", "x-checksum")]);
    wire.extend(data(b"payload"));
    wire.extend(headers(&[("x-checksum", "abc"), ("x-other", "1")]));
    let reply = h.roundtrip(&wire);
    let (_, request) = &h.script().requests[0];
    assert_eq!(request.body, "payload");
    assert_eq!(request.headers.get("x-checksum"), None);
    assert_eq!(reply.text(), "payload");
    h.expect_open();
}

#[test]
fn trailers_may_follow_the_head_directly() {
    let mut h = Harness::new();
    let mut wire = request("POST", "/echo", &[]);
    wire.extend(headers(&[("x-checksum", "abc")]));
    let reply = h.roundtrip(&wire);
    assert_eq!(h.script().requests[0].1.body, "");
    assert_eq!(reply.status, 200);
    h.expect_open();
}

#[test]
fn unknown_frame_types_are_skipped_everywhere_on_a_request_stream() {
    let mut h = Harness::new();
    // Grease types of the form 0x1f * N + 0x21, a type that needs four
    // bytes, one with a payload longer than a read, and an empty one.
    let mut wire = frame_of(0x21, b"before the head");
    wire.extend(frame_of(0x1f * 1000 + 0x21, b""));
    wire.extend(request("POST", "/echo", &[]));
    wire.extend(frame_of(0x0f_0700, &[0u8; 40_000]));
    wire.extend(data(b"one"));
    wire.extend(frame_of(0x40, b"between"));
    wire.extend(data(b"two"));
    wire.extend(frame_of(0x3fff_ffff_ffff_ffff, b"x"));
    wire.extend(headers(&[("x-trailer", "1")]));
    wire.extend(frame_of(0x21, b"after the trailers"));
    let reply = h.roundtrip(&wire);
    assert_eq!(reply.text(), "onetwo");
    h.expect_open();
}

#[test]
fn unknown_frame_types_are_skipped_on_the_control_stream() {
    let mut h = Harness::new();
    let control = h.control.unwrap();
    // PRIORITY_UPDATE, as browsers send it, and grease.
    h.write(control, &frame_of(0x0f_0700, b"\x00u=3"));
    h.write(control, &frame_of(0x21, &[7u8; 5000]));
    h.write(control, &frame_of(0x1f * 5 + 0x21, b""));
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn a_stream_of_an_unknown_type_is_refused_and_nothing_else_happens() {
    let mut h = Harness::new();
    // A grease stream type with some bytes behind it.
    let stream = h.open_uni(0x1f * 3 + 0x21);
    assert_eq!(h.stops(stream), [H3_STREAM_CREATION_ERROR]);
    h.expect_open();
    // The client learns that from its next write, and may reset.
    assert!(h.client.write(stream, b"more").is_err());
    h.client.reset(stream, H3_NO_ERROR);
    h.drive();
    // A type that takes eight bytes, split across writes.
    let other = h.client.open(StreamKind::Uni).unwrap();
    let ty = int(0x1234_5678_9abc);
    h.write(other, &ty[..3]);
    assert!(h.stops(other).is_empty());
    h.write(other, &ty[3..]);
    assert_eq!(h.stops(other), [H3_STREAM_CREATION_ERROR]);
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn a_one_way_stream_may_close_before_saying_what_it_is() {
    let mut h = Harness::new();
    let a = h.client.open(StreamKind::Uni).unwrap();
    h.client.finish(a).unwrap();
    let b = h.client.open(StreamKind::Uni).unwrap();
    h.client.reset(b, H3_NO_ERROR);
    let c = h.client.open(StreamKind::Uni).unwrap();
    // Half of a two-byte type, then the end.
    h.client.write_all(c, &[0x40]);
    h.client.finish(c).unwrap();
    h.drive();
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn early_data_is_marked_on_the_request() {
    let mut h = Harness::new();
    h.client.set_early(true);
    let early = h.send(&get("/hello"));
    assert!(h.script().requests[0].1.early);
    assert_eq!(h.reply(early).status, 200);

    // A request that starts in early data and completes after the handshake
    // is not early: it could not have been replayed whole.
    let straddling = h.begin(&get("/hello"));
    h.client.set_early(false);
    h.finish(straddling);
    assert!(!h.script().requests[1].1.early);

    let late = h.send(&get("/hello"));
    assert!(!h.script().requests[2].1.early);
    assert_eq!(h.reply(late).status, 200);
    h.expect_open();
}

#[test]
fn a_head_request_gets_the_head_and_no_body() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&request("HEAD", "/hello", &[]));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-length"), Some("5"));
    assert_eq!(reply.frames, [frame::HEADERS]);

    // With no body to measure, the length is the handler's to state.
    let reply = h.roundtrip(&request("HEAD", "/sized", &[]));
    assert_eq!(reply.header("content-length"), Some("1234"));
    let reply = h.roundtrip(&request("HEAD", "/empty", &[]));
    assert_eq!(reply.header("content-length"), None);

    // A streamed response to HEAD sends none of its pieces.
    let reply = h.roundtrip(&request("HEAD", "/stream", &[]));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.frames, [frame::HEADERS]);
    assert!(h.script().closed.is_empty());
}

#[test]
fn responses_that_cannot_have_content_are_sent_without_any() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&get("/nocontent"));
    assert_eq!(reply.status, 204);
    assert_eq!(reply.header("content-length"), None);
    assert_eq!(reply.frames, [frame::HEADERS]);

    let reply = h.roundtrip(&get("/notmodified"));
    assert_eq!(reply.status, 304);
    // What the handler says a 200 would have carried is passed on.
    assert_eq!(reply.header("content-length"), Some("5"));
    assert_eq!(reply.header("etag"), Some("\"v1\""));
    assert_eq!(reply.frames, [frame::HEADERS]);
}

#[test]
fn the_length_of_a_whole_response_is_the_carriers_to_state() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&get("/sized"));
    assert_eq!(reply.header("content-length"), Some("0"));
    let reply = h.roundtrip(&get("/empty"));
    assert_eq!(reply.header("content-length"), Some("0"));
    assert_eq!(reply.headers.len(), 2);
}

#[test]
fn fields_a_handler_should_not_have_sent_are_left_out() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&get("/inject"));
    assert_eq!(
        reply.headers,
        pairs(&[
            ("content-type", "text/plain"),
            ("x-good", "yes"),
            ("set-cookie", "id=1"),
            ("content-length", "2"),
            ("date", DATE),
        ])
    );
    assert_eq!(reply.text(), "ok");
}

#[test]
fn a_date_from_the_handler_is_kept() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&get("/dated"));
    assert_eq!(reply.header("date"), Some("Mon, 01 Jan 2024 00:00:00 GMT"));
}

#[test]
fn the_date_follows_the_wall_clock() {
    let mut h = Harness::new();
    assert_eq!(h.roundtrip(&get("/hello")).header("date"), Some(DATE));
    h.gateway.now.0 += 999_999_999;
    assert_eq!(h.roundtrip(&get("/hello")).header("date"), Some(DATE));
    h.gateway.now.0 += 1;
    assert_eq!(
        h.roundtrip(&get("/hello")).header("date"),
        Some("Sun, 06 Nov 1994 08:49:38 GMT")
    );
}

#[test]
fn what_a_handler_says_after_ending_an_exchange_is_ignored() {
    let mut h = Harness::new();
    let stream = h.send(&get("/twice"));
    let reply = h.reply(stream);
    assert_eq!(reply.text(), "once");
    assert!(h.resets(stream).is_empty());
    assert!(h.script().closed.is_empty());
    // So is anything said about a stream that never existed.
    h.deliver(vec![
        HttpOut::Response {
            stream: 4000,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: stream.0,
            data: Bytes::from_static(b"late"),
        },
        HttpOut::End { stream: 3 },
        HttpOut::Reset { stream: 2 },
    ]);
    h.expect_open();
    assert!(h.script().closed.is_empty());
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn a_handler_that_answers_out_of_order_loses_the_exchange() {
    for path in ["/data-first", "/tunnel-a-get", "/head-twice"] {
        let mut h = Harness::new();
        let stream = h.send(&get(path));
        assert_eq!(h.resets(stream), [H3_INTERNAL_ERROR], "{path}");
        // The handler still holds the exchange, so it is told.
        assert_eq!(h.script().closed, [stream.0], "{path}");
        assert_eq!(h.carrier.open_requests(), 0);
        h.expect_open();
    }
    // Ending what was never started ends the exchange from the handler's
    // side, so there is nothing to tell it.
    let mut h = Harness::new();
    let stream = h.send(&get("/end-first"));
    assert_eq!(h.resets(stream), [H3_INTERNAL_ERROR]);
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn a_handler_can_abandon_an_exchange() {
    let mut h = Harness::new();
    let stream = h.send(&get("/reset"));
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.read(stream).tail, Tail::Reset(H3_REQUEST_CANCELLED));
    // The handler ended it, so it is not told.
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);

    // In the middle of a streamed body too.
    let stream = h.send(&get("/events"));
    assert_eq!(h.read(stream).tail, Tail::Open);
    h.deliver(vec![HttpOut::Reset { stream: stream.0 }]);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn the_authority_may_come_from_the_host_field() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&headers(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/hello"),
        ("host", "example.org:8443"),
    ]));
    assert_eq!(reply.status, 200);
    assert_eq!(h.script().requests[0].1.authority, "example.org:8443");
}

#[test]
fn cookie_fields_are_joined_into_one() {
    let mut h = Harness::new();
    let reply = h.roundtrip(&request(
        "GET",
        "/hello",
        &[("cookie", "a=1"), ("accept", "*/*"), ("cookie", "b=2")],
    ));
    assert_eq!(reply.status, 200);
    let request = &h.script().requests[0].1;
    assert_eq!(request.headers.get_str("cookie"), Some("a=1; b=2"));
    assert_eq!(request.headers.get_all("cookie").count(), 1);
}

#[test]
fn the_handler_is_called_when_its_timer_is_due() {
    let mut h = Harness::new();
    let stream = h.send(&get("/events"));
    h.carrier.handler_mut().timer = Some(h.now + 5 * SECOND);
    h.carrier.handler_mut().at_tick = vec![HttpOut::Data {
        stream: stream.0,
        data: Bytes::from_static(b": ping\n\n"),
    }];
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 5 * SECOND));
    h.advance(4 * SECOND);
    assert!(h.script().ticks.is_empty());
    h.advance(SECOND);
    assert_eq!(h.script().ticks, [h.now]);
    assert_eq!(h.carrier.next_timeout(), None);
    let inbox = h.read(stream);
    assert_eq!(frames(&inbox.bytes)[1].1, b": ping\n\n");
}
