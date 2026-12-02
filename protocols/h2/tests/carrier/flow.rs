//! Flow control, in both directions.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{Session, get_fields};
use crate::wire::{self, Event, PREFACE, code, flag, kind, setting};

/// Bytes that are easy to tell apart from the same bytes in another order.
fn pattern(length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i % 251) as u8 ^ (i >> 8) as u8)
        .collect()
}

fn respond(stream: u64, body: Vec<u8>) -> Vec<HttpOut> {
    vec![HttpOut::Response {
        stream,
        response: HttpResponse::new(200).body(body),
    }]
}

#[test]
fn a_response_larger_than_the_window_waits_for_window_updates() {
    let mut s = Session::open_held();
    let body = pattern(200_000);
    s.get(1, "/big");
    s.reply(respond(1, body.clone()));

    // One window's worth, and no more.
    let mut got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("content-length"), Some("200000"));
    assert_eq!(got.data_frames, [16_384, 16_384, 16_384, 16_383]);
    assert!(!got.ended);
    assert_eq!((s.wire.window(1), s.wire.conn_window()), (0, 0));

    // Room on the stream alone does not help: the connection has none.
    s.grant(1, 100_000);
    assert!(s.events.is_empty());
    // Room on the connection is used as far as it goes.
    s.grant(0, 50_000);
    let more = s.exchange(1);
    assert_eq!(more.body.len(), 50_000);
    got.body.extend_from_slice(&more.body);
    // Now the stream has 50,000 left, whatever the connection has.
    s.grant(0, 1_000_000);
    let more = s.exchange(1);
    assert_eq!(more.body.len(), 50_000);
    assert!(!more.ended);
    got.body.extend_from_slice(&more.body);
    assert!(s.events.is_empty());
    // The rest goes when the stream is given room.
    s.grant(1, 1_000_000);
    let more = s.exchange(1);
    assert_eq!(more.body.len(), 34_465);
    assert!(more.ended);
    got.body.extend_from_slice(&more.body);
    assert_eq!(got.body, body);
    assert!(s.events.is_empty());
    assert!(s.script().closed.is_empty());
}

#[test]
fn streams_share_the_connection_window_in_turns() {
    let mut s = Session::open_held();
    s.get(1, "/a");
    s.get(3, "/b");
    s.reply(vec![
        respond(1, vec![b'a'; 100_000]).remove(0),
        respond(3, vec![b'b'; 100_000]).remove(0),
    ]);
    let sizes = |s: &Session| -> Vec<(u32, usize)> {
        s.events
            .iter()
            .filter_map(|event| match event {
                Event::Data { stream, data, .. } => Some((*stream, data.len())),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        sizes(&s),
        [(1, 16_384), (3, 16_384), (1, 16_384), (3, 16_383)]
    );
    s.events.clear();
    // Each bit of room goes to the stream that has waited longest.
    s.grant(0, 10);
    assert_eq!(sizes(&s), [(1, 10)]);
    s.events.clear();
    s.grant(0, 5);
    assert_eq!(sizes(&s), [(3, 5)]);
    s.events.clear();
    s.grant(0, 7);
    assert_eq!(sizes(&s), [(1, 7)]);
    s.events.clear();
    // With room for everything, each is still held to its own window:
    // stream 1 has had 32,785 of its 65,535 and stream 3 has had 32,772.
    s.grant(0, 1_000_000);
    assert_eq!(
        sizes(&s),
        [(3, 16_384), (1, 16_384), (3, 16_379), (1, 16_366)]
    );
    assert_eq!((s.wire.window(1), s.wire.window(3)), (0, 0));
    s.events.clear();
    s.grant(1, 1_000_000);
    s.grant(3, 1_000_000);
    let a = s.exchange(1);
    let b = s.exchange(3);
    assert!(a.ended && b.ended);
    assert!(a.body.iter().all(|&byte| byte == b'a'));
    assert!(b.body.iter().all(|&byte| byte == b'b'));
    assert_eq!(a.body.len() + 65_535, 100_000);
    assert_eq!(b.body.len() + 65_535, 100_000);
}

#[test]
fn a_request_body_larger_than_the_window_is_let_in_as_it_is_taken() {
    let mut s = Session::open(H2Config {
        initial_window_size: 20_000,
        connection_window_size: 65_535,
        ..H2Config::default()
    });
    assert_eq!(s.wire.theirs[&setting::INITIAL_WINDOW_SIZE], 20_000);
    let body = pattern(300_000);
    // `post` sends only what the server's windows allow, and fails if the
    // server stops giving room.
    s.post(1, "/upload", &body);
    assert_eq!(&s.script().request(1).body[..], &body[..]);

    // The room came in updates worth sending: half a window at a time.
    let updates: Vec<(u32, u32)> = s
        .events
        .iter()
        .filter_map(|event| match event {
            Event::WindowUpdate { stream, increment } => Some((*stream, *increment)),
            _ => None,
        })
        .collect();
    assert!(
        updates
            .iter()
            .all(|&(stream, increment)| increment >= if stream == 0 { 32_767 } else { 10_000 }),
        "{updates:?}"
    );
    let given = |s: &mut Session, stream| s.window_updates(stream) as usize;
    assert!(given(&mut s, 1) + 20_000 >= body.len());
    assert!(given(&mut s, 0) + 65_535 >= body.len());
    let response = s.exchange(1);
    assert_eq!(response.status(), 200);
    // The echo is as large as the request and the client gave no room for
    // it beyond the first window.
    assert_eq!(response.body, &body[..65_535]);
    assert!(s.events.is_empty());
}

#[test]
fn more_data_than_a_stream_window_allows_resets_the_stream() {
    let mut s = Session::open_with(
        H2Config {
            initial_window_size: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Echo),
        &[],
    );
    s.request(1, &get_fields("/"), false);
    s.send(&wire::data(1, &[0; 1_000], false));
    assert!(
        s.events
            .iter()
            .all(|event| matches!(event, Event::WindowUpdate { stream: 1, .. }))
    );
    s.events.clear();
    // The window is full again, and this is one byte more.
    s.send(&wire::data(1, &[0; 1_001], false));
    s.expect_reset(1, code::FLOW_CONTROL_ERROR);
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}

#[test]
fn the_advertised_stream_window_applies_once_it_is_acknowledged() {
    let mut s = Session::start(
        H2Config {
            initial_window_size: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Echo),
    );
    s.write(PREFACE);
    s.send(&wire::settings(&[]));
    s.events.clear();
    // The client has not seen the server's SETTINGS yet, as far as the
    // server can tell, so it may still use the window every stream starts
    // with.
    s.request(1, &get_fields("/"), false);
    s.send(&wire::data(1, &[7; 2_000], false));
    assert!(s.events.is_empty(), "{:?}", s.events);
    // Once it has, its window is 1,000 with 2,000 used. The server has
    // taken those bytes, and says so at once, or the client could never
    // send again.
    s.send(&wire::settings_ack());
    assert_eq!(
        s.next(),
        Event::WindowUpdate {
            stream: 1,
            increment: 2_000
        }
    );
    s.send(&wire::data(1, &[7; 1_000], true));
    assert_eq!(s.script().request(1).body.len(), 3_000);
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn a_smaller_window_from_the_client_takes_room_away_from_open_streams() {
    let mut s = Session::open_held();
    let body = pattern(100_000);
    s.grant(0, 1 << 20);
    s.get(1, "/");
    s.reply(respond(1, body.clone()));
    let mut got = s.exchange(1);
    assert_eq!(got.body.len(), 65_535);

    // The stream has used 65,535 of what is now a window of 10,000.
    s.settings(&[(setting::INITIAL_WINDOW_SIZE, 10_000)]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(s.wire.window(1), -55_535);
    // Giving back what was taken away brings the window to nothing.
    s.grant(1, 55_535);
    assert!(s.events.is_empty());
    s.grant(1, 1);
    let more = s.exchange(1);
    assert_eq!(more.data_frames, [1]);
    got.body.extend_from_slice(&more.body);
    // A larger window gives room to open streams as well.
    s.settings(&[(setting::INITIAL_WINDOW_SIZE, 1_000_000)]);
    assert_eq!(s.next(), Event::SettingsAck);
    let more = s.exchange(1);
    assert!(more.ended);
    got.body.extend_from_slice(&more.body);
    assert_eq!(got.body, body);
}

#[test]
fn a_window_of_one_byte_is_used() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, _| respond(stream, b"abc".to_vec())),
        &[(setting::INITIAL_WINDOW_SIZE, 1)],
    );
    s.get(1, "/");
    let got = s.exchange(1);
    assert_eq!(got.body, b"a");
    s.grant(1, 1);
    assert_eq!(s.exchange(1).body, b"b");
    s.grant(1, 1);
    let got = s.exchange(1);
    assert_eq!(got.body, b"c");
    assert!(got.ended);
}

#[test]
fn the_end_of_a_stream_needs_no_window() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.reply(vec![HttpOut::Head {
        stream: 1,
        response: HttpResponse::new(200).body(vec![b'x'; 65_535]),
    }]);
    let got = s.exchange(1);
    assert_eq!(got.body.len(), 65_535);
    assert!(!got.ended);
    assert_eq!((s.wire.window(1), s.wire.conn_window()), (0, 0));
    s.reply(vec![HttpOut::End { stream: 1 }]);
    assert_eq!(
        s.next(),
        Event::Data {
            stream: 1,
            data: Vec::new(),
            end_stream: true
        }
    );
    assert!(s.events.is_empty());
}

#[test]
fn a_response_with_no_window_at_all_still_gets_its_head() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, _| respond(stream, b"body".to_vec())),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.get(1, "/");
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert!(got.data_frames.is_empty() && !got.ended);
    s.grant(1, 100);
    let got = s.exchange(1);
    assert_eq!(got.body, b"body");
    assert!(got.ended);
}

#[test]
fn a_window_update_of_zero_is_an_error() {
    // On a stream it is that stream's error.
    let mut s = Session::open_held();
    s.get(1, "/");
    s.send(&wire::window_update(1, 0));
    s.expect_reset(1, code::PROTOCOL_ERROR);
    assert_eq!(s.script().closed, [1]);
    s.expect_alive();
    // On the connection it is the connection's.
    s.send(&wire::window_update(0, 0));
    s.expect_goaway(code::PROTOCOL_ERROR);
}

#[test]
fn a_window_may_not_grow_beyond_the_largest_there_is() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.get(3, "/");
    // Up to the limit is fine.
    s.send(&wire::window_update(1, 0x7fff_ffff - 65_535));
    assert!(s.events.is_empty());
    s.send(&wire::window_update(1, 1));
    s.expect_reset(1, code::FLOW_CONTROL_ERROR);
    assert_eq!(s.script().closed, [1]);
    // The other stream and the connection go on.
    s.reply(respond(3, b"fine".to_vec()));
    assert_eq!(s.exchange(3).body, b"fine");
    s.send(&wire::window_update(0, 0x7fff_ffff - 65_535 + 4));
    assert!(s.events.is_empty());
    s.send(&wire::window_update(0, 1));
    s.expect_goaway(code::FLOW_CONTROL_ERROR);
}

#[test]
fn settings_may_not_push_a_stream_window_beyond_the_largest_there_is() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.send(&wire::window_update(1, 0x7fff_ffff - 65_535));
    s.send(&wire::settings(&[(setting::INITIAL_WINDOW_SIZE, 65_535)]));
    assert_eq!(s.next(), Event::SettingsAck);
    s.send(&wire::settings(&[(setting::INITIAL_WINDOW_SIZE, 65_536)]));
    let (last, _) = s.expect_goaway(code::FLOW_CONTROL_ERROR);
    assert_eq!(last, 1);
    assert_eq!(s.script().closed, [1]);
}

#[test]
fn a_window_size_that_overflows_a_stream_window_is_an_error_whatever_else_its_frame_holds() {
    // The window of stream 1 is made the largest there is, so one byte more
    // for every stream takes it past. A value later in the same frame that
    // would not does not undo that, and neither does one before it.
    let over = (setting::INITIAL_WINDOW_SIZE, 65_536);
    let fine = (setting::INITIAL_WINDOW_SIZE, 100);
    for values in [
        &[over, fine][..],
        &[fine, over][..],
        &[fine, over, fine][..],
    ] {
        let mut s = Session::open_held();
        s.get(1, "/");
        s.send(&wire::window_update(1, 0x7fff_ffff - 65_535));
        s.send(&wire::settings(values));
        let (last, why) = s.expect_goaway(code::FLOW_CONTROL_ERROR);
        assert_eq!(last, 1);
        assert_eq!(
            why,
            "SETTINGS_INITIAL_WINDOW_SIZE overflows a stream window"
        );
        assert_eq!(s.script().closed, [1]);
    }

    // What is wrong first in a frame is what is answered.
    let push = (setting::ENABLE_PUSH, 2);
    for (values, want) in [
        (&[over, push][..], code::FLOW_CONTROL_ERROR),
        (&[push, over][..], code::PROTOCOL_ERROR),
    ] {
        let mut s = Session::open_held();
        s.get(1, "/");
        s.send(&wire::window_update(1, 0x7fff_ffff - 65_535));
        s.send(&wire::settings(values));
        s.expect_goaway(want);
    }
}

#[test]
fn the_last_window_size_of_a_settings_frame_is_the_one_in_force() {
    let whole = |stream| HttpOut::Response {
        stream,
        response: HttpResponse::new(200).body(Bytes::from(vec![b'x'; 100])),
    };
    let settings = [(setting::INITIAL_WINDOW_SIZE, 0)];
    let mut s = Session::open_with(H2Config::default(), Script::new(Answer::Hold), &settings);
    s.get(1, "/");
    s.reply(vec![whole(1)]);
    let head = s.exchange(1);
    assert_eq!(head.status(), 200);
    assert!(head.body.is_empty());

    // Room for five bytes, for none, and for three: three it is.
    s.settings(&[
        (setting::INITIAL_WINDOW_SIZE, 5),
        (setting::INITIAL_WINDOW_SIZE, 0),
        (setting::INITIAL_WINDOW_SIZE, 3),
    ]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(s.exchange(1).body.len(), 3);

    // A stream that is opened after it starts with the same.
    s.get(3, "/");
    s.reply(vec![whole(3)]);
    assert_eq!(s.exchange(3).body.len(), 3);
    s.expect_alive();
}

#[test]
fn a_window_update_has_four_bytes_and_a_stream_that_exists() {
    for (bytes, code) in [
        (
            wire::frame(kind::WINDOW_UPDATE, 0, 0, &[0, 0, 1]),
            code::FRAME_SIZE_ERROR,
        ),
        (
            wire::frame(kind::WINDOW_UPDATE, 0, 1, &[0, 0, 0, 1, 0]),
            code::FRAME_SIZE_ERROR,
        ),
        (wire::window_update(1, 100), code::PROTOCOL_ERROR),
        (wire::window_update(2, 100), code::PROTOCOL_ERROR),
    ] {
        let mut s = Session::open(H2Config::default());
        s.send(&bytes);
        s.expect_goaway(code);
    }
    // The reserved bit means nothing.
    let mut s = Session::open(H2Config::default());
    s.send(&wire::frame(kind::WINDOW_UPDATE, 0xff, 0, &[0x80, 0, 0, 1]));
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn a_window_update_for_a_stream_that_has_just_closed_is_ignored() {
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    assert!(s.exchange(1).ended);
    s.send(&wire::window_update(1, 1_000));
    s.send(&wire::rst_stream(1, code::CANCEL));
    s.send(&wire::window_update(1, 0x7fff_ffff));
    assert!(s.events.is_empty(), "{:?}", s.events);
    s.expect_alive();
}

#[test]
fn padding_is_counted_and_given_back() {
    let mut s = Session::open(H2Config {
        initial_window_size: 20_000,
        connection_window_size: 65_535,
        ..H2Config::default()
    });
    s.request(1, &get_fields("/padded"), false);
    // Each frame is 1,000 bytes of data in 1,256 bytes of payload.
    for i in 0..30 {
        s.send(&wire::padded_data(1, &[i as u8; 1_000], 255, i == 29));
    }
    let request = s.script().request(1);
    assert_eq!(request.body.len(), 30_000);
    assert!(
        request
            .body
            .chunks(1_000)
            .enumerate()
            .all(|(i, chunk)| chunk.iter().all(|&byte| byte == i as u8))
    );
    // The stream gets room back each time half its window has been taken:
    // after 8, 16 and 24 frames. The connection gets it back after 27.
    assert_eq!(s.window_updates(1), 3 * 8 * 1_256);
    assert_eq!(s.window_updates(0), 27 * 1_256);
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn padding_alone_can_fill_a_window() {
    let mut s = Session::open_with(
        H2Config {
            initial_window_size: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Echo),
        &[],
    );
    s.request(1, &get_fields("/"), false);
    // No data at all, and still 256 bytes of the window each time.
    let padded = wire::frame(kind::DATA, flag::PADDED, 1, &[255; 256]);
    s.send(&padded);
    assert!(s.events.is_empty());
    s.send(&padded);
    assert_eq!(s.window_updates(1), 512);
    s.send(&wire::data(1, b"end", true));
    assert_eq!(&s.script().request(1).body[..], b"end");
}

#[test]
fn the_connection_window_is_given_back_for_data_that_is_thrown_away() {
    let mut s = Session::open_with(
        H2Config {
            connection_window_size: 65_535,
            ..H2Config::default()
        },
        Script::new(Answer::Echo),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.grant(0, 1 << 20);
    s.script_mut().limits = vec![("/small", 10)];
    let flood = vec![0u8; 150_000];

    // A stream the server reset because the request was malformed. The
    // client may not know yet and go on sending.
    s.request(1, &[(":method", "POST"), (":path", "/")], false);
    s.expect_reset(1, code::PROTOCOL_ERROR);
    s.upload(1, &flood, true);
    assert_eq!(s.window_updates(1), 0);

    // A stream whose request was answered 413.
    s.request(
        3,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/small"),
            ("content-length", "150000"),
        ],
        false,
    );
    assert_eq!(s.exchange(3).status(), 413);
    s.upload(3, &flood, true);
    assert_eq!(s.window_updates(3), 0);

    // A stream the client reset itself, and then went on sending on. That
    // is an error of its own, once.
    s.request(5, &get_fields("/"), false);
    s.send(&wire::rst_stream(5, code::CANCEL));
    s.upload(5, &flood, true);
    s.expect_reset(5, code::STREAM_CLOSED);

    // None of it was a request.
    assert!(s.script().requests.is_empty());
    assert!(s.window_updates(0) >= 450_000 - 65_535);
    assert!(s.events.is_empty(), "{:?}", s.events);

    // And the connection has room for a real one.
    s.post(7, "/upload", &flood);
    assert_eq!(s.script().request(7).body.len(), flood.len());
    let response = s.exchange(7);
    assert_eq!(response.body.len(), flood.len());
    assert!(response.ended);
}

#[test]
fn output_waits_for_a_connection_that_takes_little_at_a_time() {
    for window in [1, 7, 100, 4_000] {
        let mut s = Session::open_with(
            H2Config::default(),
            Script::new(Answer::Echo),
            &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
        );
        s.grant(0, 1 << 20);
        s.client.set_window(window);
        let body = pattern(if window == 1 { 3_000 } else { 70_000 });
        s.post(1, "/slow", &body);
        s.send(&wire::ping(*b"12345678"));
        let response = s.exchange(1);
        assert_eq!(response.body, body, "window {window}");
        assert!(response.ended);
        assert_eq!(s.window_updates(0), 0);
        assert_eq!(s.window_updates(1), 0);
        assert_eq!(s.next(), Event::PingAck(*b"12345678"));
        assert!(s.events.is_empty());
    }
}

#[test]
fn a_streamed_response_keeps_its_order_across_many_small_pieces() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.grant(0, 1 << 20);
    s.client.set_window(300);
    s.get(1, "/");
    let body = pattern(20_000);
    let mut outs = vec![HttpOut::Head {
        stream: 1,
        response: HttpResponse::new(200),
    }];
    outs.extend(body.chunks(333).map(|piece| HttpOut::Data {
        stream: 1,
        data: Bytes::copy_from_slice(piece),
    }));
    outs.push(HttpOut::End { stream: 1 });
    s.reply(outs);
    let response = s.exchange(1);
    assert_eq!(response.body, body);
    assert!(response.ended);
}
