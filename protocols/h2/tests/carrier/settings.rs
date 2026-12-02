//! SETTINGS after the start of a connection, and PING.

use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session};
use crate::wire::{self, Event, code, flag, kind, setting};

#[test]
fn every_settings_frame_is_acknowledged_in_its_place() {
    let mut s = Session::open(H2Config::default());
    s.settings(&[]);
    assert_eq!(s.next(), Event::SettingsAck);
    // Values that mean nothing to a server, and values that mean nothing
    // to anyone.
    s.settings(&[
        (setting::MAX_CONCURRENT_STREAMS, 0),
        (setting::ENABLE_PUSH, 1),
        (setting::ENABLE_PUSH, 0),
        (setting::MAX_HEADER_LIST_SIZE, 10),
        (setting::ENABLE_CONNECT_PROTOCOL, 1),
        (0x99, 7),
        (0xffff, u32::MAX),
    ]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert!(s.events.is_empty());

    // An acknowledgement keeps its place among the other answers.
    let mut bytes = wire::ping(*b"first...");
    bytes.extend(wire::settings(&[]));
    bytes.extend(wire::ping(*b"second.."));
    s.wire.sent_settings(&[]);
    s.send(&bytes);
    assert_eq!(s.next(), Event::PingAck(*b"first..."));
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(s.next(), Event::PingAck(*b"second.."));

    // A frame as full of settings as a frame can be.
    let many: Vec<(u16, u32)> = (0..2_730).map(|i| (0x100 + i as u16, i)).collect();
    s.settings(&many);
    assert_eq!(s.next(), Event::SettingsAck);
    assert!(s.events.is_empty());

    // An acknowledgement of nothing is ignored.
    s.send(&wire::settings_ack());
    s.send(&wire::settings_ack());
    assert!(s.events.is_empty());

    // None of it stands in the way of a request.
    s.get(1, "/");
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn a_ping_comes_back_as_it_was_sent() {
    let mut s = Session::open(H2Config::default());
    for payload in [[0u8; 8], [0xff; 8], [0, 1, 2, 3, 4, 5, 6, 7]] {
        s.send(&wire::ping(payload));
        assert_eq!(s.next(), Event::PingAck(payload));
    }
    // Flags that a PING does not have are ignored.
    s.send(&wire::frame(kind::PING, 0xfe, 0, b"flagged!"));
    assert_eq!(s.next(), Event::PingAck(*b"flagged!"));
    // An acknowledgement answers nothing that was asked.
    s.send(&wire::frame(kind::PING, flag::ACK, 0, b"unasked!"));
    assert!(s.events.is_empty());

    // In the middle of a request, the answer does not wait for it.
    s.request(
        1,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        false,
    );
    s.send(&wire::data(1, b"half", false));
    s.send(&wire::ping(*b"between."));
    assert_eq!(s.next(), Event::PingAck(*b"between."));
    assert!(s.events.is_empty());
    s.send(&wire::data(1, b" and half", true));
    assert_eq!(s.exchange(1).body, b"half and half");
}

#[test]
fn a_smaller_header_table_is_taken_up_in_the_next_header_block() {
    let mut s = Session::open(H2Config::default());
    // The same response each time, and so the same header block. The
    // client's decoder, in `wire`, refuses a block that does not begin by
    // taking up a table that was made smaller.
    let head_length = |s: &mut Session, stream: u32| {
        s.get(stream, "/");
        assert_eq!(s.exchange(stream).status(), 200);
        let head = s
            .wire
            .kinds
            .iter()
            .rev()
            .find(|frame| frame.0 == kind::HEADERS);
        head.unwrap().3
    };
    let plain = head_length(&mut s, 1);
    s.settings(&[(setting::HEADER_TABLE_SIZE, 0)]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(head_length(&mut s, 3), plain + 1);
    assert_eq!(head_length(&mut s, 5), plain);

    // A larger one is not taken up, so there is nothing to say.
    s.settings(&[(setting::HEADER_TABLE_SIZE, 1 << 20)]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(head_length(&mut s, 7), plain);

    // When it changes twice before the next block, the smallest is what
    // has to be said.
    let mut s = Session::open(H2Config::default());
    let plain = head_length(&mut s, 1);
    s.settings(&[
        (setting::HEADER_TABLE_SIZE, 100),
        (setting::HEADER_TABLE_SIZE, 0),
        (setting::HEADER_TABLE_SIZE, 4_096),
    ]);
    assert_eq!(s.next(), Event::SettingsAck);
    assert_eq!(head_length(&mut s, 3), plain + 1);
    assert_eq!(head_length(&mut s, 5), plain);
}

#[test]
fn a_larger_frame_size_from_the_client_is_not_taken_up() {
    let script = Script::with(|stream, _| {
        vec![HttpOut::Response {
            stream,
            response: HttpResponse::new(200)
                .header("x-large", vec![b'x'; 40_000])
                .body(vec![b'y'; 60_000]),
        }]
    });
    let mut s = Session::open_with(
        H2Config::default(),
        script,
        &[(setting::MAX_FRAME_SIZE, 1 << 20)],
    );
    s.get(1, "/");
    let got = s.exchange(1);
    assert_eq!(got.body, vec![b'y'; 60_000]);
    assert_eq!(got.data_frames, [16_384, 16_384, 16_384, 10_848]);
    assert_eq!(got.head_frames, [3]);
    assert!(s.wire.kinds.iter().all(|frame| frame.3 <= 16_384));
}

#[test]
fn a_flood_of_settings_frames_closes_the_connection() {
    let config = H2Config {
        max_resets: 10,
        ..H2Config::default()
    };
    // The two SETTINGS frames that the start of a connection asks of a
    // client are behind it: its own, and its acknowledgement of the
    // server's. Ten more are taken and answered.
    let mut s = Session::open(config.clone());
    for _ in 0..10 {
        s.settings(&[(setting::ENABLE_PUSH, 0)]);
        assert_eq!(s.next(), Event::SettingsAck);
    }
    s.expect_alive();
    // One more in the same half minute is one too many, as it is for
    // resets.
    s.send(&wire::settings(&[(setting::ENABLE_PUSH, 0)]));
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 0);
    assert_eq!(why, "too many SETTINGS frames");

    // An acknowledgement that answers nothing is a SETTINGS frame like any
    // other, and the count starts again when its time is up.
    let mut s = Session::open(config.clone());
    for _ in 0..6 {
        s.settings(&[]);
        assert_eq!(s.next(), Event::SettingsAck);
    }
    for _ in 0..4 {
        s.send(&wire::settings_ack());
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    s.advance(30 * SECOND);
    for _ in 0..10 {
        s.send(&wire::settings_ack());
    }
    s.expect_alive();
    s.send(&wire::settings_ack());
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many SETTINGS frames");

    // The count is the SETTINGS frames' own. Resets are counted apart, so
    // as many of each as are allowed are taken together.
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    for n in 0..10 {
        s.get(1 + 2 * n, "/");
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
        s.settings(&[]);
        assert_eq!(s.next(), Event::SettingsAck);
    }
    s.expect_alive();
}

#[test]
fn the_limit_on_settings_frames_holds_across_any_stretch_of_the_window() {
    let config = H2Config {
        max_resets: 10,
        reset_window: 30 * SECOND,
        idle_timeout: 600 * SECOND,
        ..H2Config::default()
    };
    let mut s = Session::open(config);
    // Nothing is counted for the length of a window. Then one SETTINGS
    // frame, and nine more a nanosecond short of a window after it, four of
    // them acknowledgements that answer nothing: ten within the window,
    // which is what is allowed.
    s.advance(30 * SECOND);
    s.settings(&[]);
    assert_eq!(s.next(), Event::SettingsAck);
    s.advance(30 * SECOND - 1);
    for _ in 0..5 {
        s.settings(&[]);
        assert_eq!(s.next(), Event::SettingsAck);
    }
    for _ in 0..4 {
        s.send(&wire::settings_ack());
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    // A nanosecond on, the first is a whole window old and counts no more,
    // so there is room for one. The nine are a nanosecond old. A count that
    // began again here, a window after the first, would take ten on top of
    // them.
    s.advance(1);
    let mut taken = 0;
    for _ in 0..20 {
        s.send(&wire::settings(&[]));
        if s.is_done() {
            break;
        }
        taken += 1;
    }
    assert_eq!(
        taken, 1,
        "SETTINGS frames taken a nanosecond after nine others"
    );
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many SETTINGS frames");
}
