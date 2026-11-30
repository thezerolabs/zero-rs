//! The states of a stream: which frames may come when, and what a frame
//! out of turn costs.

use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{Session, get_fields};
use crate::wire::{self, code, setting};

fn respond(stream: u64) -> HttpOut {
    HttpOut::Response {
        stream,
        response: HttpResponse::text(200, "done"),
    }
}

#[test]
fn a_client_opens_odd_streams_only() {
    for stream in [2, 4, 0x7fff_fffe] {
        let mut s = Session::open(H2Config::default());
        let block = s.block(&get_fields("/"));
        s.send(&wire::headers(stream, &block, true));
        s.expect_goaway(code::PROTOCOL_ERROR);
        assert!(s.script().requests.is_empty());
    }
}

#[test]
fn stream_ids_only_go_up() {
    let mut s = Session::open(H2Config::default());
    s.get(5, "/five");
    assert_eq!(s.exchange(5).status(), 200);
    // Opening 5 closed 1 and 3 for good, though they were never used.
    let block = s.block(&get_fields("/three"));
    s.send(&wire::headers(3, &block, true));
    let (last, _) = s.expect_goaway(code::PROTOCOL_ERROR);
    assert_eq!(last, 5);
    assert_eq!(s.script().requests.len(), 1);
}

#[test]
fn the_highest_stream_id_can_be_used() {
    let mut s = Session::open(H2Config::default());
    s.get(0x7fff_ffff, "/last");
    assert_eq!(s.exchange(0x7fff_ffff).status(), 200);
    s.expect_alive();
}

#[test]
fn frames_for_a_stream_that_was_never_opened_end_the_connection() {
    for bytes in [
        wire::data(1, b"x", true),
        wire::data(1, &[], false),
        wire::rst_stream(1, code::CANCEL),
        wire::data(2, b"x", true),
        wire::rst_stream(2, code::CANCEL),
    ] {
        let mut s = Session::open(H2Config::default());
        s.send(&bytes);
        s.expect_goaway(code::PROTOCOL_ERROR);
    }
    // A stream above the ones that were used is as idle as any.
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    s.exchange(1);
    s.send(&wire::data(3, b"x", true));
    let (last, _) = s.expect_goaway(code::PROTOCOL_ERROR);
    assert_eq!(last, 1);
}

#[test]
fn only_control_frames_may_follow_the_end_of_a_request() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.send(&wire::window_update(1, 10));
    s.send(&wire::priority(1, 0, 1));
    assert!(s.events.is_empty());
    s.send(&wire::data(1, b"more", false));
    s.expect_reset(1, code::STREAM_CLOSED);
    assert_eq!(s.script().closed, [1]);

    // A second header block is as wrong as more data.
    s.get(3, "/");
    let block = s.block(&[("x-trailer", "1")]);
    s.send(&wire::headers(3, &block, true));
    s.expect_reset(3, code::STREAM_CLOSED);
    assert_eq!(s.script().closed, [1, 3]);
    s.expect_alive();

    // What the handler then says about them goes nowhere.
    s.reply(vec![respond(1), respond(3)]);
    assert!(s.events.is_empty());
}

#[test]
fn a_stream_the_client_reset_stays_closed() {
    let mut s = Session::open_held();
    s.request(1, &get_fields("/"), false);
    s.send(&wire::rst_stream(1, code::CANCEL));
    assert!(s.events.is_empty());
    // The request never got as far as the handler, so nothing is closed
    // for it.
    assert!(s.script().requests.is_empty());
    assert!(s.script().closed.is_empty());
    // More data is an error of that stream, which is said once.
    s.send(&wire::data(1, b"late", false));
    s.expect_reset(1, code::STREAM_CLOSED);
    s.send(&wire::data(1, b"later", true));
    s.send(&wire::rst_stream(1, code::CANCEL));
    s.send(&wire::window_update(1, 5));
    assert!(s.events.is_empty());

    // A header block likewise.
    s.request(3, &get_fields("/"), false);
    s.send(&wire::rst_stream(3, code::NO_ERROR));
    let block = s.block(&get_fields("/again"));
    s.send(&wire::headers(3, &block, true));
    s.expect_reset(3, code::STREAM_CLOSED);
    s.send(&wire::headers(3, &block, true));
    assert!(s.events.is_empty());
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}

#[test]
fn a_stream_that_ended_in_order_stays_closed() {
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    assert!(s.exchange(1).ended);
    s.send(&wire::data(1, b"x", true));
    s.expect_reset(1, code::STREAM_CLOSED);
    s.expect_alive();

    // A request on it would be a second request on one stream.
    s.get(3, "/");
    assert!(s.exchange(3).ended);
    let block = s.block(&get_fields("/again"));
    s.send(&wire::headers(3, &block, true));
    let (last, _) = s.expect_goaway(code::STREAM_CLOSED);
    assert_eq!(last, 3);
    assert_eq!(s.script().requests.len(), 2);
}

#[test]
fn a_reset_from_the_client_ends_the_exchange() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.get(3, "/");
    s.send(&wire::rst_stream(1, code::CANCEL));
    assert_eq!(s.script().closed, [1]);
    assert_eq!(s.script().held(), [3]);
    assert!(s.events.is_empty());
    // The answer comes too late and is not sent.
    s.reply(vec![respond(1), respond(3)]);
    assert!(s.exchange(1).is_empty());
    assert_eq!(s.exchange(3).body, b"done");
    assert!(s.events.is_empty());
}

#[test]
fn a_reset_stops_a_response_that_is_on_its_way() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(200).body(vec![0u8; 200_000]),
    }]);
    // The handler ended the exchange with its response, so the reset is
    // not news to it.
    assert_eq!(s.exchange(1).body.len(), 65_535);
    s.send(&wire::rst_stream(1, code::CANCEL));
    assert!(s.script().closed.is_empty());
    // Room that comes now is not used for it.
    s.grant(0, 1_000_000);
    s.send(&wire::window_update(1, 1_000_000));
    assert!(s.events.is_empty(), "{:?}", s.events);
    s.expect_alive();
}

#[test]
fn streams_beyond_the_limit_are_refused() {
    let mut s = Session::open_with(
        H2Config {
            max_concurrent_streams: 3,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    assert_eq!(s.wire.theirs[&setting::MAX_CONCURRENT_STREAMS], 3);
    // A request that is still arriving counts as much as one being
    // answered.
    s.get(1, "/");
    s.request(3, &get_fields("/"), false);
    s.get(5, "/");
    s.request(7, &get_fields("/refused"), false);
    s.expect_reset(7, code::REFUSED_STREAM);
    assert_eq!(s.script().held(), [1, 5]);
    // The client may have sent more before it heard.
    s.send(&wire::data(7, b"body", true));
    assert!(s.events.is_empty());

    // When a stream ends there is room for another.
    s.reply(vec![respond(5)]);
    assert!(s.exchange(5).ended);
    s.get(9, "/");
    assert_eq!(s.script().held(), [1, 9]);
    s.get(11, "/refused");
    s.expect_reset(11, code::REFUSED_STREAM);
    // So there is when the client resets one.
    s.send(&wire::rst_stream(3, code::CANCEL));
    s.get(13, "/");
    assert_eq!(s.script().held(), [1, 9, 13]);
    assert_eq!(s.script().requests.len(), 4);
    s.expect_alive();
}

#[test]
fn a_limit_of_no_streams_refuses_every_request() {
    let mut s = Session::open(H2Config {
        max_concurrent_streams: 0,
        ..H2Config::default()
    });
    s.get(1, "/");
    s.expect_reset(1, code::REFUSED_STREAM);
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}
