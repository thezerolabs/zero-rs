//! The minimum rate. A client that is owed a response is given a time to
//! take it in, and what it takes buys more of that time only at the rate:
//! a byte now and then buys next to none. The same holds for a request
//! body the client has begun to send.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_core::Nanos;
use zr_gateway::{Budget, CloseReason};
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session};
use crate::wire::{self, Event, code, setting};

/// The time a stalled stream, and stalled output, is given by default.
const GRACE: Nanos = 30 * SECOND;

/// Just inside that time.
const GAP: Nanos = GRACE - SECOND;

/// A whole response with a body of `length` bytes.
fn whole(stream: u32, length: usize) -> HttpOut {
    HttpOut::Response {
        stream: u64::from(stream),
        response: HttpResponse::new(200).body(vec![b'w'; length]),
    }
}

/// The fields of a request whose body follows.
const POST: [(&str, &str); 4] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
];

/// Whether the server has answered or reset `stream`.
fn answered(s: &Session, stream: u32) -> bool {
    s.events.iter().any(|event| {
        matches!(
            event,
            Event::Headers { stream: id, .. } | Event::Reset { stream: id, .. } if *id == stream
        )
    })
}

/// Whether the server has reset every one of `streams`.
fn all_reset(s: &Session, streams: &[u32]) -> bool {
    streams.iter().all(|stream| {
        s.events
            .iter()
            .any(|event| matches!(event, Event::Reset { stream: id, .. } if id == stream))
    })
}

/// Runs a client that does `act` every [`GAP`], until `given_up` says the
/// server has given it up or ten times [`GRACE`] has passed. The carrier is
/// driven at every time it asks for on the way, and what it sends is read
/// only if `reads` says so. Returns how long the server took to give the
/// client up, if it did.
fn now_and_then(
    s: &mut Session,
    reads: bool,
    mut act: impl FnMut(&mut Session),
    given_up: impl Fn(&Session) -> bool,
) -> Option<Nanos> {
    let start = s.now;
    let mut act_at = start + GAP;
    while s.now < start + 10 * GRACE {
        s.now = match s.next_timeout() {
            Some(at) if at > s.now && at < act_at => at,
            _ => act_at,
        };
        if reads {
            s.pump();
        } else {
            s.drive();
        }
        if given_up(s) {
            return Some(s.now - start);
        }
        if s.now == act_at {
            act(s);
            act_at += GAP;
            if given_up(s) {
                return Some(s.now - start);
            }
        }
    }
    None
}

/// A connection whose client allows no data on its streams, and a budget
/// that what the connection holds is charged to.
fn no_room() -> (Session, Budget) {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = budget.clone();
    (s, budget)
}

#[test]
fn a_whole_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.get(1, "/");
    s.reply(vec![whole(1, 10_000)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before + 10_000);

    let took = now_and_then(&mut s, true, |s| s.grant(1, 1), |s| all_reset(s, &[1]))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    let got = s.exchange(1);
    assert_eq!(got.reset, Some(code::CANCEL));
    // Every byte it was given room for went out before that.
    assert!(got.body.len() <= 2, "{} bytes", got.body.len());
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_streamed_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.get(1, "/");
    s.reply(vec![
        HttpOut::Head {
            stream: 1,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 1,
            data: Bytes::from(vec![b'w'; 10_000]),
        },
    ]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before + 10_000);

    let took = now_and_then(&mut s, true, |s| s.grant(1, 1), |s| all_reset(s, &[1]))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(s.exchange(1).reset, Some(code::CANCEL));
    // The handler held the exchange, so it is told.
    assert_eq!(s.script().closed, [1]);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_client_that_takes_a_byte_from_the_connection_now_and_then_is_closed_within_twice_the_time_for_stalled_output()
 {
    let budget = Budget::new(1 << 20);
    // The client leaves all the room a response could want, on its streams
    // and on the connection, so only the connection itself holds one back.
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.get(1, "/");
    s.grant(0, 1 << 20);
    // The connection takes ten bytes of the response, and then a byte each
    // time the client reads one.
    s.client.set_window(10);
    s.deliver(vec![whole(1, 200_000)]);
    assert!(budget.used() > before);

    let a_byte = |s: &mut Session| {
        assert_eq!(s.read_up_to(1), 1);
        s.drive();
    };
    let took = now_and_then(&mut s, false, a_byte, Session::is_done)
        .expect("the connection is still open after ten times the time for stalled output");
    assert!(took <= 2 * GRACE, "closed after {took} ns");
    assert_eq!(s.next_timeout(), None);
    s.read();
    assert!(!s.finished);
    assert_eq!(
        s.closed,
        Some(CloseReason::Peer {
            code: 1,
            reason: Bytes::from_static(b"write timed out"),
        })
    );
    assert_eq!(budget.used(), before);
}

#[test]
fn a_byte_of_room_on_the_connection_now_and_then_does_not_keep_the_streams_that_wait_for_it() {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    let streams = [1, 3, 5, 7];
    for stream in streams {
        s.get(stream, "/");
    }
    s.reply(streams.iter().map(|&id| whole(id, 100_000)).collect());
    // The window of the connection is used up, and all four wait for more.
    let sent: usize = streams.iter().map(|&id| s.exchange(id).body.len()).sum();
    assert_eq!(sent, 65_535);
    assert_eq!(budget.used(), before + 4 * 100_000 - 65_535);

    // One byte of it goes to one of them. The others got nothing.
    let took = now_and_then(&mut s, true, |s| s.grant(0, 1), |s| all_reset(s, &streams))
        .expect("streams are still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    let mut trickled = 0;
    for stream in streams {
        let got = s.exchange(stream);
        assert_eq!(got.reset, Some(code::CANCEL), "stream {stream}");
        trickled += got.body.len();
    }
    assert!(trickled <= 2, "{trickled} bytes");
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_client_that_takes_a_response_at_the_minimum_rate_is_not_cut_off() {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.grant(0, 1 << 20);
    s.get(1, "/");
    s.reply(vec![whole(1, 200_000)]);
    assert_eq!(s.exchange(1).status(), 200);

    // Room for 1,024 bytes a second, for five times the time a stalled
    // stream is given.
    for _ in 0..150 {
        s.grant(1, 1_024);
        s.advance(SECOND);
    }
    let got = s.exchange(1);
    assert_eq!(got.reset, None);
    assert_eq!(got.body.len(), 150 * 1_024);

    // And then for the rest.
    s.grant(1, 200_000);
    let got = s.exchange(1);
    assert_eq!(got.body.len(), 200_000 - 150 * 1_024);
    assert!(got.ended);
    assert_eq!(got.reset, None);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_client_that_takes_a_large_response_at_the_minimum_rate_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    // 3 MB could not drain within ten minutes at 1,024 bytes a second: the
    // client has to take it faster than that.
    let budget = Budget::new(4 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.grant(0, 4 << 20);
    s.get(1, "/");
    s.reply(vec![whole(1, 3_000_000)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(budget.used() >= before + 3_000_000);

    let start = s.now;
    while !all_reset(&s, &[1]) {
        assert!(
            s.now < start + 2 * GRACE,
            "the stream is still open after twice the time for a stalled stream"
        );
        s.grant(1, 1_024);
        s.advance(SECOND);
    }
    let got = s.exchange(1);
    assert_eq!(got.reset, Some(code::CANCEL));
    assert!(!got.ended);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_client_that_takes_a_response_at_half_the_minimum_rate_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.grant(0, 1 << 20);
    s.get(1, "/");
    s.reply(vec![whole(1, 200_000)]);
    assert_eq!(s.exchange(1).status(), 200);

    // Room for 512 bytes a second. Each second of it buys half a second.
    let start = s.now;
    while !all_reset(&s, &[1]) {
        assert!(
            s.now < start + 2 * GRACE,
            "the stream is still open after twice the time for a stalled stream"
        );
        s.grant(1, 512);
        s.advance(SECOND);
    }
    let got = s.exchange(1);
    assert_eq!(got.reset, Some(code::CANCEL));
    assert!(!got.ended);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn streams_that_wait_for_the_window_of_the_connection_owe_the_minimum_rate_once_between_them() {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    let streams = [1, 3, 5, 7];
    for stream in streams {
        s.get(stream, "/");
    }
    s.reply(streams.iter().map(|&id| whole(id, 150_000)).collect());

    // Room on the connection for 2,048 bytes a second, which the four take
    // by turns: twice the rate for the connection, and half of it for each
    // stream. Four times the time a stalled stream is given passes.
    for _ in 0..120 {
        s.advance(SECOND);
        s.grant(0, 2_048);
    }
    let mut sent = 0;
    for stream in streams {
        let got = s.exchange(stream);
        assert_eq!((got.status(), got.reset), (200, None), "stream {stream}");
        // Each had its turns.
        assert!(got.body.len() > 60_000, "stream {stream}");
        sent += got.body.len();
    }
    assert_eq!(sent, 65_535 + 120 * 2_048);

    // With room for the rest, every one of them is finished.
    s.grant(0, 1 << 20);
    for stream in streams {
        let got = s.exchange(stream);
        assert!(got.ended, "stream {stream}");
        assert_eq!(got.reset, None, "stream {stream}");
        sent += got.body.len();
    }
    assert_eq!(sent, 4 * 150_000);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_response_whose_own_window_stays_shut_is_not_kept_by_what_other_streams_send() {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.grant(0, 1 << 20);
    s.get(1, "/");
    s.get(3, "/");
    s.reply(vec![whole(1, 10_000), whole(3, 200_000)]);
    assert_eq!(s.exchange(1).status(), 200);

    // The client takes the second response at twice the rate, and none of
    // the first.
    for _ in 0..29 {
        s.grant(3, 2_048);
        s.advance(SECOND);
    }
    assert!(!all_reset(&s, &[1]));
    s.grant(3, 2_048);
    s.advance(SECOND);
    s.expect_reset(1, code::CANCEL);
    let got = s.exchange(3);
    assert_eq!((got.status(), got.reset), (200, None));
    assert_eq!(got.body.len(), 30 * 2_048);
    assert_eq!(budget.used(), before + 200_000 - 30 * 2_048);
    s.expect_alive();
}

#[test]
fn a_frame_that_carries_none_of_a_response_buys_it_no_time() {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.get(1, "/");
    s.reply(vec![whole(1, 10_000)]);
    assert_eq!(s.exchange(1).status(), 200);
    let due = s.now + GRACE;
    assert_eq!(s.next_timeout(), Some(due));

    // A PING, room on the connection that the stream cannot use, and a
    // SETTINGS frame that changes no window.
    s.advance(10 * SECOND);
    s.send(&wire::ping(*b"anybody?"));
    assert_eq!(s.next_timeout(), Some(due));
    s.advance(10 * SECOND);
    s.grant(0, 1_000);
    s.settings(&[(setting::ENABLE_PUSH, 0)]);
    assert_eq!(s.next_timeout(), Some(due));
    s.now = due - 1;
    s.pump();
    assert!(!all_reset(&s, &[1]));
    s.advance(1);
    s.expect_reset(1, code::CANCEL);
    assert_eq!(budget.used(), before);

    // A SETTINGS frame that opens the window by a byte lets that byte
    // through, and the byte buys the thousandth of a second it is worth.
    s.get(3, "/");
    s.reply(vec![whole(3, 10_000)]);
    assert_eq!(s.exchange(3).status(), 200);
    let due = s.now + GRACE;
    s.advance(10 * SECOND);
    s.settings(&[(setting::INITIAL_WINDOW_SIZE, 1)]);
    s.now = due;
    s.pump();
    assert!(!all_reset(&s, &[3]));
    s.advance(SECOND / 500);
    let got = s.exchange(3);
    assert_eq!(got.body.len(), 1);
    assert_eq!(got.reset, Some(code::CANCEL));
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_connection_that_takes_its_output_at_the_minimum_rate_is_kept_and_so_are_the_streams_that_wait_for_it()
 {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    let streams = [1, 3, 5];
    for stream in streams {
        s.get(stream, "/");
    }
    s.grant(0, 1 << 20);
    // The client leaves all the room the responses could want, and reads
    // 1,024 bytes a second from the connection. Each stream waits more than
    // the time a stalled stream is given for each of its turns to send,
    // behind frames that the connection has not taken.
    s.client.set_window(1_024);
    s.deliver(streams.iter().map(|&id| whole(id, 100_000)).collect());
    for _ in 0..150 {
        s.now += SECOND;
        assert_eq!(s.read_up_to(1_024), 1_024);
        s.drive();
        assert!(!s.is_done());
    }
    assert!(
        !s.events
            .iter()
            .any(|event| matches!(event, Event::Reset { .. })),
        "{:?}",
        s.events
    );

    // When it reads all there is, every response is whole.
    s.client.set_window(64 * 1024);
    s.pump();
    for stream in streams {
        let got = s.exchange(stream);
        assert_eq!(
            (got.status(), got.body.len(), got.ended, got.reset),
            (200, 100_000, true, None),
            "stream {stream}"
        );
    }
    s.expect_alive();
}

#[test]
fn a_request_body_moved_a_byte_now_and_then_is_answered_408_within_twice_the_time_for_a_stalled_stream()
 {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open(H2Config::default());
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.request(1, &POST, false);
    s.send(&wire::data(1, b"some", false));
    assert!(budget.used() > before);

    let a_byte = |s: &mut Session| s.send(&wire::data(1, b"x", false));
    let took = now_and_then(&mut s, true, a_byte, |s| answered(s, 1))
        .expect("the request is still unanswered after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "answered after {took} ns");
    let got = s.exchange(1);
    assert_eq!(got.status(), 408);
    assert_eq!(got.body, b"request timed out\n");
    assert!(got.ended);
    // The client is told to keep the rest.
    assert_eq!(got.reset, Some(code::NO_ERROR));
    assert!(s.script().requests.is_empty());
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_request_body_of_16_mib_sent_at_the_minimum_rate_is_accepted() {
    const LENGTH: usize = 16 << 20;
    let budget = Budget::new(64 << 20);
    let mut script = Script::new(Answer::Hold);
    script.limit = LENGTH;
    let mut s = Session::open_with(H2Config::default(), script, &[]);
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.request(1, &POST, false);

    // 1,024 bytes a second, for four and a half hours.
    let piece = [b'b'; 1_024];
    let pieces = LENGTH / piece.len();
    for sent in 1..=pieces {
        s.advance(SECOND);
        s.upload(1, &piece, sent == pieces);
        // Room is given back as the body arrives, and nothing else is said.
        s.window_updates(0);
        s.window_updates(1);
        assert!(s.events.is_empty(), "with {sent} KiB sent: {:?}", s.events);
    }
    let requests = &s.script().requests;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1.body.len(), LENGTH);

    s.reply(vec![whole(1, 2)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_request_body_sent_at_half_the_minimum_rate_is_answered_408_within_twice_the_time_for_a_stalled_stream()
 {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open(H2Config::default());
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.request(1, &POST, false);

    // 512 bytes a second. Each second of it buys half a second.
    let start = s.now;
    while !answered(&s, 1) {
        assert!(
            s.now < start + 2 * GRACE,
            "the request is still unanswered after twice the time for a stalled stream"
        );
        s.send(&wire::data(1, &[b'b'; 512], false));
        s.advance(SECOND);
    }
    assert_eq!(s.exchange(1).status(), 408);
    assert!(s.script().requests.is_empty());
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_frame_that_carries_none_of_a_request_body_buys_it_no_time() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &POST, false);
    let due = s.now + GRACE;
    assert_eq!(s.next_timeout(), Some(due));

    // A DATA frame of padding alone, one of nothing at all, a PING, room
    // on the stream and a SETTINGS frame.
    s.advance(10 * SECOND);
    s.send(&wire::padded_data(1, b"", 200, false));
    s.send(&wire::data(1, &[], false));
    s.send(&wire::ping(*b"anybody?"));
    assert_eq!(s.next_timeout(), Some(due));
    s.advance(10 * SECOND);
    s.grant(1, 1_000);
    s.settings(&[(setting::ENABLE_PUSH, 0)]);
    assert_eq!(s.next_timeout(), Some(due));
    s.now = due - 1;
    s.pump();
    assert!(!answered(&s, 1));
    s.advance(1);
    assert_eq!(s.exchange(1).status(), 408);

    // A byte of the body buys the thousandth of a second it is worth, and
    // the padding it comes with buys nothing.
    s.request(3, &POST, false);
    let due = s.now + GRACE;
    s.advance(10 * SECOND);
    s.send(&wire::padded_data(3, b"x", 200, false));
    s.now = due;
    s.pump();
    assert!(!answered(&s, 3));
    s.advance(SECOND / 500);
    assert_eq!(s.exchange(3).status(), 408);
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}

#[test]
fn a_tunnel_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
{
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.request(
        1,
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        false,
    );
    s.reply(vec![
        HttpOut::Tunnel {
            stream: 1,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 1,
            data: Bytes::from(vec![b'w'; 10_000]),
        },
    ]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before + 10_000);

    // A byte of room for the tunnel's output, and a byte of the client's
    // own on the tunnel, which the handler sends back. Neither the frame
    // the client sends nor the output that is added buys time.
    let a_byte = |s: &mut Session| {
        s.send(&wire::data(1, b"x", false));
        s.grant(1, 1);
    };
    let took = now_and_then(&mut s, true, a_byte, |s| all_reset(s, &[1]))
        .expect("the tunnel is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(s.exchange(1).reset, Some(code::CANCEL));
    // The handler held the tunnel, so it is told.
    assert_eq!(s.script().closed, [1]);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}
